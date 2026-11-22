// Dependency-free SVG charts: area/line with crosshair, sparkline, donut.
import { svg, h, showTip, moveTip, hideTip, tipBody, fmtInt } from "./util.js";

let gradSeq = 0;

/** Round axis: pick 3–5 ticks of a 1/2/2.5/5×10^k step with the least headroom. */
function niceScale(v) {
  let best = null;
  for (const ticks of [3, 4, 5]) {
    const raw = v / ticks;
    const exp = Math.pow(10, Math.floor(Math.log10(raw)));
    const step = [1, 2, 2.5, 5, 10].map((m) => m * exp).find((s) => s >= raw);
    const max = step * ticks;
    if (Number.isInteger(step) && (!best || max < best.max)) best = { max, ticks };
  }
  return best || { max: Math.max(4, Math.ceil(v)), ticks: 4 };
}

function niceMax(v) {
  if (v <= 0) return 4;
  const exp = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (m * exp >= v) return m * exp;
  return 10 * exp;
}

/** Monotone cubic (Fritsch–Carlson) path through points — never overshoots below 0. */
function monotonePath(pts) {
  const n = pts.length;
  if (n === 0) return "";
  if (n === 1) return `M${pts[0][0]},${pts[0][1]}`;
  const dx = [], dy = [], m = [];
  for (let i = 0; i < n - 1; i++) {
    dx[i] = pts[i + 1][0] - pts[i][0];
    dy[i] = pts[i + 1][1] - pts[i][1];
    m[i] = dy[i] / dx[i];
  }
  const t = [m[0]];
  for (let i = 1; i < n - 1; i++) t[i] = m[i - 1] * m[i] <= 0 ? 0 : (m[i - 1] + m[i]) / 2;
  t[n - 1] = m[n - 2];
  for (let i = 0; i < n - 1; i++) {
    if (m[i] === 0) { t[i] = 0; t[i + 1] = 0; continue; }
    const a = t[i] / m[i], b = t[i + 1] / m[i], s = a * a + b * b;
    if (s > 9) { const k = 3 / Math.sqrt(s); t[i] = k * a * m[i]; t[i + 1] = k * b * m[i]; }
  }
  let d = `M${pts[0][0]},${pts[0][1]}`;
  for (let i = 0; i < n - 1; i++) {
    const h3 = dx[i] / 3;
    d += `C${pts[i][0] + h3},${pts[i][1] + t[i] * h3} ${pts[i + 1][0] - h3},${pts[i + 1][1] - t[i + 1] * h3} ${pts[i + 1][0]},${pts[i + 1][1]}`;
  }
  return d;
}

function gradient(defs, color, topOpacity) {
  const id = `g${++gradSeq}`;
  defs.append(svg("linearGradient", { id, x1: 0, y1: 0, x2: 0, y2: 1 },
    svg("stop", { offset: "0%", "stop-color": color, "stop-opacity": topOpacity }),
    svg("stop", { offset: "100%", "stop-color": color, "stop-opacity": 0 })));
  return `url(#${id})`;
}

/**
 * Area chart with crosshair tooltip.
 * opts: { points: [{t, v, ...}], color, xLabel(t), tooltip(point) -> Node, peak: point|null,
 *         peakLabel(point) -> string, ariaLabel }
 */
export function areaChart(el, opts) {
  const draw = () => {
    const W = el.clientWidth, H = el.clientHeight;
    if (!W || !H) return;
    const M = { l: 38, r: 14, t: 26, b: 26 };
    const pts = opts.points;
    const { max: maxV, ticks } = niceScale(Math.max(1, ...pts.map((p) => p.v)) * 1.08);
    const x = (i) => M.l + (pts.length <= 1 ? 0 : (i / (pts.length - 1)) * (W - M.l - M.r));
    const y = (v) => M.t + (1 - v / maxV) * (H - M.t - M.b);
    const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": opts.ariaLabel || "chart" });
    const defs = svg("defs");
    root.append(defs);

    // grid + y ticks
    const gAxis = svg("g", { class: "axis" });
    for (let i = 0; i <= ticks; i++) {
      const v = (maxV / ticks) * i;
      gAxis.append(svg("line", { class: "gridline", x1: M.l, x2: W - M.r, y1: y(v), y2: y(v) }));
      gAxis.append(svg("text", { x: M.l - 10, y: y(v) + 4, "text-anchor": "end" }, fmtInt(v)));
    }
    // x labels: five evenly spaced positions
    const nL = Math.min(5, pts.length);
    const idxs = [...new Set(Array.from({ length: nL }, (_, k) => Math.round((k * (pts.length - 1)) / Math.max(1, nL - 1))))];
    for (const i of idxs) {
      gAxis.append(svg("text", { x: x(i), y: H - 6, "text-anchor": i === 0 ? "start" : i === pts.length - 1 ? "end" : "middle" },
        opts.xLabel(pts[i].t, i, pts.length)));
    }
    root.append(gAxis);

    const xy = pts.map((p, i) => [x(i), y(p.v)]);
    const line = monotonePath(xy);
    if (pts.length > 1) {
      root.append(svg("path", { d: `${line}L${x(pts.length - 1)},${y(0)}L${x(0)},${y(0)}Z`, fill: gradient(defs, opts.color, 0.32) }));
      root.append(svg("path", { d: line, fill: "none", stroke: opts.color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round",
        style: `filter: drop-shadow(0 0 6px ${opts.color}88)` }));
    }
    const showMarkers = pts.length <= 40;
    if (showMarkers) {
      xy.forEach(([px, py], i) => {
        if (i % Math.max(1, Math.round(pts.length / 14)) !== 0) return;
        root.append(svg("circle", { cx: px, cy: py, r: 4, fill: opts.color, stroke: "#0b1734", "stroke-width": 2 }));
      });
    }
    // peak callout
    if (opts.peak) {
      const i = pts.findIndex((p) => p.t === opts.peak.t);
      if (i >= 0) {
        const [px, py] = xy[i];
        root.append(svg("line", { x1: px, x2: px, y1: py, y2: y(0), stroke: "rgba(200,220,255,.25)", "stroke-dasharray": "0" }));
        root.append(svg("circle", { cx: px, cy: py, r: 5.5, fill: "#bfe9ff", stroke: opts.color, "stroke-width": 2.5 }));
        const label = opts.peakLabel(opts.peak);
        const tw = label.length * 6.9 + 18;
        const bx = Math.min(Math.max(px + 8, M.l), W - M.r - tw);
        const by = Math.max(2, py - 30);
        root.append(svg("rect", { x: bx, y: by, width: tw, height: 22, rx: 7, fill: "#0b1838", stroke: "rgba(120,170,255,.45)" }));
        root.append(svg("text", { x: bx + 9, y: by + 15, class: "peak-label", fill: "#eaf0ff" }, label));
      }
    }
    // crosshair layer
    const cross = svg("line", { class: "crosshair", y1: M.t, y2: H - M.b, visibility: "hidden" });
    const hl = svg("circle", { r: 5, fill: opts.color, stroke: "#0b1734", "stroke-width": 2, visibility: "hidden" });
    const hit = svg("rect", { x: M.l, y: 0, width: Math.max(0, W - M.l - M.r), height: H, fill: "transparent", tabindex: 0,
      "aria-label": "Use arrow keys to inspect values" });
    root.append(cross, hl, hit);
    let focusIdx = pts.length - 1;
    const showAt = (i, evt) => {
      const [px, py] = xy[i];
      cross.setAttribute("x1", px); cross.setAttribute("x2", px); cross.setAttribute("visibility", "visible");
      hl.setAttribute("cx", px); hl.setAttribute("cy", py); hl.setAttribute("visibility", "visible");
      const r = el.getBoundingClientRect();
      showTip(evt || { clientX: r.left + px, clientY: r.top + py }, opts.tooltip(pts[i]));
    };
    const hide = () => { cross.setAttribute("visibility", "hidden"); hl.setAttribute("visibility", "hidden"); hideTip(); };
    hit.addEventListener("pointermove", (e) => {
      const r = el.getBoundingClientRect();
      const rel = (e.clientX - r.left - M.l) / Math.max(1, W - M.l - M.r);
      focusIdx = Math.max(0, Math.min(pts.length - 1, Math.round(rel * (pts.length - 1))));
      showAt(focusIdx, e); moveTip(e);
    });
    hit.addEventListener("pointerleave", hide);
    hit.addEventListener("blur", hide);
    hit.addEventListener("keydown", (e) => {
      if (e.key === "ArrowLeft") focusIdx = Math.max(0, focusIdx - 1);
      else if (e.key === "ArrowRight") focusIdx = Math.min(pts.length - 1, focusIdx + 1);
      else return;
      e.preventDefault(); showAt(focusIdx);
    });
    el.replaceChildren(root);
  };
  draw();
  observe(el, draw);
}

/** KPI sparkline (stat-tile trend; no hover by design). */
export function sparkline(el, values, color) {
  const draw = () => {
    const W = el.clientWidth, H = el.clientHeight;
    if (!W || !H || !values.length) { el.replaceChildren(); return; }
    const max = Math.max(1, ...values);
    const xy = values.map((v, i) => [(i / Math.max(1, values.length - 1)) * W, 4 + (1 - v / max) * (H - 8)]);
    const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", "aria-hidden": "true" });
    const defs = svg("defs"); root.append(defs);
    const line = monotonePath(xy);
    root.append(svg("path", { d: `${line}L${W},${H}L0,${H}Z`, fill: gradient(defs, color, 0.35) }));
    root.append(svg("path", { d: line, fill: "none", stroke: color, "stroke-width": 2, "stroke-linejoin": "round",
      style: `filter: drop-shadow(0 0 5px ${color})` }));
    el.replaceChildren(root);
  };
  draw();
  observe(el, draw);
}

/** Donut with 2px surface gaps; segments: [{label, value, color}] */
export function donut(el, segments, { thickness = 18, onSelect } = {}) {
  const S = 150, R = S / 2 - 4, r0 = R - thickness;
  const total = segments.reduce((a, s) => a + s.value, 0);
  const root = svg("svg", { viewBox: `0 0 ${S} ${S}`, role: "img",
    "aria-label": segments.map((s) => `${s.label} ${s.value}`).join(", ") });
  root.append(svg("circle", { cx: S / 2, cy: S / 2, r: (R + r0) / 2, fill: "none", stroke: "rgba(120,152,214,.12)", "stroke-width": thickness }));
  if (total > 0) {
    const gap = 0.035; // radians ≈ 2px at this radius
    let a = -Math.PI / 2;
    for (const s of segments) {
      if (!s.value) continue;
      const span = (s.value / total) * Math.PI * 2;
      const a0 = a + (span > gap * 2 ? gap / 2 : 0), a1 = a + span - (span > gap * 2 ? gap / 2 : 0);
      a += span;
      const path = svg("path", { d: arc(S / 2, S / 2, R, r0, a0, a1), fill: s.color, tabindex: 0,
        "aria-label": `${s.label}: ${s.value} (${Math.round((s.value / total) * 100)}%)`, style: "cursor:pointer;transition:opacity .15s" });
      const tip = (e) => showTip(e, tipBody(null, [{ color: s.color, value: `${fmtInt(s.value)} · ${Math.round((s.value / total) * 100)}%`, label: s.label }]));
      path.addEventListener("pointerenter", (e) => { path.style.opacity = 0.8; tip(e); });
      path.addEventListener("pointermove", moveTip);
      path.addEventListener("pointerleave", () => { path.style.opacity = 1; hideTip(); });
      path.addEventListener("focus", () => { const r = path.getBoundingClientRect(); tip({ clientX: r.right, clientY: r.top }); });
      path.addEventListener("blur", hideTip);
      if (onSelect) path.addEventListener("click", () => onSelect(s));
      root.append(path);
    }
  }
  el.replaceChildren(root);
}

function arc(cx, cy, R, r, a0, a1) {
  const large = a1 - a0 > Math.PI ? 1 : 0;
  const p = (rad, a) => `${cx + rad * Math.cos(a)},${cy + rad * Math.sin(a)}`;
  if (a1 - a0 >= Math.PI * 2 - 1e-6) a1 = a0 + Math.PI * 2 - 1e-4;
  return `M${p(R, a0)}A${R},${R} 0 ${large} 1 ${p(R, a1)}L${p(r, a1)}A${r},${r} 0 ${large} 0 ${p(r, a0)}Z`;
}

const observers = new WeakMap();
function observe(el, fn) {
  observers.get(el)?.disconnect();
  let w = el.clientWidth, ht = el.clientHeight;
  const ro = new ResizeObserver(() => {
    if (el.clientWidth !== w || el.clientHeight !== ht) { w = el.clientWidth; ht = el.clientHeight; fn(); }
  });
  ro.observe(el);
  observers.set(el, ro);
}

export function legendSwatch(color) {
  return h("i", { style: { background: color } });
}
