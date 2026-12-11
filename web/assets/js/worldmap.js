// Dot-matrix world map (canvas) with an SVG overlay for threat origins and attack arcs.
import { svg, h, showTip, moveTip, hideTip, SEV_COLOR, fmtInt } from "./util.js";

let dotsPromise = null;
const loadDots = () => (dotsPromise ||= fetch("/assets/vendor/world-dots.json").then((r) => r.json()));

export async function renderMap(el, data, { onOrigin } = {}) {
  const world = await loadDots();
  const canvas = el.querySelector("canvas") || el.appendChild(document.createElement("canvas"));
  let overlay = el.querySelector("svg");
  const draw = () => {
    const W = el.clientWidth, H = el.clientHeight;
    if (!W || !H) return;
    const span = world.latMax - world.latMin;
    const k = Math.min(W / 360, H / span);
    const ox = (W - 360 * k) / 2, oy = (H - span * k) / 2;
    const proj = (lon, lat) => [ox + (lon + 180) * k, oy + (world.latMax - lat) * k];

    // base layer
    const dpr = window.devicePixelRatio || 1;
    canvas.width = W * dpr; canvas.height = H * dpr;
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    ctx.fillStyle = "rgba(78, 128, 214, 0.42)";
    const r = Math.max(0.7, world.step * k * 0.3);
    for (const [lon, lat] of world.dots) {
      const [x, y] = proj(lon, lat);
      ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2); ctx.fill();
    }

    // overlay
    const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img",
      "aria-label": `Threat origins: ${data.origins.length} locations` });
    const defs = svg("defs");
    const glow = svg("filter", { id: "glow", x: "-50%", y: "-50%", width: "200%", height: "200%" },
      svg("feGaussianBlur", { stdDeviation: 3, result: "b" }),
      svg("feMerge", {}, svg("feMergeNode", { in: "b" }), svg("feMergeNode", { in: "SourceGraphic" })));
    defs.append(glow);
    root.append(defs);

    for (const a of data.arcs) {
      const [x1, y1] = proj(a.from[1], a.from[0]);
      const [x2, y2] = proj(a.to[1], a.to[0]);
      const dist = Math.hypot(x2 - x1, y2 - y1);
      const cx = (x1 + x2) / 2, cy = (y1 + y2) / 2 - Math.min(80, dist * 0.32);
      root.append(svg("path", { d: `M${x1},${y1} Q${cx},${cy} ${x2},${y2}`, class: "arc", stroke: SEV_COLOR[a.severity] }));
    }
    for (const o of data.origins) {
      const [x, y] = proj(o.lon, o.lat);
      const color = SEV_COLOR[o.severity];
      const rad = 3.5 + Math.min(5, Math.log2(1 + o.count) * 1.4);
      const g = svg("g", { tabindex: 0, role: "button", style: "cursor:pointer",
        "aria-label": `${o.city}, ${o.country}: ${o.count} alerts, highest ${o.severity}` });
      if (o.severity === "Critical" || o.severity === "High") {
        g.append(svg("circle", { cx: x, cy: y, r: rad, fill: "none", stroke: color, "stroke-width": 1.5, class: "origin-ring" }));
      }
      g.append(svg("circle", { cx: x, cy: y, r: rad + 6, fill: "transparent" }));   // generous hit area
      g.append(svg("circle", { cx: x, cy: y, r: rad, fill: color, stroke: "#0b1734", "stroke-width": 2, filter: "url(#glow)" }));
      const tip = (e) => showTip(e, h("div",
        h("div.tt-title", `${o.city}, ${o.country}`),
        h("div.tt-row", h("span.tt-key", { style: { background: color } }), h("span.tt-val", fmtInt(o.count)),
          h("span.tt-lab", `alert${o.count === 1 ? "" : "s"} · highest ${o.severity}`)),
        h("div.tt-lab", { style: { marginTop: "4px", fontSize: "11.5px" } }, o.ips.join(", ")),
        h("div.tt-lab", { style: { fontSize: "11px", opacity: .75 } }, "Simulated geolocation (RFC 5737 test address)")));
      g.addEventListener("pointerenter", tip);
      g.addEventListener("pointermove", moveTip);
      g.addEventListener("pointerleave", hideTip);
      g.addEventListener("focus", () => { const b = g.getBoundingClientRect(); tip({ clientX: b.right, clientY: b.top }); });
      g.addEventListener("blur", hideTip);
      if (onOrigin) {
        g.addEventListener("click", () => onOrigin(o));
        g.addEventListener("keydown", (e) => { if (e.key === "Enter") onOrigin(o); });
      }
      root.append(g);
    }
    // sites last so their labels sit above origin markers
    for (const s of data.sites) {
      const [x, y] = proj(s.lon, s.lat);
      root.append(svg("rect", { x: x - 4, y: y - 4, width: 8, height: 8, transform: `rotate(45 ${x} ${y})`,
        fill: "#22c3f5", stroke: "#0b1734", "stroke-width": 2, filter: "url(#glow)" }));
      root.append(svg("text", { x: x + 8, y: y - 6, fill: "#bfe9ff", "font-size": 10.5, "font-weight": 600,
        stroke: "#061128", "stroke-width": 3, "paint-order": "stroke" }, s.name));
    }
    if (overlay) overlay.replaceWith(root); else el.append(root);
    overlay = root;
  };
  draw();
  if (!el._ro) {
    el._ro = new ResizeObserver(() => el._redraw && el._redraw());
    el._ro.observe(el);
  }
  el._redraw = draw;
}
