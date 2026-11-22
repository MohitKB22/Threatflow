// Shared DOM + formatting helpers. All untrusted strings go through textContent.
import { ICONS } from "../vendor/icons.js";

const SVG_NS = "http://www.w3.org/2000/svg";

export function icon(name, cls = "") {
  const span = document.createElement("span");
  span.className = `ic ${cls}`.trim();
  span.setAttribute("aria-hidden", "true");
  // ICONS are static, build-time SVG fragments (trusted)
  span.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${ICONS[name] || ""}</svg>`;
  return span;
}

export function hydrateIcons(root = document) {
  root.querySelectorAll("[data-icon]").forEach((el) => {
    if (el.dataset.hydrated) return;
    el.replaceChildren(icon(el.dataset.icon));
    el.dataset.hydrated = "1";
    el.classList.add("ic-host");
  });
}

/** h("div.card#id", {attrs, on: {click}}, ...children) — children: Node | string | number | null | array */
export function h(tag, props, ...children) {
  let [name, ...rest] = tag.split(/(?=[.#])/);
  const el = document.createElement(name || "div");
  for (const r of rest) {
    if (r[0] === ".") el.classList.add(r.slice(1));
    else if (r[0] === "#") el.id = r.slice(1);
  }
  if (props && (typeof props !== "object" || props instanceof Node || Array.isArray(props))) {
    children.unshift(props);
    props = null;
  }
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === "on") for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
      else if (k === "class") el.className += (el.className ? " " : "") + v;
      else if (k === "style" && typeof v === "object") Object.assign(el.style, v);
      else if (k === "dataset") Object.assign(el.dataset, v);
      else if (k in el && typeof v !== "string") el[k] = v;
      else el.setAttribute(k, v === true ? "" : v);
    }
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}

export function svg(tag, attrs = {}, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) el.setAttribute(k, v);
  for (const c of children.flat(Infinity)) {
    if (c == null) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

// ── formatting ──────────────────────────────────────────────────────────────
export function compact(n) {
  if (n == null) return "—";
  const abs = Math.abs(n);
  if (abs >= 1e6) return (n / 1e6).toFixed(abs >= 1e7 ? 0 : 1).replace(/\.0$/, "") + "M";
  if (abs >= 1e4) return (n / 1e3).toFixed(1).replace(/\.0$/, "") + "K";
  return Math.round(n).toLocaleString();
}
export const fmtInt = (n) => (n == null ? "—" : Math.round(n).toLocaleString());

export function timeAgo(ts) {
  if (!ts) return "—";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}
export function shortAgo(ts) {
  if (!ts) return "—";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return "now";
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}
export function clock(ts, withDate = false) {
  if (!ts) return "—";
  const d = new Date(ts * 1000);
  const t = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  return withDate ? `${d.toLocaleDateString([], { month: "short", day: "numeric" })} ${t}` : t;
}
export function dateTime(ts) {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
}

export const SEVERITIES = ["Critical", "High", "Medium", "Low"];
export const SEV_COLOR = { Critical: "#f0405f", High: "#ff9126", Medium: "#f4d35e", Low: "#3aa8ff", Informational: "#3aa8ff" };
export const sevBadge = (sev, small = false) => h(`span.sev.${sev || "Low"}${small ? ".sm" : ""}`, sev || "—");
export const sevDot = (sev) => h(`span.sev-dot.${sev || "Low"}`, { "aria-hidden": "true" });
export const statusTag = (st) => h(`span.status-tag.status-${st}`, h("i"), st);

export function debounce(fn, ms) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

// ── tooltip (shared singleton) ──────────────────────────────────────────────
const tipEl = () => document.getElementById("tooltip");
export function showTip(evt, content) {
  const el = tipEl();
  el.replaceChildren(content);
  el.hidden = false;
  moveTip(evt);
}
export function moveTip(evt) {
  const el = tipEl();
  if (el.hidden) return;
  const pad = 14, w = el.offsetWidth, ht = el.offsetHeight;
  let x = evt.clientX + pad, y = evt.clientY + pad;
  if (x + w > window.innerWidth - 8) x = evt.clientX - w - pad;
  if (y + ht > window.innerHeight - 8) y = evt.clientY - ht - pad;
  el.style.left = `${x}px`;
  el.style.top = `${y}px`;
}
export function hideTip() { tipEl().hidden = true; }

/** Tooltip body: title + rows of {color, value, label} (value leads, label follows). */
export function tipBody(title, rows) {
  return h("div", title ? h("div.tt-title", title) : null,
    rows.map((r) => h("div.tt-row",
      r.color ? h("span.tt-key", { style: { background: r.color } }) : null,
      h("span.tt-val", r.value), h("span.tt-lab", r.label))));
}

export function toast(title, sub, onClick, iconName = "siren") {
  const el = h("div.toast", { role: "status", on: { click: () => { onClick?.(); el.remove(); } } },
    icon(iconName), h("div", h("div.t", title), sub ? h("div.s", sub) : null));
  document.getElementById("toasts").append(el);
  setTimeout(() => el.remove(), 7000);
}

export function storage(key, fallback) {
  try { const v = localStorage.getItem(key); return v == null ? fallback : JSON.parse(v); } catch { return fallback; }
}
export function store(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* private mode */ }
}
