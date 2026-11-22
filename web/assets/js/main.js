// App shell: router, live stream, top bar (search, status, notifications, profile), drawer.
import { api } from "./api.js";
import { h, icon, hydrateIcons, sevDot, sevBadge, timeAgo, clock, debounce, toast, storage, store, fmtInt } from "./util.js";
import { sidebarArt } from "./art.js";
import { alertBody } from "./views/analysis.js";
import * as overview from "./views/overview.js";
import * as events from "./views/events.js";
import * as agents from "./views/agents.js";
import * as incidents from "./views/incidents.js";
import * as mitre from "./views/mitre.js";
import * as reports from "./views/reports.js";

const ROUTES = { overview, events, agents, incidents, mitre, reports };
const TITLES = { overview: "Overview", events: "Live Events", agents: "AI Agents", incidents: "Incidents",
  mitre: "MITRE ATT&CK", reports: "Reports" };

const state = {
  live: false,
  health: null,
  notifications: [],
  lastSeen: storage("tf.lastSeen", Date.now() / 1000 - 3600),
  analyst: storage("tf.analyst", "Analyst"),
  lastToast: 0,
};

const viewEl = document.getElementById("view");
let current = null;

// ── context passed to views ────────────────────────────────────────────────
const ctx = {
  api,
  state,
  navigate: (hash) => { if (location.hash === hash) render(); else location.hash = hash; },
  openAlert,
  touch: () => {
    document.getElementById("soc-updated").textContent = clock(Date.now() / 1000);
  },
};

// ── router ─────────────────────────────────────────────────────────────────
function parseHash() {
  const raw = location.hash.replace(/^#\/?/, "") || "overview";
  const [path, query = ""] = raw.split("?");
  const [name, ...params] = path.split("/");
  return { name: ROUTES[name] ? name : "overview", params: params.map(decodeURIComponent), query: new URLSearchParams(query) };
}

function render() {
  const route = parseHash();
  current?.unmount?.();
  closeDrawer();
  document.querySelectorAll(".nav a").forEach((a) => a.classList.toggle("active", a.dataset.route === route.name));
  document.title = `ThreatFlow · ${TITLES[route.name]}`;
  viewEl.replaceChildren();
  window.scrollTo(0, 0);
  current = ROUTES[route.name].mount(viewEl, ctx, route) || null;
  hydrateIcons(viewEl);
}
window.addEventListener("hashchange", render);

// ── live stream ────────────────────────────────────────────────────────────
function connect() {
  const es = new EventSource("/api/stream");
  const setLive = (on) => {
    state.live = on;
    document.querySelectorAll("[data-live]").forEach((el) => el.toggleAttribute("hidden", !on));
    document.querySelectorAll("[data-offline]").forEach((el) => el.toggleAttribute("hidden", on));
  };
  es.addEventListener("hello", () => setLive(true));
  es.onerror = () => setLive(false);
  for (const type of ["events", "alert", "incident", "incident_update", "tick"]) {
    es.addEventListener(type, (e) => {
      let data;
      try { data = JSON.parse(e.data); } catch { return; }
      if (!state.live) setLive(true);
      ctx.touch();
      if (type === "alert") onAlert(data);
      if (type === "incident" && data.severity === "Critical") {
        const now = Date.now();
        if (now - state.lastToast > 15000) {
          state.lastToast = now;
          toast(`${data.number} · ${data.title}`, "New critical incident opened by the SOC Orchestrator",
            () => ctx.navigate(`#/incidents/${data.number}`));
        }
      }
      current?.onEvent?.(type, data);
    });
  }
}

// ── status pill + sidebar SOC card ─────────────────────────────────────────
async function refreshHealth() {
  try {
    const hl = await api.health();
    state.health = hl;
    const cls = hl.status === "Operational" ? "dot-ok" : hl.status === "Starting" ? "dot-warn" : "dot-bad";
    for (const id of ["status-dot", "soc-dot"]) document.getElementById(id).className = `dot ${cls}`;
    document.getElementById("status-text").textContent = hl.status;
    document.getElementById("soc-label").textContent = hl.status === "Degraded" ? "SOC Degraded" : "SOC Online";
    renderStatusPop();
  } catch {
    document.getElementById("status-text").textContent = "Offline";
    for (const id of ["status-dot", "soc-dot"]) document.getElementById(id).className = "dot dot-bad";
    document.getElementById("soc-label").textContent = "SOC Offline";
  }
}

function renderStatusPop() {
  const hl = state.health;
  if (!hl) return;
  const pop = document.getElementById("status-pop");
  const backfill = hl.baseline_done ? "complete" : `${Math.round(hl.baseline_progress * 100)}%`;
  pop.replaceChildren(
    h("div.pop-title", "System status"),
    h("dl.kv",
      h("dt", "Pipeline"), h("dd", hl.status),
      h("dt", "Live stream"), h("dd", state.live ? "connected" : "reconnecting…"),
      h("dt", "Telemetry source"), h("dd", hl.simulator ? "built-in simulator" : "ingest API"),
      h("dt", "Ingest rate"), h("dd", `${fmtInt(hl.ingest_rate_per_min)} events/min`),
      h("dt", `History backfill (${hl.backfill_days}d)`), h("dd", hl.simulator ? backfill : "n/a"),
      h("dt", "Pipeline errors"), h("dd", fmtInt(hl.pipeline_errors)),
      h("dt", "Events retained"), h("dd", fmtInt(hl.events)),
      h("dt", "Alerts / incidents"), h("dd", `${fmtInt(hl.alerts)} / ${fmtInt(hl.incidents)}`),
      h("dt", "Uptime"), h("dd", `${Math.round(hl.uptime_sec / 60)} min`)),
    hl.simulator ? h("div.muted", { style: { fontSize: "12px", padding: "4px 6px 2px" } },
      "Telemetry is simulated; every event is analysed by the real agent pipeline.") : null);
}

// ── notifications ──────────────────────────────────────────────────────────
async function refreshNotifications() {
  try {
    const { alerts } = await api.alerts({ min_severity: "High", limit: 12 });
    state.notifications = alerts;
    renderNotifications();
  } catch { /* keep previous */ }
}
function onAlert(a) {
  if (a.severity !== "High" && a.severity !== "Critical") return;
  state.notifications = [a, ...state.notifications.filter((n) => n.id !== a.id)].slice(0, 12);
  renderNotifications();
}
function renderNotifications() {
  const unread = state.notifications.filter((n) => n.ts > state.lastSeen).length;
  const badge = document.getElementById("bell-badge");
  badge.hidden = unread === 0;
  badge.textContent = unread > 9 ? "9+" : String(unread);
  document.getElementById("bell").setAttribute("aria-label", `Notifications (${unread} unread)`);
  const pop = document.getElementById("notif-pop");
  pop.replaceChildren(
    h("div", { style: { display: "flex", alignItems: "center", padding: "2px 6px 6px" } },
      h("div.pop-title", { style: { padding: 0 } }, "High & critical alerts"),
      h("button.link", { style: { marginLeft: "auto" }, on: { click: () => { markRead(); } } }, "Mark all read")),
    ...(state.notifications.length ? state.notifications.map((n) => h("button.pop-item", {
      on: { click: () => { hidePops(); openAlert(n.id); } },
    }, sevDot(n.severity), h("div.grow", h("div.t", { style: { fontWeight: n.ts > state.lastSeen ? 700 : 500 } }, n.title),
      h("div.s", `${n.host || n.ext_ip || "—"} · ${timeAgo(n.ts)}`)), sevBadge(n.severity, true)))
      : [h("div.pop-empty", "No high-severity alerts.")]));
}
function markRead() {
  state.lastSeen = Date.now() / 1000;
  store("tf.lastSeen", state.lastSeen);
  renderNotifications();
}

// ── search ─────────────────────────────────────────────────────────────────
const searchInput = document.getElementById("search-input");
const searchBox = document.getElementById("search-results");
const runSearch = debounce(async () => {
  const q = searchInput.value.trim();
  if (!q) { searchBox.hidden = true; return; }
  try {
    const res = await api.search(q);
    if (searchInput.value.trim() !== q) return;
    const group = (title, items, row) => items.length ? h("div.pop-section", h("div.pop-title", title), items.map(row)) : null;
    const body = [
      group("Incidents", res.incidents, (i) => h("button.pop-item", { on: { click: () => { closeSearch(); ctx.navigate(`#/incidents/${i.number}`); } } },
        sevDot(i.severity), h("div.grow", h("div.t", `${i.number} · ${i.title}`), h("div.s", `${i.status} · ${i.ext_ip || i.host || ""}`)))),
      group("Alerts", res.alerts, (a) => h("button.pop-item", { on: { click: () => { closeSearch(); openAlert(a.id); } } },
        sevDot(a.severity), h("div.grow", h("div.t", a.title), h("div.s", `${a.ext_ip || a.host || "—"} · ${timeAgo(a.ts)}`)))),
      group("Log events (last 48h)", res.events, (e) => h("button.pop-item", {
        on: { click: () => { closeSearch(); if (e.alert_id) openAlert(e.alert_id); else ctx.navigate(`#/events?q=${encodeURIComponent(q)}`); } },
      }, h("div.grow", h("div.t.mono", e.raw), h("div.s", `${e.host || e.source || ""} · ${timeAgo(e.ts)} · ${e.disposition}`)))),
    ].filter(Boolean);
    searchBox.replaceChildren(...(body.length ? body : [h("div.pop-empty", `No matches for “${q}”.`)]));
    searchBox.hidden = false;
  } catch (err) {
    searchBox.replaceChildren(h("div.pop-empty", err.message));
    searchBox.hidden = false;
  }
}, 250);
function closeSearch() { searchBox.hidden = true; searchInput.blur(); }
searchInput.addEventListener("input", runSearch);
searchInput.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeSearch();
  if (e.key === "Enter") ctx.navigate(`#/events?q=${encodeURIComponent(searchInput.value.trim())}`);
});
searchInput.addEventListener("focus", () => { if (searchInput.value.trim()) runSearch(); });

// ── popovers ──────────────────────────────────────────────────────────────
const POPS = [["status-pill", "status-pop"], ["bell", "notif-pop"], ["avatar", "profile-pop"]];
function hidePops(except) {
  for (const [b, p] of POPS) if (p !== except) {
    document.getElementById(p).hidden = true;
    document.getElementById(b).setAttribute("aria-expanded", "false");
  }
}
for (const [btnId, popId] of POPS) {
  document.getElementById(btnId).addEventListener("click", (e) => {
    e.stopPropagation();
    const pop = document.getElementById(popId);
    hidePops(popId);
    pop.hidden = !pop.hidden;
    document.getElementById(btnId).setAttribute("aria-expanded", String(!pop.hidden));
    if (popId === "status-pop" && !pop.hidden) refreshHealth();
  });
}
document.addEventListener("click", (e) => {
  if (!e.target.closest(".popover")) hidePops();
  if (!e.target.closest("#search")) searchBox.hidden = true;
});
document.addEventListener("keydown", (e) => { if (e.key === "Escape") { hidePops(); closeDrawer(); } });

// profile (display name used in the greeting)
function renderProfile() {
  document.getElementById("avatar").textContent = (state.analyst.trim()[0] || "A").toUpperCase();
  const input = h("input.input", { value: state.analyst, maxLength: 40, "aria-label": "Display name", style: { width: "100%" } });
  const save = () => {
    state.analyst = input.value.trim() || "Analyst";
    store("tf.analyst", state.analyst);
    renderProfile();
    hidePops();
    if (parseHash().name === "overview") render();
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") save(); });
  document.getElementById("profile-pop").replaceChildren(
    h("div.pop-title", "Display name"),
    h("div", { style: { padding: "4px 6px 8px", display: "flex", gap: "8px" } }, input, h("button.btn.sm", { on: { click: save } }, "Save")),
    h("div.muted", { style: { fontSize: "12px", padding: "0 6px 4px" } }, "Stored in this browser only."));
}

// ── drawer ─────────────────────────────────────────────────────────────────
const drawer = document.getElementById("drawer");
const backdrop = document.getElementById("drawer-backdrop");
let lastFocus = null;
async function openAlert(id) {
  lastFocus = document.activeElement;
  drawer.replaceChildren(h("div.muted", "Loading alert…"));
  drawer.classList.add("open");
  drawer.setAttribute("aria-hidden", "false");
  backdrop.hidden = false;
  try {
    const a = await api.alert(id);
    drawer.replaceChildren(
      h("div.drawer-head", h("div", h("div.muted", { style: { fontSize: "12.5px" } }, `Alert #${a.id}`), h("h2", a.title)),
        h("button.icon-btn.close", { "aria-label": "Close", on: { click: closeDrawer } }, icon("x"))),
      alertBody(a, { onIncident: (num) => { closeDrawer(); ctx.navigate(`#/incidents/${num}`); } }));
    drawer.querySelector(".close").focus();
  } catch (err) {
    drawer.replaceChildren(h("div.drawer-head", h("h2", "Alert unavailable"),
      h("button.icon-btn.close", { "aria-label": "Close", on: { click: closeDrawer } }, icon("x"))), h("p.muted", err.message));
  }
}
function closeDrawer() {
  if (!drawer.classList.contains("open")) return;
  drawer.classList.remove("open");
  drawer.setAttribute("aria-hidden", "true");
  backdrop.hidden = true;
  lastFocus?.focus?.();
}
backdrop.addEventListener("click", closeDrawer);

// ── boot ───────────────────────────────────────────────────────────────────
document.getElementById("sidebar-art").innerHTML = sidebarArt();   // static, trusted artwork
hydrateIcons(document);
renderProfile();
render();
connect();
refreshHealth();
refreshNotifications();
ctx.touch();
setInterval(refreshHealth, 15000);
setInterval(refreshNotifications, 60000);
setInterval(() => { if (!state.live) current?.onEvent?.("poll", null); }, 15000);   // SSE fallback
