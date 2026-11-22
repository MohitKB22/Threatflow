// Live Events — every ingested log line with the triage agent's decision, streaming.
import { h, icon, sevBadge, clock, debounce } from "../util.js";

const DISPOSITIONS = [["", "All"], ["escalate", "Escalated"], ["monitor", "Monitored"], ["closed", "Closed as benign"]];
const DISP_LABEL = { escalate: "Escalated", monitor: "Monitor", closed: "Closed", error: "Error" };
const MAX_ROWS = 400;

export function mount(el, ctx, route) {
  let alive = true, paused = false, rows = [], oldestId = null;
  const filters = { q: route.query.get("q") || "", severity: "", disposition: "" };

  const liveInd = h("span.live-ind", h("span.dot.dot-ok.pulse"), "Streaming");
  const pauseBtn = h("button.btn.sm", { on: { click: togglePause } }, icon("pause"), "Pause");
  const search = h("input.input", { type: "search", placeholder: "Filter by text, host, user or IP…", value: filters.q,
    style: { width: "320px" }, "aria-label": "Filter events" });
  const sevSel = h("select.select", { "aria-label": "Severity" },
    h("option", { value: "" }, "All severities"), ["Critical", "High", "Medium", "Low", "Informational"].map((s) => h("option", { value: s }, s)));
  const chips = h("div.chips", DISPOSITIONS.map(([v, label]) => h("button.chip", { class: v === filters.disposition ? "on" : "",
    on: { click: () => { filters.disposition = v; chips.querySelectorAll("button").forEach((b, i) => b.classList.toggle("on", DISPOSITIONS[i][0] === v)); reload(); } } }, label)));
  const counter = h("span.muted", { style: { marginLeft: "auto" } });
  const tbody = h("tbody");
  const more = h("button.btn.sm", { on: { click: loadOlder } }, "Load older events");

  el.append(
    h("div.page-head",
      h("div", h("h1", "Live Events"),
        h("p", "Every log line the pipeline ingests, with the Log Triage agent's decision. Raw events are kept for 48 hours.")),
      h("div", { style: { display: "flex", gap: "12px", alignItems: "center" } }, liveInd, pauseBtn)),
    h("div.card",
      h("div.toolbar", search, sevSel, chips, counter),
      h("div.table-wrap", h("table.tbl.events-tbl",
        h("thead", h("tr", ["Time", "Source", "Host", "User", "Source IP", "Event", "Triage", "Severity"].map((c) => h("th", c)))),
        tbody)),
      h("div", { style: { textAlign: "center", marginTop: "12px" } }, more)));

  search.addEventListener("input", debounce(() => { filters.q = search.value.trim(); reload(); }, 300));
  sevSel.addEventListener("change", () => { filters.severity = sevSel.value; reload(); });

  function row(e, fresh = false) {
    const tr = h("tr", { class: fresh ? "flash" : "", title: e.alert_id ? "Open alert" : "Show full log line" },
      h("td.num.muted", { style: { whiteSpace: "nowrap" } }, clock(e.ts)),
      h("td.muted", e.source || "—"),
      h("td", { style: { whiteSpace: "nowrap" } }, e.host || "—"),
      h("td", e.user || "—"),
      h("td.mono", e.src_ip || "—"),
      h("td.raw", { title: e.raw }, e.raw),
      h("td", h(`span.disp.${e.disposition}`, DISP_LABEL[e.disposition] || e.disposition)),
      h("td", sevBadge(e.severity, true)));
    tr.addEventListener("click", () => {
      if (e.alert_id) return ctx.openAlert(e.alert_id);
      const next = tr.nextElementSibling;
      if (next && next.classList.contains("raw-row")) { next.remove(); return; }
      tr.after(h("tr.raw-row", h("td", { colSpan: 8 }, h("div.raw-box", { style: { whiteSpace: "pre-wrap" } }, e.raw))));
    });
    return tr;
  }

  function matches(e) {
    if (filters.severity && e.severity !== filters.severity) return false;
    if (filters.disposition && e.disposition !== filters.disposition) return false;
    if (filters.q) {
      const q = filters.q.toLowerCase();
      if (![e.raw, e.host, e.user, e.src_ip].some((v) => v && String(v).toLowerCase().includes(q))) return false;
    }
    return true;
  }

  function updateCounter() {
    counter.textContent = `${rows.length.toLocaleString()} events shown${paused ? " · paused" : ""}`;
  }

  async function reload() {
    tbody.classList.add("loading");
    const res = await ctx.api.events({ limit: 150, ...filters });
    if (!alive) return;
    rows = res.events;
    oldestId = rows.length ? rows[rows.length - 1].id : null;
    tbody.replaceChildren(...(rows.length ? rows.map((e) => row(e)) : [h("tr", h("td", { colSpan: 8 }, h("div.empty-state", "No events match these filters.")))]));
    tbody.classList.remove("loading");
    more.hidden = rows.length < 150;
    updateCounter();
  }

  async function loadOlder() {
    if (!oldestId) return;
    more.disabled = true;
    const res = await ctx.api.events({ limit: 150, before_id: oldestId, ...filters });
    more.disabled = false;
    if (!alive) return;
    for (const e of res.events) { rows.push(e); tbody.append(row(e)); }
    oldestId = res.events.length ? res.events[res.events.length - 1].id : oldestId;
    more.hidden = res.events.length < 150;
    updateCounter();
  }

  function togglePause() {
    paused = !paused;
    pauseBtn.replaceChildren(icon(paused ? "play" : "pause"), paused ? "Resume" : "Pause");
    liveInd.replaceChildren(h(`span.dot.${paused ? "dot-idle" : "dot-ok.pulse"}`), paused ? "Paused" : "Streaming");
    if (!paused) reload();
    updateCounter();
  }

  reload().catch((err) => tbody.replaceChildren(h("tr", h("td", { colSpan: 8 }, h("div.empty-state", err.message)))));

  return {
    onEvent(type, data) {
      if (paused) return;
      if (type === "poll") return reload();
      if (type !== "events" || !Array.isArray(data)) return;
      const fresh = data.filter(matches).sort((a, b) => b.ts - a.ts);
      if (!fresh.length) return;
      if (tbody.querySelector(".empty-state")) tbody.replaceChildren();
      for (const e of fresh.slice().reverse()) tbody.prepend(row(e, true));
      rows = [...fresh, ...rows].slice(0, MAX_ROWS);
      while (tbody.children.length > MAX_ROWS) tbody.lastElementChild.remove();
      updateCounter();
    },
    unmount() { alive = false; },
  };
}
