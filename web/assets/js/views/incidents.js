// Incidents & alerts — lists, plus the incident detail / response page.
import { h, icon, sevBadge, statusTag, dateTime, shortAgo, timeAgo, debounce, fmtInt } from "../util.js";
import { section, list, timeline, mitreTags, actions, iocs, qc, stepsTrace } from "./analysis.js";

const STATUSES = ["Investigating", "Containment", "Monitoring", "Resolved"];
const PAGE = 50;

export function mount(el, ctx, route) {
  if (route.params[0]) return mountDetail(el, ctx, route.params[0]);
  return mountList(el, ctx, route);
}

// ── list ──────────────────────────────────────────────────────────────────
function mountList(el, ctx, route) {
  let alive = true, tab = route.query.get("tab") === "alerts" ? "alerts" : "incidents", offset = 0, pending = null;
  const f = { q: route.query.get("q") || "", severity: route.query.get("severity") || "",
    status: route.query.get("status") || (route.query.get("open") ? "open" : "") };

  const tabs = h("div.tabs");
  const search = h("input.input", { type: "search", value: f.q, placeholder: "Search title, host, IP or INC-number…", style: { width: "300px" }, "aria-label": "Search" });
  const sevSel = h("select.select", { "aria-label": "Severity" }, h("option", { value: "" }, "All severities"),
    ["Critical", "High", "Medium", "Low"].map((s) => h("option", { value: s, selected: s === f.severity }, s)));
  const statusChips = h("div.chips");
  const total = h("span.muted", { style: { marginLeft: "auto" } });
  const thead = h("thead"), tbody = h("tbody");
  const more = h("button.btn.sm", { on: { click: () => load(true) } }, "Load more");

  el.append(
    h("div.page-head", h("div", h("h1", "Incidents"),
      h("p", "Alerts are events the triage agent did not close; alerts rated High or Critical open an incident automatically."))),
    h("div.card", tabs, h("div.toolbar", search, sevSel, statusChips, total),
      h("div.table-wrap", h("table.tbl", thead, tbody)), h("div", { style: { textAlign: "center", marginTop: "12px" } }, more)));

  const renderTabs = () => tabs.replaceChildren(...[["incidents", "Incidents"], ["alerts", "All alerts"]].map(([k, label]) =>
    h("button", { class: k === tab ? "on" : "", on: { click: () => { tab = k; renderTabs(); load(); } } }, label)));
  const renderChips = () => {
    statusChips.hidden = tab !== "incidents";
    statusChips.replaceChildren(...[["", "All"], ["open", "Open"], ...STATUSES.map((s) => [s, s])].map(([v, label]) =>
      h("button.chip", { class: v === f.status ? "on" : "", on: { click: () => { f.status = v; renderChips(); load(); } } }, label)));
  };
  search.addEventListener("input", debounce(() => { f.q = search.value.trim(); load(); }, 300));
  sevSel.addEventListener("change", () => { f.severity = sevSel.value; load(); });

  async function load(append = false) {
    offset = append ? offset + PAGE : 0;
    renderChips();
    tbody.classList.add("loading");
    if (tab === "incidents") {
      const params = { limit: PAGE, offset, q: f.q, severity: f.severity };
      if (f.status === "open") params.open_only = true; else if (f.status) params.status = f.status;
      const res = await ctx.api.incidents(params);
      if (!alive) return;
      thead.replaceChildren(h("tr", ["ID", "Incident", "Severity", "Status", "Host", "External IP", "Opened", "Updated"].map((c) => h("th", c))));
      const rows = res.incidents.map((i) => h("tr", { on: { click: () => ctx.navigate(`#/incidents/${i.number}`) } },
        h("td.id", i.number), h("td", i.title), h("td", sevBadge(i.severity, true)), h("td", statusTag(i.status)),
        h("td", i.host || "—"), h("td.mono", i.ext_ip || "—"),
        h("td.muted", { style: { whiteSpace: "nowrap" } }, dateTime(i.created_ts)), h("td.muted", shortAgo(i.updated_ts))));
      finish(rows, res.total, append, 8, "incidents");
    } else {
      const res = await ctx.api.alerts({ limit: PAGE, offset, q: f.q, severity: f.severity });
      if (!alive) return;
      thead.replaceChildren(h("tr", ["Time", "Alert", "Severity", "Host", "External IP", "Events", "Triage", "Incident"].map((c) => h("th", c))));
      const rows = res.alerts.map((a) => h("tr", { on: { click: () => ctx.openAlert(a.id) } },
        h("td.muted", { style: { whiteSpace: "nowrap" } }, dateTime(a.ts)), h("td", a.title), h("td", sevBadge(a.severity, true)),
        h("td", a.host || "—"), h("td.mono", a.ext_ip || "—"), h("td.num", fmtInt(a.event_count)),
        h("td", h(`span.disp.${a.disposition}`, a.disposition)),
        h("td", a.incident_number ? h("a.link", { href: `#/incidents/${a.incident_number}`, on: { click: (e) => e.stopPropagation() } }, a.incident_number) : "—")));
      finish(rows, res.total, append, 8, "alerts");
    }
  }
  function finish(rows, count, append, cols, noun) {
    if (append) tbody.append(...rows);
    else tbody.replaceChildren(...(rows.length ? rows : [h("tr", h("td", { colSpan: cols }, h("div.empty-state", `No ${noun} match these filters.`)))]));
    tbody.classList.remove("loading");
    const shown = tbody.querySelectorAll("tr").length;
    total.textContent = `${fmtInt(Math.min(shown, count))} of ${fmtInt(count)} ${noun}`;
    more.hidden = offset + PAGE >= count;
  }

  renderTabs();
  load().catch((e) => tbody.replaceChildren(h("tr", h("td", h("div.empty-state", e.message)))));
  return {
    onEvent(type) {
      if (!["incident", "incident_update", "alert", "poll"].includes(type) || offset > 0 || pending) return;
      pending = setTimeout(() => { pending = null; if (alive) load().catch(console.error); }, 4000);
    },
    unmount() { alive = false; clearTimeout(pending); },
  };
}

// ── detail ────────────────────────────────────────────────────────────────
function mountDetail(el, ctx, ref) {
  let alive = true, inc = null;
  el.append(h("a.back", { href: "#/incidents" }, icon("arrow-right"), "All incidents"), h("div.muted", "Loading incident…"));

  async function load() {
    inc = await ctx.api.incident(ref);
    if (alive) render();
  }

  function render() {
    const a = inc.alert || {}, r = a.result || {};
    const report = r.incident_report || {};
    const mit = ((r.agent_outputs || {}).mitigation_planning) || {};
    const summary = (report.executive_summary || a.summary || "").replace(/Current incident status: [^.]+\./, `Current incident status: ${inc.status}.`);

    const note = h("input.input", { placeholder: "Optional note for the audit trail", maxLength: 500, style: { flex: "1", minWidth: "220px" } });
    const msg = h("span.muted", { style: { fontSize: "12.5px" } });
    const statusButtons = STATUSES.map((s) => h("button.btn.sm", {
      class: s === inc.status ? "primary" : "", disabled: s === inc.status,
      on: { click: async () => {
        msg.textContent = "Saving…";
        try { await ctx.api.updateIncident(inc.number, s, note.value.trim() || null); await load(); }
        catch (e) { msg.textContent = e.message; }
      } },
    }, s));

    const geo = a.geo ? ` · ${a.geo.city}, ${a.geo.country} (simulated geo)` : "";
    el.replaceChildren(
      h("a.back", { href: "#/incidents" }, icon("arrow-right"), "All incidents"),
      h("div.page-head",
        h("div",
          h("div", { style: { display: "flex", gap: "10px", alignItems: "center", flexWrap: "wrap" } },
            h("span.muted", { style: { fontWeight: 600 } }, inc.number), sevBadge(inc.severity, true), statusTag(inc.status),
            inc.manual ? h("span.muted", { style: { fontSize: "12px" } }, "· analyst-managed") : null),
          h("h1", { style: { marginTop: "6px" } }, inc.title),
          h("p", `Opened ${dateTime(inc.created_ts)} · updated ${timeAgo(inc.updated_ts)} · confidence ${r.confidence || "—"}`,
            a.scenario ? h("span.ground-truth", { style: { marginLeft: "10px" }, title: "What the simulator generated, shown separately from the agents' verdict" },
              icon("flask-conical"), `Simulator ground truth: ${a.scenario.replaceAll("_", " ")}`) : null)),
        h("div", { style: { display: "flex", gap: "8px" } },
          h("a.btn", { href: `#/reports/${inc.number}` }, icon("file-text"), "View report"),
          h("a.btn", { href: ctx.api.reportUrl(inc.number), download: `${inc.number}.md` }, icon("download"), ".md"))),
      h("div.card", { style: { marginBottom: "16px" } },
        h("div.card-head", icon("shield-check", "head-ic"), h("h2", "Response workflow")),
        h("div.status-actions", ...statusButtons, note, msg)),
      h("div.detail-grid",
        h("div.stack",
          h("div.card", section("Executive summary", h("p", { style: { margin: 0 } }, summary)),
            section("Key findings", list(r.key_findings))),
          h("div.card", section("Correlated attack timeline", timeline(r.correlated_attack_timeline)),
            report.technical_analysis ? section("Attack narrative", h("p.text-2", { style: { margin: 0 } },
              ((r.agent_outputs || {}).threat_correlation || {}).attack_narrative || "")) : null),
          h("div.card",
            section("Immediate actions", actions(r.recommended_actions)),
            section("Short-term remediation", list(mit.short_term_remediation)),
            section("Long-term hardening", list(mit.long_term_hardening)),
            section("Detection improvements", list(mit.detection_improvements)),
            section("Validation checklist", list(mit.validation_steps)),
            mit.residual_risk ? section("Residual risk", h("p.text-2", { style: { margin: 0 } }, mit.residual_risk)) : null),
          a.events && a.events.length ? h("div.card", section(`Raw events (${a.events.length} retained)`,
            h("div.raw-box", a.events.map((e) => e.raw).join("\n")))) : null),
        h("div.stack",
          h("div.card", section("Details", h("dl.ioc-grid",
            h("dt", "Host"), h("dd", a.host || "—"), h("dt", "User"), h("dd", a.user || "—"),
            h("dt", "External IP"), h("dd", (a.ext_ip || "—") + geo),
            h("dt", "Site"), h("dd", a.target_site || "—"),
            h("dt", "Classification"), h("dd", a.classification || "—"),
            h("dt", "Events"), h("dd", fmtInt(a.event_count)),
            h("dt", "Alert"), h("dd", h("button.link", { on: { click: () => ctx.openAlert(a.id) } }, `#${a.id}`))))),
          h("div.card", section("Indicators of compromise", iocs(report))),
          h("div.card", section("MITRE ATT&CK", mitreTags(r.mitre_attack_mapping))),
          h("div.card", section("Agent pipeline", stepsTrace(r)), section("Quality control", qc(r)),
            section("Investigation gaps", list(r.investigation_gaps)),
            section("Additional telemetry", list(r.additional_telemetry_required))),
          h("div.card", section("Status history", h("ul.timeline", inc.history.map((x) => h("li",
            h("div", h("span.tl-stage", x.to_status), h("span.tl-time", dateTime(x.ts))),
            h("div.tl-event", x.note || ""), h("div.tl-tech", `by ${x.actor}`)))))))));
  }

  load().catch((e) => el.replaceChildren(h("a.back", { href: "#/incidents" }, icon("arrow-right"), "All incidents"),
    h("div.empty-state", `Incident ${ref}: ${e.message}`)));
  return {
    onEvent(type, data) {
      if (type === "incident_update" && inc && data.id === inc.id) load().catch(console.error);
    },
    unmount() { alive = false; },
  };
}
