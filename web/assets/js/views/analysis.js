// Shared renderers for SOCOrchestrator output (used by alert drawer, incident page, sandbox).
import { h, icon, sevBadge, clock } from "../util.js";
import { marked } from "../../vendor/marked.esm.js";

const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// Report markdown contains log-derived text: never let it inject HTML or links.
marked.use({
  gfm: true,
  breaks: true,
  renderer: {
    html: ({ text }) => escapeHtml(text),
    link: ({ text }) => escapeHtml(text),
    image: ({ text }) => escapeHtml(text || ""),
  },
});

export function markdown(md) {
  const el = h("div.md");
  el.innerHTML = marked.parse(md || "");   // safe: raw HTML/links neutralised above
  return el;
}

export const STEP_META = [
  { key: "triage", log: "Step 1: Log Triage", label: "Log Triage", icon: "file-text" },
  { key: "anomaly", log: "Step 2: Anomaly Detection", label: "Anomaly Detection", icon: "scan-search" },
  { key: "correlation", log: "Step 3: Threat Correlation", label: "Threat Correlation", icon: "network" },
  { key: "mitigation", log: "Step 4: Mitigation Planning", label: "Mitigation Planning", icon: "shield-alert" },
  { key: "report", log: "Step 5: Incident Report", label: "Report Generation", icon: "file-text" },
];

const MITRE_URL = (id) => `https://attack.mitre.org/techniques/${String(id).replace(".", "/")}/`;

export function section(title, ...children) {
  return h("section", h("h3.section-title", title), ...children);
}

export function list(items, cls = "list-plain") {
  if (!items || !items.length) return h("div.muted", "None");
  return h(`ul.${cls}`, items.map((i) => h("li", i)));
}

export function timeline(items) {
  if (!items || !items.length) return h("div.muted", "No correlated timeline.");
  return h("ul.timeline", items.map((t) => h("li",
    h("div", h("span.tl-stage", t.stage), t.time && t.time !== "Unknown" ? h("span.tl-time", t.time) : null),
    h("div.tl-event", t.event),
    t.technique ? h("div.tl-tech", t.technique) : null)));
}

export function mitreTags(mapping) {
  if (!mapping || !mapping.length) return h("div.muted", "No techniques mapped.");
  return h("div", mapping.map((m) => h("a.tag", { href: MITRE_URL(m.technique_id), target: "_blank", rel: "noopener noreferrer",
    title: `${m.attack_stage || ""} · confidence ${m.confidence ?? "?"}` }, `${m.technique_id} – ${m.technique_name}`)));
}

export function actions(rec) {
  if (!rec) return h("div.muted", "None");
  const rows = [];
  for (const p of ["P1", "P2", "P3"]) for (const a of rec[p] || []) rows.push(h("li", h(`span.prio.${p}`, p), a));
  return rows.length ? h("ul.list-plain", { style: { listStyle: "none", paddingLeft: 0 } }, rows) : h("div.muted", "None");
}

export function iocs(report) {
  const i = (report || {}).indicators_of_compromise || {};
  const row = (k, v) => [h("dt", k), h("dd", (v && v.length) ? v.join(", ") : "—")];
  return h("dl.ioc-grid", row("IP addresses", i.ips), row("Accounts", i.accounts), row("Hosts", i.hostnames),
    row("Domains", i.domains), row("Hashes", i.hashes));
}

export function qc(result) {
  const notes = result.quality_control_notes || [];
  return h("ul.list-plain.qc", notes.map((n) => {
    const lvl = n.startsWith("QC-PASS") ? "pill-ok" : n.startsWith("QC-WARN") || n.startsWith("QC-FAIL") ? "pill-warn" : "";
    return h("li", lvl ? h(`span.pill.${lvl}`, { style: { padding: "1px 8px", marginRight: "6px", fontSize: "11px" } }, n.split(":")[0]) : null,
      n.includes(":") ? n.slice(n.indexOf(":") + 1).trim() : n);
  }));
}

export function stepsTrace(result) {
  const log = (result.pipeline_log || []).filter((e) => e.status !== "starting");
  const byLog = Object.fromEntries(log.map((e) => [e.step, e]));
  const closed = result.pipeline_path === "early_close";
  return h("div.steps", STEP_META.map((s, i) => {
    const e = byLog[s.log];
    return h(`div.step${e ? "" : ".skipped"}`,
      h("div.step-head", h("span.n", String(i + 1)), icon(s.icon), s.label,
        h("span.ms", e ? `${(e.elapsed_ms ?? 0).toFixed(2)} ms` : closed ? "skipped — closed at triage" : "—")));
  }));
}

/** Detailed per-agent breakdown (sandbox). */
export function agentBreakdown(result) {
  const ao = result.agent_outputs || {};
  const t = ao.log_triage || {}, an = ao.anomaly_detection || {}, co = ao.threat_correlation || {}, mi = ao.mitigation_planning || {};
  const report = result.incident_report || {};
  const log = Object.fromEntries((result.pipeline_log || []).filter((e) => e.status !== "starting").map((e) => [e.step, e]));
  const ms = (s) => log[s.log] ? `${(log[s.log].elapsed_ms ?? 0).toFixed(2)} ms` : "skipped";
  const ind = t.extracted_indicators || {};
  const bodies = {
    triage: h("div",
      h("div", "Classification: ", h("b", (t.initial_assessment || {}).classification || "?"), " · noise: ",
        (t.initial_assessment || {}).noise_level || "?", " · severity: ", h("b", t.severity || "?"),
        " · decision: ", h("b", t.escalation_recommendation || "?")),
      h("div.mono", { style: { marginTop: "6px", whiteSpace: "normal" } },
        Object.entries(ind).filter(([, v]) => v).map(([k, v]) => `${k}=${v}`).join("  ") || "no indicators extracted")),
    anomaly: an.detected_anomalies ? (an.detected_anomalies.length
      ? h("ul", an.detected_anomalies.map((a) => h("li", h("b", a.anomaly_type), ` (${a.risk}, ${a.confidence}) — `, a.description)))
      : h("div", "No behavioural anomalies.")) : null,
    correlation: co.correlated_events ? h("div",
      h("div", (co.attack_narrative || "")),
      h("div", { style: { marginTop: "6px" } }, "Confidence: ", h("b", co.confidence_level || "?"))) : null,
    mitigation: mi.immediate_actions ? actions(mi.immediate_actions) : null,
    report: report.executive_summary ? h("div", report.executive_summary) : null,
  };
  return h("div.steps", STEP_META.map((s, i) => h(`div.step${log[s.log] ? "" : ".skipped"}`,
    h("div.step-head", h("span.n", String(i + 1)), icon(s.icon), s.label, h("span.ms", ms(s))),
    bodies[s.key] ? h("div.step-body", bodies[s.key]) : null)));
}

/** Full alert body for the drawer. */
export function alertBody(a, { onIncident } = {}) {
  const r = a.result || {};
  const report = r.incident_report || {};
  const anomalies = ((r.agent_outputs || {}).anomaly_detection || {}).detected_anomalies || [];
  return h("div",
    h("section", h("div", { style: { display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" } },
      sevBadge(a.severity, true), h("span.muted", clock(a.ts, true)),
      a.incident_number ? h("button.link", { on: { click: () => onIncident?.(a.incident_number) } }, icon("shield-alert"), a.incident_number) : null,
      a.scenario ? h("span.ground-truth", { title: "What the simulator generated — shown separately from what the agents detected" },
        icon("flask-conical"), "Simulator ground truth: ", a.scenario.replaceAll("_", " ")) : null)),
    section("Summary", h("p", { style: { margin: 0 } }, a.summary || r.executive_summary || "—")),
    h("section", h("dl.ioc-grid",
      h("dt", "Host"), h("dd", a.host || "—"), h("dt", "User"), h("dd", a.user || "—"),
      h("dt", "External IP"), h("dd", a.ext_ip ? `${a.ext_ip}${a.geo ? ` · ${a.geo.city}, ${a.geo.country} (simulated geo)` : ""}` : "—"),
      h("dt", "Classification"), h("dd", `${a.classification || "?"} · ${a.disposition || "?"}`),
      h("dt", "Confidence"), h("dd", r.confidence || "—"),
      h("dt", "Events"), h("dd", String(a.event_count ?? "—")))),
    anomalies.length ? section("Detected anomalies", h("ul.list-plain", anomalies.map((x) => h("li", h("b", x.anomaly_type), ` · ${x.risk} · `, x.description)))) : null,
    section("Key findings", list(r.key_findings)),
    section("Attack timeline", timeline(r.correlated_attack_timeline)),
    section("MITRE ATT&CK", mitreTags(r.mitre_attack_mapping)),
    section("Recommended actions", actions(r.recommended_actions)),
    report.indicators_of_compromise ? section("Indicators of compromise", iocs(report)) : null,
    section("Agent pipeline", stepsTrace(r)),
    section("Quality control", qc(r)),
    a.events && a.events.length ? section(`Raw events (${a.events.length} retained)`,
      h("div.raw-box", a.events.map((e) => e.raw).join("\n"))) : null,
  );
}
