// AI Agents — live per-agent stats plus a sandbox that runs the real pipeline on demand.
import { h, icon, fmtInt, timeAgo, sevBadge } from "../util.js";
import { STEP_META, agentBreakdown, list, markdown, section, timeline, mitreTags } from "./analysis.js";

const EXAMPLE_LOG = "Nov 22 02:14:33 bastion-fra-01 sshd[4411]: Failed password for root from 203.0.113.50 port 53122 ssh2";
const EXAMPLE_EVENTS = JSON.stringify([
  ...Array.from({ length: 6 }, (_, i) => ({ time: `02:14:3${i}`, user: "root", src_ip: "203.0.113.50", action: "SSH login", result: "Failed", host: "bastion-fra-01" })),
  { time: "02:15:10", user: "root", src_ip: "203.0.113.50", action: "SSH login", result: "Success", host: "bastion-fra-01" },
  { time: "02:21:00", host: "dc-fra-01", process: "net.exe", cmdline: 'net group "Domain Admins" backdoor /add /domain', user: "CORP\\root" },
  { time: "02:40:00", src_host: "dc-fra-01", dst_host: "fin-srv-fra-02", user: "backdoor", method: "WMI" },
  { time: "03:05:00", host: "fin-srv-fra-02", dst_ip: "203.0.113.50", size_mb: 640, user: "backdoor" },
], null, 2);

export function mount(el, ctx) {
  let alive = true, lastLoad = 0;
  const grid = h("div.agents-grid");
  const orch = h("div.card", { style: { marginBottom: "16px" } });

  // sandbox
  let mode = "scenario";
  const tabs = h("div.tabs", [["scenario", "Run a simulator scenario"], ["custom", "Analyse your own log"]].map(([k, label]) =>
    h("button", { class: k === mode ? "on" : "", on: { click: () => setMode(k) } }, label)));
  const scenarioSel = h("select.select", { style: { width: "100%" }, "aria-label": "Scenario" });
  const rawInput = h("textarea.textarea", { rows: 3, "aria-label": "Raw log line" }, EXAMPLE_LOG);
  const eventsInput = h("textarea.textarea", { rows: 12, "aria-label": "Structured events (JSON array)" }, EXAMPLE_EVENTS);
  const runBtn = h("button.btn.primary", { on: { click: run } }, icon("play"), "Run pipeline");
  const errorEl = h("div", { style: { color: "#ff8da0", fontSize: "13px" } });
  const scenarioPane = h("div", h("label.muted", { style: { fontSize: "12.5px" } }, "Scenario"), scenarioSel,
    h("p.muted", { style: { fontSize: "12.5px" } },
      "Generates a fresh instance of the scenario with the simulator, then runs it through all five agents. The simulator's label is shown as ground truth next to what the agents concluded. Nothing is stored."));
  const customPane = h("div", { hidden: true },
    h("label.muted", { style: { fontSize: "12.5px" } }, "Raw log line (triage input)"), rawInput,
    h("label.muted", { style: { fontSize: "12.5px", display: "block", marginTop: "10px" } }, "Structured events — optional JSON array (behavioural analysis input)"),
    eventsInput,
    h("p.muted", { style: { fontSize: "12.5px" } }, "Your input is analysed in memory and never stored."));
  const output = h("div", h("div.empty-state", "Run the pipeline to see each agent's output."));

  el.append(
    h("div.page-head", h("div", h("h1", "AI Agents"),
      h("p", "Five specialised agents run in sequence under the SOC Orchestrator. Statistics update live."))),
    grid, orch,
    h("div.card",
      h("div.card-head", icon("flask-conical", "head-ic"), h("h2", "Pipeline sandbox")),
      tabs,
      h("div.sandbox",
        h("div", scenarioPane, customPane, h("div", { style: { display: "flex", gap: "10px", alignItems: "center", marginTop: "12px" } }, runBtn, errorEl)),
        output)));

  function setMode(k) {
    mode = k;
    tabs.querySelectorAll("button").forEach((b, i) => b.classList.toggle("on", (i === 0 ? "scenario" : "custom") === k));
    scenarioPane.hidden = k !== "scenario";
    customPane.hidden = k !== "custom";
  }

  async function loadStats() {
    lastLoad = Date.now();
    const data = await ctx.api.agents();
    if (!alive) return;
    const byKey = Object.fromEntries(data.agents.map((a) => [a.key, a]));
    grid.replaceChildren(...STEP_META.map((m, i) => {
      const a = byKey[m.key] || {};
      const pill = a.status === "error" ? h("span.pill.pill-bad", "Errors") : a.status === "active" ? h("span.pill.pill-ok", "Active") : h("span.pill.pill-idle", { title: "No live run in the last 2 minutes — waiting for traffic that triage escalates" }, "Idle");
      return h("div.card.agent-card",
        h("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between" } },
          h(`span.p-node.${a.status || "idle"}`, { style: { width: "auto" } }, h("span.p-circle", icon(m.icon))), pill),
        h("h3", `${i + 1}. ${m.label}`), h("div.cls", a.agent),
        h("p", a.description),
        h("dl.kv",
          h("dt", "Runs (total)"), h("dd", fmtInt(a.runs_total)),
          h("dt", "Live runs / min"), h("dd", fmtInt(a.runs_per_min)),
          h("dt", "Avg latency"), h("dd", a.avg_ms != null ? `${a.avg_ms.toFixed(3)} ms` : "—"),
          h("dt", "p95 latency"), h("dd", a.p95_ms != null ? `${a.p95_ms.toFixed(3)} ms` : "—"),
          h("dt", "Errors"), h("dd", fmtInt(a.errors_total)),
          h("dt", "Last run"), h("dd", a.last_run ? timeAgo(a.last_run) : "—")));
    }));
    const p = data.paths || {};
    const total = (p.early_close || 0) + (p.full || 0) + (p.error || 0);
    orch.replaceChildren(
      h("div.card-head", icon("cpu", "head-ic"), h("h2", "SOC Orchestrator"), h("span.spacer"),
        h("span.muted", { style: { fontSize: "13px" } }, "since server start, including history backfill")),
      h("p.text-2", { style: { margin: "0 0 12px" } }, data.orchestrator.description),
      h("div", { style: { display: "flex", gap: "28px", flexWrap: "wrap" } },
        stat("Batches analysed", fmtInt(total)),
        stat("Closed at triage", total ? `${((p.early_close || 0) / total * 100).toFixed(1)}%` : "—"),
        stat("Full pipeline", fmtInt(p.full || 0)),
        stat("Pipeline errors", fmtInt(p.error || 0))));
  }
  const stat = (label, value) => h("div", h("div", { style: { fontSize: "24px", fontWeight: 700 } }, value), h("div.muted", { style: { fontSize: "12.5px" } }, label));

  async function loadScenarios() {
    const { scenarios } = await ctx.api.scenarios();
    const groups = { attack: "Attacks & suspicious behaviour", noise: "Noise (single log lines)" };
    scenarioSel.replaceChildren(...Object.entries(groups).map(([kind, label]) =>
      h("optgroup", { label }, scenarios.filter((s) => s.kind === kind).map((s) => h("option", { value: s.name }, s.label)))));
    scenarioSel.value = "kill_chain";
  }

  async function run() {
    errorEl.textContent = "";
    runBtn.disabled = true;
    output.classList.add("loading");
    try {
      let res, truth = null, rawLines = null;
      if (mode === "scenario") {
        res = await ctx.api.runScenario(scenarioSel.value);
        truth = res.label;
        rawLines = res.raw_lines;
      } else {
        let events = [];
        const txt = eventsInput.value.trim();
        if (txt) {
          try { events = JSON.parse(txt); } catch (e) { throw new Error(`Events JSON is invalid: ${e.message}`); }
          if (!Array.isArray(events)) throw new Error("Events must be a JSON array of objects");
        }
        res = await ctx.api.analyze(rawInput.value.trim(), events);
      }
      if (alive) renderOutput(res, truth, rawLines);
    } catch (err) {
      errorEl.textContent = err.message;
    } finally {
      runBtn.disabled = false;
      output.classList.remove("loading");
    }
  }

  function renderOutput(res, truth, rawLines) {
    const r = res.result || {};
    const details = h("details", h("summary", { style: { cursor: "pointer", fontWeight: 600, margin: "6px 0" } }, "Full incident report (Incident Report Agent)"),
      res.markdown ? markdown(res.markdown) : h("div.muted", "No report — the event was closed at triage."));
    output.replaceChildren(
      h("div", { style: { display: "flex", gap: "10px", alignItems: "center", flexWrap: "wrap", marginBottom: "12px" } },
        sevBadge(r.severity), h("span.text-2", `Confidence: ${r.confidence || "—"}`),
        h("span.muted", `${(res.elapsed_ms || 0).toFixed(2)} ms end-to-end`),
        h("span.muted", r.pipeline_path === "early_close" ? "closed at triage" : "full pipeline"),
        truth ? h("span.ground-truth", icon("flask-conical"), `Ground truth: ${truth}`) : null),
      section("Executive summary", h("p", { style: { margin: 0 } }, r.executive_summary || "—")),
      section("Key findings", list(r.key_findings)),
      section("Agent by agent", agentBreakdown(r)),
      section("Attack timeline", timeline(r.correlated_attack_timeline)),
      section("MITRE ATT&CK", mitreTags(r.mitre_attack_mapping)),
      rawLines ? section(`Generated log lines (${rawLines.length})`, h("div.raw-box", rawLines.join("\n"))) : null,
      details);
  }

  loadStats().catch(console.error);
  loadScenarios().catch(console.error);
  const timer = setInterval(() => { if (Date.now() - lastLoad > 5000) loadStats().catch(console.error); }, 5000);
  return { onEvent() {}, unmount() { alive = false; clearInterval(timer); } };
}
