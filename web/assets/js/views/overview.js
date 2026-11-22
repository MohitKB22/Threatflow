// Overview — the SOC landing page (mirrors the ThreatFlow mockup).
import { h, icon, sevDot, sevBadge, statusTag, compact, fmtInt, timeAgo, shortAgo, tipBody, SEV_COLOR, SEVERITIES } from "../util.js";
import { areaChart, sparkline, donut, legendSwatch } from "../charts.js";
import { renderMap } from "../worldmap.js";
import { heroArt, postureWaves } from "../art.js";
import { STEP_META } from "./analysis.js";

const KPIS = [
  { key: "total_events", label: "Total Events", icon: "file-text", theme: "blue", spark: "#4aa8ff", upIs: "neutral",
    help: "Log events analysed by the pipeline in the last 24 h" },
  { key: "threats_detected", label: "Threats Detected", icon: "triangle-alert", theme: "red", spark: "#ff5a73", upIs: "bad",
    help: "Alerts: events the triage agent did not close as benign (last 24 h)" },
  { key: "critical_incidents", label: "Critical Incidents", icon: "circle-alert", theme: "orange", spark: "#ffb02e", upIs: "bad",
    help: "Incidents opened with Critical severity (last 24 h)" },
  { key: "resolved", label: "Resolved", icon: "circle-check", theme: "green", spark: "#3be59a", upIs: "good",
    help: "Incidents resolved in the last 24 h" },
];

// 3-point moving average: hourly counts of rare events are spiky; the tile shows the trend.
const smooth = (v) => v.map((_, i) => {
  const w = v.slice(Math.max(0, i - 1), i + 2);
  return w.reduce((a, b) => a + b, 0) / w.length;
});

function greeting() {
  const hr = new Date().getHours();
  return hr >= 5 && hr < 12 ? "Good Morning" : hr >= 12 && hr < 17 ? "Good Afternoon" : "Good Evening";
}

export function mount(el, ctx) {
  let range = "24h";
  let alive = true;
  let lastOverview = 0, lastSlow = 0, pending = null;

  // ── skeleton ─────────────────────────────────────────────────────────────
  const backfillNote = h("span.muted", { style: { fontSize: "13px", marginLeft: "8px" } });
  const hero = h("div.hero",
    h("div",
      h("h1", `${greeting()}, ${ctx.state.analyst} `, h("span", { "aria-hidden": "true" }, "👋")),
      h("p", "Here's your security overview for the last 24 hours.",
        h("span.sim-chip", { title: "Events are produced by the built-in telemetry simulator. Every event is analysed by the real ThreatFlow agent pipeline; all severities, detections and incidents shown are the agents' output." },
          icon("flask-conical"), "Simulated telemetry · real agent analysis"), backfillNote)),
    h("div.hero-art"),
    h("div.hero-tag", "DETECT", h("b", "•"), "INVESTIGATE", h("b", "•"), "RESPOND"));
  hero.querySelector(".hero-art").innerHTML = heroArt();   // static artwork

  const kpiEls = {};
  const kpiGrid = h("div.grid-kpi", KPIS.map((k) => {
    const value = h("div.kpi-value", "—"), delta = h("div.kpi-delta"), spark = h("div.kpi-spark");
    kpiEls[k.key] = { value, delta, spark };
    return h(`div.card.kpi.kpi-${k.theme}`, { title: k.help },
      h("div.kpi-ic", icon(k.icon)),
      h("div.kpi-body", h("div.kpi-label", k.label), value, delta), spark);
  }));

  const seg = h("div.seg", { role: "tablist", "aria-label": "Time range" }, ["1h", "24h", "7d", "30d"].map((r) =>
    h("button", { class: r === range ? "on" : "", role: "tab", "aria-selected": String(r === range), on: { click: () => setRange(r) } }, r)));
  const trendEl = h("div.chart.trend");
  const trendCard = h("div.card.trend-card",
    h("div.card-head", icon("shield-alert", "head-ic"), h("h2", "Threat Activity Trend"), h("span.spacer"), seg),
    trendEl);

  const mapWrap = h("div.map-wrap");
  const mapCard = h("div.card.map-card",
    h("div.card-head", icon("globe", "head-ic"), h("h2", "Global Threat Map"), h("span.spacer"),
      h("span.pill.pill-ok", { "data-live": "", hidden: !ctx.state.live }, h("span.dot.dot-ok.pulse"), "Live"),
      h("span.pill.pill-warn", { "data-offline": "", hidden: ctx.state.live }, "Reconnecting")),
    mapWrap,
    h("div.map-legend",
      h("span.muted", { style: { marginRight: "auto" }, title: "Attacker addresses are RFC 5737 test addresses with simulated geolocation" }, "Simulated geo · 24h"),
      SEVERITIES.map((s) => h("span", h("i", { style: { background: SEV_COLOR[s] } }), s)),
      h("span", h("i", { style: { background: "#22c3f5", borderRadius: "2px", transform: "rotate(45deg)" } }), "Site")));

  const alertsList = h("div.alert-list");
  const alertsCard = h("div.card",
    h("div.card-head", icon("bell", "head-ic"), h("h2", "Recent Alerts"), h("span.spacer"),
      h("a.link", { href: "#/incidents?tab=alerts" }, "View All", icon("arrow-right"))),
    alertsList);

  const pipeEl = h("div.pipeline");
  const pipePill = h("span.pill.pill-ok", icon("circle-check"), "All Systems Active");
  const pipeFoot = h("div.pipeline-foot");
  const pipeCard = h("div.card.pipe-card",
    h("div.card-head", icon("bot", "head-ic"), h("h2", "AI Agent Pipeline"), h("span.spacer"), pipePill),
    pipeEl, pipeFoot);

  const donutEl = h("div.donut"), donutCenter = h("div.donut-center"), legend = h("div.legend");
  const sevCard = h("div.card.sev-card",
    h("div.card-head", icon("gauge", "head-ic"), h("h2", "Threat Severity")),
    h("div.sev-wrap", h("div", { style: { position: "relative" } }, donutEl, donutCenter), legend));

  const bars = h("div.bars");
  const mitreCard = h("div.card.mitre-card",
    h("div.card-head", icon("waypoints", "head-ic"), h("h2.sm", "MITRE ATT&CK – Top Techniques"), h("span.spacer"),
      h("a.link", { href: "#/mitre" }, "Details", icon("arrow-right"))),
    bars);

  const incBody = h("tbody");
  const incCard = h("div.card.inc-card",
    h("div.card-head", icon("shield-alert", "head-ic"), h("h2", "Active Incidents"), h("span.spacer"),
      h("a.link", { href: "#/incidents?open=1" }, "View All", icon("arrow-right"))),
    h("div.table-wrap", h("table.tbl.compact.inc-table",
      h("thead", h("tr", ["ID", "Description", "Severity", "Status", "Updated"].map((c) => h("th", c)))), incBody)));

  const postureCard = h("div.card.posture");

  el.append(hero, kpiGrid,
    h("div.grid-2", trendCard, mapCard),
    h("div.grid-3", alertsCard, pipeCard, sevCard),
    h("div.grid-3b", mitreCard, incCard, postureCard));

  // ── renderers ────────────────────────────────────────────────────────────
  function renderKpis(kpis) {
    for (const k of KPIS) {
      const d = kpis[k.key], e = kpiEls[k.key];
      e.value.textContent = compact(d.value);
      e.value.title = fmtInt(d.value);
      const ch = d.change_pct;
      if (ch == null) {
        e.delta.className = "kpi-delta neutral";
        e.delta.replaceChildren(h("span", "— no prior data"));
      } else {
        const up = ch >= 0;
        const tone = k.upIs === "neutral" ? "neutral" : (up === (k.upIs === "good") ? "good" : "bad");
        e.delta.className = `kpi-delta ${ch === 0 ? "neutral" : tone}`;
        e.delta.replaceChildren(icon(up ? "arrow-up" : "arrow-down"), `${up ? "+" : ""}${ch}%`);
        e.delta.title = `${fmtInt(d.value)} vs ${fmtInt(d.prev)} in the previous 24 h`;
      }
      sparkline(e.spark, smooth(d.spark), k.spark);
    }
  }

  function renderTrend(t) {
    const fmtX = (ts) => {
      const d = new Date(ts * 1000);
      if (range === "7d" || range === "30d") return d.toLocaleDateString([], { month: "short", day: "numeric" });
      return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
    };
    const bucket = { "1h": "5 min", "24h": "hour", "7d": "6 h", "30d": "day" }[range];
    areaChart(trendEl, {
      points: t.points.map((p) => ({ ...p, v: p.threat_events })),
      color: "#22b8f5",
      ariaLabel: `Suspicious events per ${bucket}, last ${range}`,
      xLabel: fmtX,
      peak: t.peak,
      peakLabel: (p) => `Peak: ${fmtInt(p.threat_events)} events`,
      tooltip: (p) => tipBody(`${range === "30d"
        ? new Date(p.t * 1000).toLocaleDateString([], { weekday: "short", month: "short", day: "numeric" })
        : new Date(p.t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false })} · per ${bucket}`, [
        { color: "#22b8f5", value: fmtInt(p.threat_events), label: "suspicious events (not closed by triage)" },
        { value: fmtInt(p.alerts), label: "alerts raised" },
        { value: fmtInt(p.events), label: "total events analysed" },
      ]),
    });
  }

  function renderAlerts(list) {
    alertsList.replaceChildren(...(list.length ? list.slice(0, 3).map((a) => h("button.alert-row", { on: { click: () => ctx.openAlert(a.id) } },
      sevDot(a.severity),
      h("div", { style: { minWidth: 0 } }, h("div.t", a.title), h("div.s", `${a.ext_ip || a.host || "—"} • ${timeAgo(a.ts)}`)),
      sevBadge(a.severity))) : [h("div.empty-state", "No alerts yet.")]));
  }

  function renderPipeline(stats, sys) {
    const byKey = Object.fromEntries(stats.map((s) => [s.key, s]));
    const nodes = [];
    STEP_META.forEach((m, i) => {
      const s = byKey[m.key] || {};
      const status = s.status || "idle";
      const label = m.label.split(" ");
      nodes.push(h(`button.p-node.${status}`, {
        title: `${m.label}: ${fmtInt(s.runs_total)} runs · avg ${s.avg_ms ?? "—"} ms · p95 ${s.p95_ms ?? "—"} ms`,
        on: { click: () => ctx.navigate("#/agents") },
      },
        h("span.p-circle", icon(m.icon)),
        h("span.p-label", label[0], h("br"), label.slice(1).join(" ")),
        h("span.p-stat", s.avg_ms != null ? `${s.avg_ms.toFixed(2)} ms avg` : "—")));
      if (i < STEP_META.length - 1) {
        const next = byKey[STEP_META[i + 1].key] || {};
        nodes.push(h("span.p-arrow", { "aria-hidden": "true" }, next.status === "active" ? h("span.flow-dot", { style: { animationDelay: `${i * 0.3}s` } }) : null));
      }
    });
    pipeEl.replaceChildren(...nodes);
    const anyError = stats.some((s) => s.status === "error");
    pipePill.className = `pill ${anyError ? "pill-bad" : "pill-ok"}`;
    pipePill.replaceChildren(icon(anyError ? "triangle-alert" : "circle-check"), anyError ? "Agent errors" : "All Systems Active");
    const triage = byKey.triage || {};
    const full = (byKey.anomaly || {}).runs_total || 0;
    const closedPct = triage.runs_total ? ((triage.runs_total - full) / triage.runs_total) * 100 : 0;
    pipeFoot.replaceChildren(
      h("span", { title: "Share of events the Log Triage agent closed as benign (since server start, incl. backfill)" },
        h("b", `${closedPct.toFixed(1)}%`), " closed at triage"),
      h("span", { title: "Batches escalated through all five agents (since server start)" }, h("b", fmtInt(full)), " full-pipeline runs"),
      h("span", h("b", `${fmtInt(sys.ingest_rate_per_min)}`), " events/min live"));
  }

  function renderSeverity(sev) {
    const segs = SEVERITIES.map((s) => ({ label: s, value: sev.counts[s] || 0, color: SEV_COLOR[s] }));
    donut(donutEl, segs, { onSelect: (s) => ctx.navigate(`#/incidents?tab=alerts&severity=${s.label}`) });
    donutCenter.replaceChildren(h("b", compact(sev.total)), h("span", "Total"));
    legend.replaceChildren(...segs.map((s) => h("div.legend-row", legendSwatch(s.color), h("span", s.label),
      h("span.v", fmtInt(s.value), h("small", `(${sev.total ? Math.round((s.value / sev.total) * 100) : 0}%)`)))));
  }

  function renderMitre(top) {
    bars.replaceChildren(...(top.length ? top.map((t) => h("div.bar-row", { title: `${t.id} ${t.name}: ${t.alerts} alerts (${t.subs.join(", ")})` },
      h("span.lab", `${t.id} – ${t.name}`),
      h("div.bar-track", h("div.bar-fill", { style: { width: `${Math.max(2, t.pct)}%` } })),
      h("span.pct", `${t.pct}%`))) : [h("div.empty-state", "No techniques observed yet.")]));
  }

  function renderIncidents(list) {
    incBody.replaceChildren(...(list.length ? list.slice(0, 3).map((i) => h("tr", { on: { click: () => ctx.navigate(`#/incidents/${i.number}`) } },
      h("td.id", i.number), h("td.ellipsis", { title: i.title }, i.title), h("td", sevBadge(i.severity, true)),
      h("td", statusTag(i.status)), h("td.muted", { style: { whiteSpace: "nowrap" } }, shortAgo(i.updated_ts)))) :
      [h("tr", h("td", { colSpan: 5 }, h("div.empty-state", "No open incidents.")))]));
  }

  function renderPosture(p) {
    const lvl = p.level.replace(" ", "");
    postureCard.className = `card posture ${lvl}`;
    postureCard.innerHTML = postureWaves(lvl === "Healthy" ? "#2fd38c" : lvl === "Elevated" ? "#ff9126" : "#f0405f");   // static art
    postureCard.append(
      h("span.posture-ic", icon(lvl === "Healthy" ? "circle-check" : "triangle-alert")),
      h("div", h("h3", "Security Posture: ", h(`b.${lvl}`, p.level)), h("p", p.message),
        p.open_critical + p.open_high ? h("p", { style: { fontSize: "12.5px" } },
          `${p.open_critical} critical · ${p.open_high} high open · ${p.monitoring} in monitoring`) : null));
  }

  // ── data ─────────────────────────────────────────────────────────────────
  async function loadOverview() {
    lastOverview = Date.now();
    const ov = await ctx.api.overview();
    if (!alive) return;
    renderKpis(ov.kpis);
    renderAlerts(ov.recent_alerts);
    renderPipeline(ov.pipeline, ov.system);
    renderSeverity(ov.severity);
    renderMitre(ov.mitre_top);
    renderIncidents(ov.active_incidents);
    renderPosture(ov.posture);
    const sys = ov.system;
    backfillNote.textContent = sys.simulator && !sys.baseline_done
      ? `· backfilling ${sys.backfill_days}-day history ${Math.round(sys.baseline_progress * 100)}%` : "";
    ctx.touch();
  }
  async function loadSlow() {
    lastSlow = Date.now();
    trendEl.classList.add("loading");
    const [t, m] = await Promise.all([ctx.api.trend(range), ctx.api.threatMap("24h")]);
    if (!alive) return;
    trendEl.classList.remove("loading");
    renderTrend(t);
    renderMap(mapWrap, m, { onOrigin: (o) => ctx.navigate(`#/incidents?tab=alerts&q=${encodeURIComponent(o.ips[0] || o.city)}`) });
  }
  async function setRange(r) {
    range = r;
    seg.querySelectorAll("button").forEach((b) => { const on = b.textContent === r; b.classList.toggle("on", on); b.setAttribute("aria-selected", String(on)); });
    trendEl.classList.add("loading");
    const t = await ctx.api.trend(range);
    if (!alive) return;
    trendEl.classList.remove("loading");
    renderTrend(t);
  }

  const fail = (err) => console.error("overview load failed", err);
  loadOverview().catch(fail);
  loadSlow().catch(fail);

  const schedule = () => {
    if (pending) return;
    const wait = Math.max(0, 5000 - (Date.now() - lastOverview));
    pending = setTimeout(() => {
      pending = null;
      if (!alive) return;
      loadOverview().catch(fail);
      if (Date.now() - lastSlow > 30000) loadSlow().catch(fail);
    }, wait);
  };
  const timer = setInterval(() => { if (Date.now() - lastSlow > 60000) loadSlow().catch(fail); }, 20000);

  return {
    onEvent(type) {
      if (["alert", "incident", "incident_update", "tick", "poll"].includes(type)) schedule();
    },
    unmount() { alive = false; clearTimeout(pending); clearInterval(timer); },
  };
}
