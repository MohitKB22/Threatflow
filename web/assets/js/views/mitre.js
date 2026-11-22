// MITRE ATT&CK — techniques the correlation agent mapped, laid out by tactic.
import { h, icon, sevBadge, dateTime, fmtInt } from "../util.js";

export function mount(el, ctx) {
  let alive = true, win = "7d", selected = null;
  const seg = h("div.seg", ["24h", "7d", "30d"].map((w) => h("button", { class: w === win ? "on" : "", on: { click: () => { win = w; mark(); load(); } } }, w)));
  const mark = () => seg.querySelectorAll("button").forEach((b) => b.classList.toggle("on", b.textContent === win));
  const matrix = h("div.matrix");
  const summary = h("span.muted");
  const bars = h("div.bars");
  const side = h("div", h("div.empty-state", "Select a technique to list the alerts behind it."));

  el.append(
    h("div.page-head", h("div", h("h1", "MITRE ATT&CK"),
      h("p", "Techniques mapped by the Threat Correlation agent, grouped by tactic in kill-chain order.")), seg),
    h("div.card", { style: { marginBottom: "16px" } }, h("div.card-head", icon("waypoints", "head-ic"), h("h2", "Coverage matrix"), h("span.spacer"), summary), matrix),
    h("div.grid-2",
      h("div.card", h("div.card-head", icon("gauge", "head-ic"), h("h2", "Top techniques"), h("span.spacer"),
        h("span.muted", { style: { fontSize: "12.5px" } }, "share of alerts with a mapped technique; sub-techniques rolled up")), bars),
      h("div.card", side)));

  async function load() {
    matrix.classList.add("loading");
    const m = await ctx.api.mitre(win);
    if (!alive) return;
    matrix.classList.remove("loading");
    const max = Math.max(1, ...m.tactics.flatMap((t) => t.techniques.map((x) => x.alerts)));
    summary.textContent = `${fmtInt(m.total_alerts)} alerts with mapped techniques · last ${win}`;
    matrix.replaceChildren(...m.tactics.map((t) => h("div.tactic",
      h("h4", t.name, h("small", `${t.id} · ${fmtInt(t.alerts)} alert${t.alerts === 1 ? "" : "s"}`)),
      t.techniques.length ? t.techniques.map((x) => {
        const shade = 0.12 + 0.5 * (x.alerts / max);     // one hue, light→dark by count
        return h("button.tech", { class: selected === x.id ? "on" : "", style: { background: `rgba(47, 134, 255, ${shade.toFixed(2)})` },
          title: `${x.id} ${x.name}: ${x.alerts} alerts`, on: { click: () => pick(x) } },
          h("span.cnt", fmtInt(x.alerts)), h("b", x.id), h("span", x.name));
      }) : h("div.empty", "—"))));
    bars.replaceChildren(...(m.top.length ? m.top.map((t) => h("div.bar-row",
      h("span.lab", { title: t.subs.join(", ") }, `${t.id} – ${t.name}`),
      h("div.bar-track", h("div.bar-fill", { style: { width: `${Math.max(2, t.pct)}%` } })),
      h("span.pct", `${t.pct}%`))) : [h("div.empty-state", "No techniques in this window.")]));
  }

  async function pick(x) {
    selected = x.id;
    matrix.querySelectorAll(".tech").forEach((b) => b.classList.toggle("on", b.querySelector("b").textContent === x.id));
    side.replaceChildren(h("div.muted", "Loading…"));
    const res = await ctx.api.mitreAlerts(x.id, win);
    if (!alive) return;
    side.replaceChildren(
      h("div.card-head", h("h2", `${x.id} – ${x.name}`), h("span.spacer"),
        h("a.link", { href: x.url, target: "_blank", rel: "noopener noreferrer" }, "ATT&CK", icon("external-link"))),
      h("div.table-wrap", h("table.tbl.compact", h("thead", h("tr", ["Time", "Alert", "Severity", "Host"].map((c) => h("th", c)))),
        h("tbody", res.alerts.map((a) => h("tr", { on: { click: () => ctx.openAlert(a.id) } },
          h("td.muted", { style: { whiteSpace: "nowrap" } }, dateTime(a.ts)), h("td", a.title), h("td", sevBadge(a.severity, true)), h("td", a.host || "—")))))));
  }

  load().catch(console.error);
  return { onEvent() {}, unmount() { alive = false; } };
}
