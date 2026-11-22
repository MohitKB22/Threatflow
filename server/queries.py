"""Read models for the dashboard: everything here is derived from stored pipeline output."""

from __future__ import annotations

import json
import time
from collections import defaultdict
from typing import Dict, List, Optional

from agents.incident_report_agent import IncidentReportAgent

from .mitre import TACTICS, attack_url, parent_name
from .simulator import SITES
from .store import SEV_RANK, Store, incident_number, unpack

HOUR = 3600
DAY = 86400

RANGES = {
    "1h": (HOUR, 300),
    "24h": (DAY, HOUR),
    "7d": (7 * DAY, 6 * HOUR),
    "30d": (30 * DAY, DAY),
}
WINDOWS = {"1h": HOUR, "24h": DAY, "7d": 7 * DAY, "30d": 30 * DAY}

AGENT_INFO = {
    "triage": "Parses raw logs, extracts indicators (IPs, users, hosts, processes), classifies the event "
              "and decides whether to close, monitor or escalate.",
    "anomaly": "Runs 12 behavioural detectors over the event batch: brute force, spraying, impossible travel, "
               "PowerShell abuse, beaconing, exfiltration, credential dumping, lateral movement, DNS tunnelling…",
    "correlation": "Stitches anomalies and raw events into an ATT&CK kill chain, builds the timeline and "
                   "narrative, and infers attacker objectives.",
    "mitigation": "Produces P1/P2/P3 containment actions, short- and long-term remediation, detection rules "
                  "and a validation checklist.",
    "report": "Writes the incident report: executive summary, IOCs, timeline, MITRE mapping, impact, "
              "root-cause analysis and recommendations.",
}


def pct_change(cur: float, prev: float) -> Optional[float]:
    if prev <= 0:
        return None
    return round((cur - prev) / prev * 100, 1)


def _geo(raw: Optional[str]) -> Optional[Dict]:
    return json.loads(raw) if raw else None


def alert_row(r) -> Dict:
    d = dict(r)
    d.pop("result", None)
    d["geo"] = _geo(d.get("geo"))
    d["stages"] = json.loads(d["stages"]) if d.get("stages") else []
    if d.get("incident_id"):
        d["incident_number"] = incident_number(d["incident_id"])
    return d


def incident_row(r) -> Dict:
    d = dict(r)
    d["number"] = incident_number(d["id"])
    d.pop("schedule", None)
    if "geo" in d:
        d["geo"] = _geo(d.get("geo"))
    d["manual"] = bool(d.get("manual"))
    return d


class Queries:
    def __init__(self, store: Store, engine=None):
        self.store = store
        self.engine = engine

    # ── overview ────────────────────────────────────────────────────────────

    def overview(self, now: Optional[float] = None) -> Dict:
        now = now or time.time()
        start, prev_start = now - DAY, now - 2 * DAY
        cur, prev = self.store.rollup_sum(start, now), self.store.rollup_sum(prev_start, start)
        inc_cur, inc_prev = self.store.incident_counts(start, now), self.store.incident_counts(prev_start, start)
        spark = self.store.rollup_series(start, now, HOUR, ["events", "alerts"])
        inc_spark = self.store.incident_series(start, now, HOUR)

        kpis = {
            "total_events": {"value": cur["events"], "prev": prev["events"],
                             "change_pct": pct_change(cur["events"], prev["events"]),
                             "spark": [p["events"] for p in spark]},
            "threats_detected": {"value": cur["alerts"], "prev": prev["alerts"],
                                 "change_pct": pct_change(cur["alerts"], prev["alerts"]),
                                 "spark": [p["alerts"] for p in spark]},
            "critical_incidents": {"value": inc_cur["critical"], "prev": inc_prev["critical"],
                                   "change_pct": pct_change(inc_cur["critical"], inc_prev["critical"]),
                                   "spark": [p["critical"] for p in inc_spark]},
            "resolved": {"value": inc_cur["resolved"], "prev": inc_prev["resolved"],
                         "change_pct": pct_change(inc_cur["resolved"], inc_prev["resolved"]),
                         "spark": [p["resolved"] for p in inc_spark]},
        }
        severity = {
            "Critical": cur["sev_critical"], "High": cur["sev_high"], "Medium": cur["sev_medium"],
            "Low": cur["sev_low"] + cur["sev_info"],
        }
        recent, _ = self.store.list_alerts(limit=5, min_rank=SEV_RANK["Medium"])
        active, open_total = self.store.list_incidents(limit=5, open_only=True, order="updated")
        notif, _ = self.store.list_alerts(limit=12, min_rank=SEV_RANK["High"])

        return {
            "generated_at": now,
            "window": "24h",
            "kpis": kpis,
            "severity": {"total": sum(severity.values()), "counts": severity},
            "recent_alerts": [alert_row(r) for r in recent],
            "active_incidents": [incident_row(r) for r in active],
            "open_incidents": open_total,
            "mitre_top": self.mitre_top(start, now, limit=4),
            "posture": self.posture(),
            "pipeline": self.engine.stats.snapshot() if self.engine else [],
            "notifications": [alert_row(r) for r in notif],
            "system": self.engine.health() if self.engine else {"status": "Operational"},
        }

    def posture(self) -> Dict:
        """Healthy: nothing high-severity awaiting action. Elevated: containment in progress.
        At Risk: a critical incident that nobody has started containing yet."""
        counts = self.store.open_incident_counts()

        def n(sev: str, *statuses: str) -> int:
            return sum(counts.get(f"{sev}|{st}", 0) for st in statuses)

        open_crit = n("Critical", "Investigating", "Containment", "Monitoring")
        open_high = n("High", "Investigating", "Containment", "Monitoring")
        crit_uncontained = n("Critical", "Investigating")
        active = n("Critical", "Containment") + n("High", "Investigating", "Containment")
        if crit_uncontained:
            level = "At Risk"
            msg = f"{crit_uncontained} critical incident{'s' if crit_uncontained != 1 else ''} awaiting containment."
        elif active:
            level = "Elevated"
            msg = f"Containment in progress on {active} high-severity incident{'s' if active != 1 else ''}."
        else:
            level, msg = "Healthy", "No critical issues at the moment."
        return {"level": level, "message": msg, "open_critical": open_crit, "open_high": open_high,
                "monitoring": n("Critical", "Monitoring") + n("High", "Monitoring")}

    # ── trend & map ─────────────────────────────────────────────────────────

    def trend(self, rng: str, now: Optional[float] = None) -> Dict:
        now = now or time.time()
        span, step = RANGES.get(rng, RANGES["24h"])
        pts = self.store.rollup_series(now - span, now, step, ["events", "threat_events", "alerts"])
        peak = max(pts, key=lambda p: p["threat_events"]) if pts else None
        return {"range": rng, "step": step, "points": pts,
                "peak": peak if peak and peak["threat_events"] > 0 else None}

    def threat_map(self, window: str = "24h", now: Optional[float] = None) -> Dict:
        now = now or time.time()
        span = WINDOWS.get(window, DAY)
        origins: Dict[str, Dict] = {}
        arcs: Dict[tuple, Dict] = {}
        for r in self.store.geo_alerts(now - span, now):
            g = _geo(r["geo"])
            key = f"{g['city']}|{g['country']}"
            o = origins.setdefault(key, {"city": g["city"], "country": g["country"], "lat": g["lat"],
                                         "lon": g["lon"], "count": 0, "sev_rank": 0, "last_ts": r["ts"],
                                         "ips": set(), "simulated": g.get("simulated", False)})
            o["count"] += 1
            o["sev_rank"] = max(o["sev_rank"], r["sev_rank"])
            o["ips"].add(r["ext_ip"])
            site = r["target_site"]
            if site in SITES:
                a = arcs.setdefault((key, site), {"from": [g["lat"], g["lon"]],
                                                  "to": [SITES[site].lat, SITES[site].lon],
                                                  "count": 0, "sev_rank": 0, "site": site})
                a["count"] += 1
                a["sev_rank"] = max(a["sev_rank"], r["sev_rank"])
        sev_names = {v: k for k, v in SEV_RANK.items()}
        out_origins = []
        for o in sorted(origins.values(), key=lambda x: (-x["sev_rank"], -x["count"])):
            o["severity"] = sev_names[o.pop("sev_rank")]
            o["ips"] = sorted(o["ips"])[:5]
            out_origins.append(o)
        # draw the most significant arcs only
        top_arcs = sorted(arcs.values(), key=lambda a: (-a["sev_rank"], -a["count"]))[:14]
        for a in top_arcs:
            a["severity"] = sev_names[a.pop("sev_rank")]
        return {
            "window": window,
            "origins": out_origins,
            "arcs": top_arcs,
            "sites": [{"key": s.key, "name": s.name, "city": s.city, "lat": s.lat, "lon": s.lon}
                      for s in SITES.values()],
            "geo_simulated": True,
        }

    # ── MITRE ───────────────────────────────────────────────────────────────

    def mitre_top(self, start: float, end: float, limit: int = 4) -> List[Dict]:
        """Top parent techniques by share of alerts that have any mapped technique."""
        total = self.store.alerts_with_techniques(start, end)
        rows = sorted(self.store.parent_technique_counts(start, end), key=lambda r: -r["alerts"])[:limit]
        return [{
            "id": r["parent"],
            "name": parent_name(r["parent"], r["technique_name"] or ""),
            "alerts": r["alerts"],
            "pct": round(r["alerts"] / total * 100) if total else 0,
            "subs": sorted((r["subs"] or "").split(",")),
            "url": attack_url(r["parent"]),
        } for r in rows]

    def mitre_matrix(self, window: str = "7d", now: Optional[float] = None) -> Dict:
        now = now or time.time()
        span = WINDOWS.get(window, 7 * DAY)
        rows = self.store.technique_counts(now - span, now)
        by_tactic: Dict[str, List[Dict]] = defaultdict(list)
        for r in rows:
            tactic = r["tactic"] or "Unknown"
            by_tactic[tactic].append({
                "id": r["technique_id"], "name": r["technique_name"], "alerts": r["alerts"],
                "last_seen": r["last_seen"], "url": attack_url(r["technique_id"]),
            })
        tactics = []
        for tid, name in TACTICS:
            techs = sorted(by_tactic.get(name, []), key=lambda t: -t["alerts"])
            tactics.append({"id": tid, "name": name, "techniques": techs,
                            "alerts": sum(t["alerts"] for t in techs)})
        return {"window": window, "tactics": tactics,
                "total_alerts": self.store.alerts_with_techniques(now - span, now),
                "top": self.mitre_top(now - span, now, limit=8)}

    def technique_alerts(self, technique_id: str, window: str = "7d", limit: int = 50) -> List[Dict]:
        now = time.time()
        span = WINDOWS.get(window, 7 * DAY)
        rows = self.store._q(
            "SELECT a.id,a.ts,a.title,a.severity,a.host,a.ext_ip,a.incident_id,a.stages,a.geo,a.classification,"
            "a.disposition,a.scenario,a.origin,a.direction,a.target_site,a.user,a.event_count,a.anomaly_count,"
            "a.summary,a.confidence,a.pipeline_ms "
            "FROM alert_techniques t JOIN alerts a ON a.id=t.alert_id WHERE t.technique_id=? AND t.ts>=? "
            "ORDER BY t.ts DESC LIMIT ?", (technique_id, now - span, limit))
        return [alert_row(r) for r in rows]

    # ── details ─────────────────────────────────────────────────────────────

    def alert_detail(self, alert_id: int) -> Optional[Dict]:
        r = self.store.get_alert(alert_id)
        if r is None:
            return None
        d = alert_row(r)
        d["result"] = unpack(r["result"])
        d["events"] = [dict(e) for e in self.store.events_for_alert(alert_id)]
        return d

    def incident_detail(self, inc_id: int) -> Optional[Dict]:
        r = self.store.get_incident(inc_id)
        if r is None:
            return None
        d = incident_row(r)
        d["alert"] = self.alert_detail(r["alert_id"])
        d["history"] = [dict(h) for h in self.store.incident_history(inc_id)]
        d["markdown"] = self.render_report(d)
        return d

    @staticmethod
    def render_report(incident: Dict) -> str:
        """Re-render the Incident Report Agent's markdown with the live ID/status."""
        result = ((incident.get("alert") or {}).get("result") or {})
        report = json.loads(json.dumps(result.get("incident_report") or {}))
        if not report:
            return ""
        number = incident.get("number") or incident_number(incident["id"])
        report["incident_id"] = number
        overview = report.setdefault("incident_overview", {})
        overview["incident_id"] = number
        overview["status"] = incident.get("status", overview.get("status"))
        overview["severity"] = incident.get("severity", overview.get("severity"))
        summary = report.get("executive_summary", "")
        if "Current incident status:" in summary:
            head, _, tail = summary.partition("Current incident status:")
            tail_rest = tail.split(".", 1)[1] if "." in tail else ""
            report["executive_summary"] = f"{head}Current incident status: {overview['status']}.{tail_rest}"
        return IncidentReportAgent._to_markdown(report)

    # ── search ──────────────────────────────────────────────────────────────

    def search(self, q: str, limit: int = 8) -> Dict:
        q = q.strip()
        if not q:
            return {"q": q, "alerts": [], "incidents": [], "events": []}
        alerts, _ = self.store.list_alerts(limit=limit, q=q)
        incidents, _ = self.store.list_incidents(limit=limit, q=q)
        events = self.store.recent_events(limit=limit, q=q)
        return {"q": q,
                "alerts": [alert_row(r) for r in alerts],
                "incidents": [incident_row(r) for r in incidents],
                "events": [dict(e) for e in events]}

    # ── agents ──────────────────────────────────────────────────────────────

    def agents(self) -> Dict:
        stats = self.engine.stats.snapshot() if self.engine else []
        for s in stats:
            s["description"] = AGENT_INFO.get(s["key"], "")
        paths = self.engine.stats.path_counts() if self.engine else {}
        return {"agents": stats, "paths": paths,
                "orchestrator": {
                    "name": "SOCOrchestrator",
                    "description": "Sequences the five agents, closes benign events after triage, "
                                   "escalates severity across agents (including kill-chain escalation) "
                                   "and runs quality-control checks on the final output."}}
