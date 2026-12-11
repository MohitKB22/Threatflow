"""
Ingestion engine.

Every batch of telemetry — simulated or POSTed to /api/ingest — goes through
the real SOCOrchestrator. The engine only *records* what the pipeline decided:

* early-closed by triage            → counted as an event, nothing else
* not closed                        → an alert (title/severity/MITRE from the agents)
* alert severity High or Critical   → an incident (status workflow + report)

It also drives the simulator: a fast chronological backfill of alert-producing
traffic, a background backfill of the benign baseline (newest day first), and a
live loop that ticks every couple of seconds.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import random
import threading
import time
from collections import defaultdict, deque
from typing import Any, Dict, List, Optional, Tuple

from agents import SOCOrchestrator

from .bus import EventBus
from .config import Settings
from .mitre import TACTIC_ORDER
from .simulator import Batch, SimEvent, TelemetrySimulator, geo_for_ip
from .store import BUCKET, SEV_COLUMN, SEV_RANK, Store, incident_number

log = logging.getLogger("threatflow.engine")

INCIDENT_MIN_RANK = SEV_RANK["High"]
DAY = 86400.0
MAX_CATCHUP = 6 * 3600.0

# Pipeline steps as they appear in SOCOrchestrator.pipeline_log
STEPS = [
    ("triage", "Step 1: Log Triage", "Log Triage", "LogTriageAgent"),
    ("anomaly", "Step 2: Anomaly Detection", "Anomaly Detection", "AnomalyDetectionAgent"),
    ("correlation", "Step 3: Threat Correlation", "Threat Correlation", "ThreatCorrelationAgent"),
    ("mitigation", "Step 4: Mitigation Planning", "Mitigation Planning", "MitigationPlanningAgent"),
    ("report", "Step 5: Incident Report", "Report Generation", "IncidentReportAgent"),
]
STEP_BY_LOG_NAME = {s[1]: s[0] for s in STEPS}

ANOMALY_TITLES = {
    "Brute Force Authentication": "Brute Force Attack",
    "Password Spraying": "Password Spraying Attack",
    "Suspicious PowerShell Execution": "Suspicious PowerShell Activity",
    "C2 Beaconing": "C2 Beaconing Detected",
    "Potential Data Exfiltration": "Potential Data Exfiltration",
    "Lateral Movement": "Lateral Movement",
    "Impossible Travel": "Impossible Travel Sign-in",
    "Cloud Privilege Escalation": "Cloud IAM Privilege Escalation",
    "Credential Dumping": "Credential Dumping",
    "DNS Tunneling": "DNS Tunneling",
    "Privileged Group Modification": "Privileged Group Modification",
    "Off-Hours Activity": "Off-Hours Account Activity",
}
CLASSIFICATION_TITLES = {
    "Network": "Unusual Network Traffic",
    "Endpoint": "Suspicious Process Execution",
    "Malware": "Malware Detected",
    "Authentication": "Authentication Anomaly",
    "Cloud": "Suspicious Cloud Activity",
    "Privilege Management": "Privilege Change Detected",
    "Data Access": "Sensitive Data Access",
    "Unknown": "Unclassified Log Event",
}
BRUTE_FORCE_PREFIX = {"sshd": "SSH", "windows-security": "Windows Logon"}

ANALYST = "analyst (simulated)"
TRANSITION_NOTES = {
    "Containment": "Containment started from the mitigation plan{p1}.",
    "Monitoring": "Threat contained; monitoring affected assets for recurrence.",
    "Resolved": "Remediation validated against the plan's checklist; incident closed.",
}


# ──────────────────────────────────────────────────────────────────────────────
# Agent statistics
# ──────────────────────────────────────────────────────────────────────────────


class AgentStats:
    """Per-agent latency/throughput, fed from each pipeline_log."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.samples: Dict[str, deque] = {k: deque(maxlen=4000) for k, *_ in STEPS}
        self.runs: Dict[str, int] = defaultdict(int)
        self.errors: Dict[str, int] = defaultdict(int)
        self.last_run: Dict[str, float] = {}
        self.paths: Dict[str, int] = defaultdict(int)
        # wall-clock times of runs on LIVE traffic only (backfill work would inflate the rate)
        self.live_runs: Dict[str, deque] = {k: deque(maxlen=20000) for k, *_ in STEPS}

    def record(self, pipeline_log: List[Dict], path: str, live: bool = False) -> None:
        now = time.time()
        with self._lock:
            self.paths[path] += 1
            for entry in pipeline_log or []:
                key = STEP_BY_LOG_NAME.get(entry.get("step"))
                status = entry.get("status")
                if key is None or status == "starting":
                    continue
                ok = status == "success"
                self.samples[key].append((now, float(entry.get("elapsed_ms") or 0.0), ok))
                self.runs[key] += 1
                if live:
                    self.live_runs[key].append(now)
                if not ok:
                    self.errors[key] += 1
                self.last_run[key] = now

    def snapshot(self) -> List[Dict]:
        now = time.time()
        out = []
        with self._lock:
            for key, log_name, label, cls in STEPS:
                s = list(self.samples[key])
                recent = [t for t in self.live_runs[key] if t >= now - 60]
                lat = sorted(x[1] for x in s[-1000:])
                errs_5m = sum(1 for x in s if x[0] >= now - 300 and not x[2])
                last = self.last_run.get(key)
                out.append({
                    "key": key,
                    "label": label,
                    "agent": cls,
                    "runs_total": self.runs[key],
                    "errors_total": self.errors[key],
                    "runs_per_min": len(recent),
                    "avg_ms": round(sum(lat) / len(lat), 3) if lat else None,
                    "p95_ms": round(lat[int(0.95 * (len(lat) - 1))], 3) if lat else None,
                    "last_run": last,
                    "status": "error" if errs_5m else ("active" if last and now - last < 120 else "idle"),
                })
        return out

    def path_counts(self) -> Dict[str, int]:
        with self._lock:
            return dict(self.paths)

    # Persisted so a restart (with a persistent disk) keeps meaningful numbers.
    def dump(self, keep: int = 300) -> Dict:
        with self._lock:
            return {"runs": dict(self.runs), "errors": dict(self.errors), "paths": dict(self.paths),
                    "last_run": dict(self.last_run),
                    "samples": {k: [[t, ms, ok] for t, ms, ok in list(v)[-keep:]] for k, v in self.samples.items()}}

    def load(self, data: Optional[Dict]) -> None:
        if not data:
            return
        with self._lock:
            for name, target in (("runs", self.runs), ("errors", self.errors), ("paths", self.paths)):
                for k, v in (data.get(name) or {}).items():
                    target[k] += int(v)
            self.last_run.update({k: float(v) for k, v in (data.get("last_run") or {}).items()})
            for k, rows in (data.get("samples") or {}).items():
                if k in self.samples:
                    self.samples[k].extend((float(t), float(ms), bool(ok)) for t, ms, ok in rows)


# ──────────────────────────────────────────────────────────────────────────────
# Write buffer
# ──────────────────────────────────────────────────────────────────────────────


class IngestBuffer:
    def __init__(self) -> None:
        self.rows: List[Tuple] = []
        self.rollups: Dict[int, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self.live_events: List[Dict] = []
        self.alerts: List[Dict] = []
        self.incidents: List[Dict] = []

    def __len__(self) -> int:
        return len(self.rows) + len(self.rollups)

    def flush(self, store: Store) -> None:
        if self.rows or self.rollups:
            store.write_batch(self.rows, {b: dict(d) for b, d in self.rollups.items()})
        self.rows, self.rollups = [], defaultdict(lambda: defaultdict(int))


def _is_public(ip: Optional[str]) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if str(addr).startswith(("192.0.2.", "198.51.100.", "203.0.113.")):
        return True          # documentation ranges stand in for internet hosts in the simulator
    return addr.is_global


# ──────────────────────────────────────────────────────────────────────────────
# Engine
# ──────────────────────────────────────────────────────────────────────────────


class Engine:
    def __init__(self, settings: Settings, store: Store, bus: Optional[EventBus] = None):
        self.settings = settings
        self.store = store
        self.bus = bus or EventBus()
        self.sim = TelemetrySimulator(settings.baseline_events_per_hour, settings.threat_rate_multiplier)
        self.stats = AgentStats()
        self._orch_live = SOCOrchestrator()
        self._orch_backfill = SOCOrchestrator()
        self._orch_ingest = SOCOrchestrator()
        self._ingest_lock = threading.Lock()
        self._stop = threading.Event()
        self._threads: List[threading.Thread] = []
        self._ingested = deque(maxlen=5000)    # (wall_ts, n_events) of live batches, for the rate gauge
        self.stats.load(store.meta_get("agent_stats"))
        self.started_at = time.time()
        self.state: Dict[str, Any] = {
            "phase": "idle",                  # idle | backfill_threats | live
            "threats_backfilled": False,
            "baseline_progress": 0.0,
            "baseline_done": False,
            "last_tick": None,
            "pipeline_errors": 0,
        }

    # ── lifecycle ───────────────────────────────────────────────────────────

    def start(self) -> None:
        if not self.settings.simulate:
            self.state["phase"] = "live"
            self.state["threats_backfilled"] = True
            self.state["baseline_done"] = True
            return
        t = threading.Thread(target=self._bootstrap, name="threatflow-bootstrap", daemon=True)
        t.start()
        self._threads.append(t)

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=timeout)
        self.save_stats()

    def save_stats(self) -> None:
        try:
            self.store.meta_set("agent_stats", self.stats.dump())
        except Exception:                                      # noqa: BLE001 — best effort on shutdown
            log.warning("could not persist agent stats", exc_info=True)

    def wait_until_ready(self, timeout: float = 60.0) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            if self.state["threats_backfilled"]:
                return True
            time.sleep(0.05)
        return False

    # ── core: one batch through the pipeline ────────────────────────────────

    def process(self, batch: Batch, orch: SOCOrchestrator, buf: IngestBuffer, *,
                raw_since: float, origin: str = "simulator", now: Optional[float] = None,
                live: bool = False) -> Optional[Dict]:
        run = orch.run(batch.payload())
        out: Dict = run.get("result") or {}
        if run.get("status") != "success":
            self.state["pipeline_errors"] += 1
            log.warning("pipeline error: %s", run.get("error"))
            out = {"severity": "Medium", "pipeline_path": "error", "agent_outputs": {},
                   "executive_summary": f"Pipeline error: {run.get('error')}",
                   "quality_control_notes": [f"QC-FAIL: pipeline raised {run.get('error')}"]}
        path = out.get("pipeline_path", "full")
        self.stats.record(out.get("pipeline_log", []), path, live=live)

        triage = (out.get("agent_outputs") or {}).get("log_triage", {}) or {}
        classification = (triage.get("initial_assessment") or {}).get("classification", "Unknown")
        severity = out.get("severity") or triage.get("severity") or "Low"
        if severity not in SEV_RANK:
            severity = "Medium"
        closed = path == "early_close"
        disposition = "closed" if closed else str(triage.get("escalation_recommendation") or "Monitor").lower()

        alert = None
        if not closed:
            alert = self._create_alert(batch, out, severity, classification, disposition,
                                       origin, now or time.time(), buf)

        alert_id = alert["id"] if alert else None
        events = batch.events or [SimEvent(batch.ts, None, None, "ingest", batch.raw_log)]
        for ev in events:
            b = int(ev.ts // BUCKET * BUCKET)
            r = buf.rollups[b]
            r["events"] += 1
            if not closed:
                r["threat_events"] += 1
            if ev.ts >= raw_since:
                buf.rows.append((ev.ts, ev.site, ev.host, ev.source, ev.user, ev.src_ip, ev.dst_ip,
                                 ev.raw, classification, severity, disposition, alert_id))
                if live:
                    buf.live_events.append({
                        "ts": ev.ts, "site": ev.site, "host": ev.host, "source": ev.source,
                        "user": ev.user, "src_ip": ev.src_ip, "raw": ev.raw[:400],
                        "severity": severity, "classification": classification,
                        "disposition": disposition, "alert_id": alert_id})
        if alert:
            r = buf.rollups[int(batch.ts // BUCKET * BUCKET)]
            r["alerts"] += 1
            r[SEV_COLUMN[severity]] += 1
        if live:
            self._ingested.append((time.time(), len(events)))
        return alert

    # ── alert / incident derivation ─────────────────────────────────────────

    def _create_alert(self, batch: Batch, out: Dict, severity: str, classification: str,
                      disposition: str, origin: str, now: float, buf: IngestBuffer) -> Dict:
        outputs = out.get("agent_outputs") or {}
        triage = outputs.get("log_triage", {}) or {}
        anomalies = (outputs.get("anomaly_detection") or {}).get("detected_anomalies", []) or []
        correlated = (outputs.get("threat_correlation") or {}).get("correlated_events", []) or []
        indicators = triage.get("extracted_indicators", {}) or {}
        stages = sorted({c.get("attack_stage") for c in correlated
                         if c.get("attack_stage") and c.get("attack_stage") != "Unknown"},
                        key=lambda s: TACTIC_ORDER.get(s, 99))

        title = self._title(batch, anomalies, classification, triage, stages)
        ext_ip = batch.ext_ip
        if not ext_ip:
            for cand in (indicators.get("source_ip"), indicators.get("destination_ip")):
                if _is_public(cand):
                    ext_ip = cand
                    break
        first = batch.events[0] if batch.events else None
        host = batch.target_host or indicators.get("hostname") or (first.host if first else None)
        user = indicators.get("username") or next((e.user for e in batch.events if e.user), None)
        rank = SEV_RANK[severity]
        summary = out.get("executive_summary") if rank >= INCIDENT_MIN_RANK else triage.get("event_summary")
        pipeline_ms = round(float(out.get("pipeline_elapsed_sec") or 0) * 1000, 3)

        alert = {
            "ts": batch.ts, "title": title, "severity": severity, "classification": classification,
            "disposition": disposition, "scenario": batch.scenario or None, "origin": origin,
            "ext_ip": ext_ip, "direction": batch.direction, "geo": geo_for_ip(ext_ip),
            "target_site": batch.target_site, "host": host, "user": user,
            "event_count": len(batch.events) or 1, "anomaly_count": len(anomalies), "stages": stages,
            "summary": summary or out.get("executive_summary"), "confidence": out.get("confidence"),
            "pipeline_ms": pipeline_ms, "result": self._slim(out),
        }
        alert_id = self.store.insert_alert(alert, out.get("mitre_attack_mapping", []) or [])
        alert["id"] = alert_id
        alert.pop("result")
        if rank >= INCIDENT_MIN_RANK:
            p1 = ((out.get("recommended_actions") or {}).get("P1") or [None])[0]
            alert["incident"] = self._open_incident(alert_id, batch.ts, title, severity, now, origin, p1)
            buf.incidents.append(alert["incident"])
        buf.alerts.append(alert)
        return alert

    @staticmethod
    def _title(batch: Batch, anomalies: List[Dict], classification: str, triage: Dict,
               stages: List[str]) -> str:
        if len(stages) >= 4:
            return f"Multi-Stage Intrusion ({stages[0]} → {stages[-1]})"
        if anomalies:
            order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
            primary = max(anomalies, key=lambda a: (
                order.get(str(a.get("risk", "")).lower(), 0),
                a.get("anomaly_type") != "Off-Hours Activity",
                float(a.get("confidence") or 0)))
            atype = primary.get("anomaly_type", "Anomaly")
            title = ANOMALY_TITLES.get(atype, atype)
            if atype == "Brute Force Authentication":
                src = batch.events[0].source if batch.events else None
                prefix = BRUTE_FORCE_PREFIX.get(src or "")
                if prefix:
                    title = f"{prefix} {title}"
            return title
        noise = (triage.get("initial_assessment") or {}).get("noise_level")
        if classification == "Network" and noise == "Benign":
            return "Blocked Network Connection"
        return CLASSIFICATION_TITLES.get(classification, f"{classification} Event")

    @staticmethod
    def _slim(out: Dict) -> Dict:
        """Drop bulky duplicates before persisting (markdown is re-rendered on demand)."""
        slim = dict(out)
        outputs = dict(slim.get("agent_outputs") or {})
        corr = dict(outputs.get("threat_correlation") or {})
        if corr.get("correlated_events"):
            corr["correlated_events"] = [{k: v for k, v in c.items() if k != "original"}
                                         for c in corr["correlated_events"]]
            outputs["threat_correlation"] = corr
        slim["agent_outputs"] = outputs
        report = dict(slim.get("incident_report") or {})
        report.pop("markdown_report", None)
        slim["incident_report"] = report
        return slim

    def _schedule(self, created: float, severity: str, key: int) -> Dict[str, float]:
        rng = random.Random(int(hashlib.md5(f"{created:.3f}:{key}".encode()).hexdigest()[:12], 16))
        if severity == "Critical":
            contain = created + rng.uniform(10, 45) * 60
            monitor = contain + rng.uniform(1.0, 4.0) * 3600
            resolve = monitor + rng.uniform(3.0, 14.0) * 3600
        else:
            contain = created + rng.uniform(8, 40) * 60
            monitor = contain + rng.uniform(0.5, 2.5) * 3600
            resolve = monitor + rng.uniform(1.5, 7.0) * 3600
        return {"Containment": contain, "Monitoring": monitor, "Resolved": resolve}

    def _open_incident(self, alert_id: int, created: float, title: str, severity: str,
                       now: float, origin: str, p1: Optional[str]) -> Dict:
        history = [(created, None, "Investigating", "SOC Orchestrator",
                    "Opened automatically: pipeline severity at or above High.")]
        status, schedule = "Investigating", None
        if self.settings.simulate_analyst and origin == "simulator":
            schedule = self._schedule(created, severity, alert_id)
            schedule["p1"] = p1
            prev = "Investigating"
            for st in ("Containment", "Monitoring", "Resolved"):
                if schedule[st] <= now:
                    history.append((schedule[st], prev, st, ANALYST, self._note(st, p1)))
                    prev = status = st
        inc_id = self.store.insert_incident(alert_id, created, title, severity, schedule, status, history)
        return {"id": inc_id, "number": incident_number(inc_id), "title": title, "severity": severity,
                "status": status, "created_ts": created, "alert_id": alert_id}

    @staticmethod
    def _note(status: str, p1: Optional[str]) -> str:
        p1_txt = f" (P1: {p1.rstrip('.')})" if p1 else ""
        return TRANSITION_NOTES[status].format(p1=p1_txt)

    def analyst_step(self, now: Optional[float] = None) -> List[Dict]:
        """Advance simulated analyst workflow for incidents whose next step is due."""
        now = now or time.time()
        updates = []
        for row in self.store.due_incident_transitions(now):
            sched = json.loads(row["schedule"])
            order = ["Investigating", "Containment", "Monitoring", "Resolved"]
            cur = order.index(row["status"]) if row["status"] in order else 0
            for st in order[cur + 1:]:
                ts = sched.get(st)
                if ts is None or ts > now:
                    break
                inc = self.store.set_incident_status(row["id"], st, ts, ANALYST, self._note(st, sched.get("p1")))
                if inc:
                    updates.append({"id": inc["id"], "number": incident_number(inc["id"]),
                                    "status": st, "severity": inc["severity"], "title": inc["title"],
                                    "updated_ts": ts})
        for u in updates:
            self.bus.publish("incident_update", u)
        return updates

    # ── external ingest ─────────────────────────────────────────────────────

    def ingest_external(self, raw_log: str, events: List[Dict], source: str = "api") -> Dict:
        now = time.time()
        evs = [SimEvent(now, e.get("host") or e.get("hostname"), None, source,
                        raw_log if i == 0 else str(e)[:2000], e.get("user"),
                        e.get("src_ip"), e.get("dst_ip"), fields=e)
               for i, e in enumerate(events)]
        if not evs:
            evs = [SimEvent(now, None, None, source, raw_log)]
        batch = Batch("", "external", now, raw_log, evs)
        buf = IngestBuffer()
        with self._ingest_lock:
            alert = self.process(batch, self._orch_ingest, buf, raw_since=0, origin="ingest", now=now, live=True)
        buf.flush(self.store)
        self._publish(buf)
        return {"events": len(evs), "alert": alert}

    # ── simulator threads ───────────────────────────────────────────────────

    def _rng(self, *parts: Any) -> random.Random:
        if self.settings.seed is None:
            return random.Random()
        h = hashlib.md5(":".join(str(p) for p in (self.settings.seed, *parts)).encode()).hexdigest()
        return random.Random(int(h[:16], 16))

    def _bootstrap(self) -> None:
        try:
            origin_ts = self.store.meta_get("sim_origin")
            if origin_ts is None:
                origin_ts = time.time()
                self.store.meta_set("sim_origin", origin_ts)
            start = origin_ts - self.settings.backfill_days * DAY
            retention = self.settings.raw_retention_hours * 3600
            raw_since = max(start, origin_ts - retention)

            # Phase A — every alert-producing batch, oldest first (fast; incidents are
            # numbered chronologically and the dashboard is complete right away).
            if not self.store.meta_get("threats_done", False):
                self.state["phase"] = "backfill_threats"
                rng = self._rng("threats")
                t = start
                while t < origin_ts and not self._stop.is_set():
                    t2 = min(origin_ts, t + DAY)
                    buf = IngestBuffer()
                    for b in self.sim.threats(t, t2, rng):
                        self.process(b, self._orch_backfill, buf, raw_since=raw_since, now=origin_ts)
                    buf.flush(self.store)
                    t = t2
                self.store.meta_set("threats_done", True)
            self.state["threats_backfilled"] = True
            self.analyst_step()

            live = threading.Thread(target=self._live_loop, name="threatflow-live", daemon=True)
            live.start()
            self._threads.append(live)
            self.state["phase"] = "live"

            # Phase B — benign baseline, newest hour first (charts fill in leftwards).
            done_until = self.store.meta_get("baseline_done_until", origin_ts)
            total = origin_ts - start
            while done_until > start and not self._stop.is_set():
                block_start = max(start, done_until - 3600)
                buf = IngestBuffer()
                for b in self.sim.benign(block_start, done_until, self._rng("baseline", int(block_start))):
                    self.process(b, self._orch_backfill, buf, raw_since=raw_since, now=origin_ts)
                buf.flush(self.store)
                done_until = block_start
                self.store.meta_set("baseline_done_until", done_until)
                self.state["baseline_progress"] = round((origin_ts - done_until) / total, 4) if total else 1.0
                time.sleep(0.002)   # let API threads in
            if done_until <= start:
                self.state["baseline_done"] = True
                self.state["baseline_progress"] = 1.0
                self.save_stats()
        except Exception:                                      # noqa: BLE001
            log.exception("bootstrap failed")
            self.state["phase"] = "error"

    def _live_loop(self) -> None:
        last = self.store.meta_get("live_until") or self.store.meta_get("sim_origin") or time.time()
        next_analyst = next_prune = 0.0
        next_stats = time.time() + 60
        while not self._stop.wait(0.2):
            try:
                now = time.time()
                if now - last > MAX_CATCHUP:
                    last = now - MAX_CATCHUP
                if now - last >= self.settings.tick_seconds:
                    self.tick(last, now)
                    last = now
                    self.store.meta_set("live_until", now)
                if self.settings.simulate_analyst and now >= next_analyst:
                    self.analyst_step(now)
                    next_analyst = now + 10
                if now >= next_prune:
                    self.store.prune_events(now - self.settings.raw_retention_hours * 3600)
                    next_prune = now + 600
                if now >= next_stats:
                    self.save_stats()
                    next_stats = now + 60
            except Exception:                                  # noqa: BLE001
                log.exception("live tick failed")
                time.sleep(1)

    def tick(self, start: float, end: float) -> IngestBuffer:
        """Simulate and ingest [start, end); publishes live updates."""
        rng = self._rng("live", round(start, 3))
        batches = self.sim.benign(start, end, rng) + self.sim.threats(start, end, rng)
        batches.sort(key=lambda b: b.ts)
        buf = IngestBuffer()
        raw_since = end - self.settings.raw_retention_hours * 3600
        for b in batches:
            self.process(b, self._orch_live, buf, raw_since=raw_since, now=end, live=True)
        buf.flush(self.store)
        self.state["last_tick"] = end
        self._publish(buf)
        return buf

    def _publish(self, buf: IngestBuffer) -> None:
        if buf.live_events:
            self.bus.publish("events", buf.live_events[-100:])
        for a in buf.alerts:
            self.bus.publish("alert", a)
        for inc in buf.incidents:
            self.bus.publish("incident", inc)
        self.bus.publish("tick", {"ts": time.time(), "events": len(buf.live_events),
                                  "alerts": len(buf.alerts), "incidents": len(buf.incidents)})

    # ── health ──────────────────────────────────────────────────────────────

    def ingest_rate_per_min(self) -> float:
        now = time.time()
        return float(sum(n for t, n in self._ingested if t >= now - 60))

    def health(self) -> Dict:
        now = time.time()
        last_tick = self.state["last_tick"]
        if self.state["phase"] == "error":
            status = "Degraded"
        elif self.settings.simulate and not self.state["threats_backfilled"]:
            status = "Starting"
        elif self.settings.simulate and last_tick and now - last_tick > max(30, 10 * self.settings.tick_seconds):
            status = "Degraded"
        elif any(a["status"] == "error" for a in self.stats.snapshot()):
            status = "Degraded"
        else:
            status = "Operational"
        return {
            "status": status,
            "phase": self.state["phase"],
            "simulator": self.settings.simulate,
            "analyst_simulation": self.settings.simulate_analyst,
            "threats_backfilled": self.state["threats_backfilled"],
            "baseline_progress": self.state["baseline_progress"],
            "baseline_done": self.state["baseline_done"],
            "backfill_days": self.settings.backfill_days,
            "last_tick": last_tick,
            "uptime_sec": round(now - self.started_at, 1),
            "ingest_rate_per_min": self.ingest_rate_per_min(),
            "pipeline_errors": self.state["pipeline_errors"],
            "subscribers": self.bus.subscriber_count,
            "ingest_enabled": bool(self.settings.ingest_api_key),
        }
