"""
SQLite persistence for events, alerts, incidents and 5-minute roll-ups.

One connection guarded by an RLock: the workload is a single simulator writer
plus light API reads, which SQLite (WAL mode) handles comfortably.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import zlib
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

BUCKET = 300  # seconds per roll-up bucket

SEVERITIES = ["Informational", "Low", "Medium", "High", "Critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
STATUSES = ["Investigating", "Containment", "Monitoring", "Resolved"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id             INTEGER PRIMARY KEY,
    ts             REAL NOT NULL,
    site           TEXT,
    host           TEXT,
    source         TEXT,
    user           TEXT,
    src_ip         TEXT,
    dst_ip         TEXT,
    raw            TEXT NOT NULL,
    classification TEXT,
    severity       TEXT,
    disposition    TEXT,
    alert_id       INTEGER
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_alert ON events(alert_id);

CREATE TABLE IF NOT EXISTS alerts (
    id             INTEGER PRIMARY KEY,
    ts             REAL NOT NULL,
    title          TEXT NOT NULL,
    severity       TEXT NOT NULL,
    sev_rank       INTEGER NOT NULL,
    classification TEXT,
    disposition    TEXT,
    scenario       TEXT,
    origin         TEXT,             -- simulator | ingest
    ext_ip         TEXT,
    direction      TEXT,
    geo            TEXT,             -- JSON {city,country,lat,lon,simulated}
    target_site    TEXT,
    host           TEXT,
    user           TEXT,
    event_count    INTEGER,
    anomaly_count  INTEGER,
    stages         TEXT,             -- JSON list
    summary        TEXT,
    confidence     TEXT,
    pipeline_ms    REAL,
    incident_id    INTEGER,
    result         BLOB              -- zlib(JSON) full orchestrator output
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);

CREATE TABLE IF NOT EXISTS alert_techniques (
    alert_id       INTEGER NOT NULL,
    ts             REAL NOT NULL,
    technique_id   TEXT NOT NULL,
    technique_name TEXT,
    tactic         TEXT
);
CREATE INDEX IF NOT EXISTS idx_at_ts ON alert_techniques(ts);

CREATE TABLE IF NOT EXISTS incidents (
    id            INTEGER PRIMARY KEY,
    alert_id      INTEGER NOT NULL,
    created_ts    REAL NOT NULL,
    updated_ts    REAL NOT NULL,
    title         TEXT NOT NULL,
    severity      TEXT NOT NULL,
    sev_rank      INTEGER NOT NULL,
    status        TEXT NOT NULL,
    manual        INTEGER NOT NULL DEFAULT 0,
    schedule      TEXT,             -- JSON {Containment: ts, Monitoring: ts, Resolved: ts}
    resolved_ts   REAL
);
CREATE INDEX IF NOT EXISTS idx_inc_created ON incidents(created_ts);
CREATE INDEX IF NOT EXISTS idx_inc_status ON incidents(status);

CREATE TABLE IF NOT EXISTS incident_history (
    id          INTEGER PRIMARY KEY,
    incident_id INTEGER NOT NULL,
    ts          REAL NOT NULL,
    from_status TEXT,
    to_status   TEXT NOT NULL,
    actor       TEXT NOT NULL,
    note        TEXT
);
CREATE INDEX IF NOT EXISTS idx_hist_inc ON incident_history(incident_id);

CREATE TABLE IF NOT EXISTS rollup (
    bucket        INTEGER PRIMARY KEY,
    events        INTEGER NOT NULL DEFAULT 0,
    threat_events INTEGER NOT NULL DEFAULT 0,
    alerts        INTEGER NOT NULL DEFAULT 0,
    sev_info      INTEGER NOT NULL DEFAULT 0,
    sev_low       INTEGER NOT NULL DEFAULT 0,
    sev_medium    INTEGER NOT NULL DEFAULT 0,
    sev_high      INTEGER NOT NULL DEFAULT 0,
    sev_critical  INTEGER NOT NULL DEFAULT 0
);
"""

SEV_COLUMN = {"Informational": "sev_info", "Low": "sev_low", "Medium": "sev_medium",
              "High": "sev_high", "Critical": "sev_critical"}
ROLLUP_COLS = ["events", "threat_events", "alerts", "sev_info", "sev_low", "sev_medium",
               "sev_high", "sev_critical"]


def pack(obj: Any) -> bytes:
    return zlib.compress(json.dumps(obj, default=str, separators=(",", ":")).encode(), 6)


def unpack(blob: Optional[bytes]) -> Any:
    if not blob:
        return None
    return json.loads(zlib.decompress(blob).decode())


def incident_number(incident_id: int) -> str:
    return f"INC-{1000 + int(incident_id)}"


def parse_incident_number(ref: str) -> Optional[int]:
    ref = str(ref).strip().upper()
    if ref.startswith("INC-"):
        ref = ref[4:]
    if not ref.isdigit():
        return None
    n = int(ref)
    return n - 1000 if n >= 1000 else n


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


class Store:
    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            if path != ":memory:":
                self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
            self._db.executescript(SCHEMA)

    # ── low level ───────────────────────────────────────────────────────────

    def _q(self, sql: str, args: Sequence = ()) -> List[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def _one(self, sql: str, args: Sequence = ()) -> Optional[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchone()

    def _exec(self, sql: str, args: Sequence = ()) -> int:
        with self._lock:
            cur = self._db.execute(sql, args)
            return cur.lastrowid

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ── meta ────────────────────────────────────────────────────────────────

    def meta_get(self, key: str, default: Any = None) -> Any:
        row = self._one("SELECT value FROM meta WHERE key=?", (key,))
        return json.loads(row["value"]) if row else default

    def meta_set(self, key: str, value: Any) -> None:
        self._exec("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                   (key, json.dumps(value)))

    # ── writes ──────────────────────────────────────────────────────────────

    def write_batch(self, events: Iterable[Tuple], rollups: Dict[int, Dict[str, int]]) -> None:
        """Insert raw event rows and add roll-up deltas in one transaction."""
        with self._lock:
            self._db.execute("BEGIN")
            try:
                self._db.executemany(
                    "INSERT INTO events(ts,site,host,source,user,src_ip,dst_ip,raw,classification,"
                    "severity,disposition,alert_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", list(events))
                for bucket, d in rollups.items():
                    vals = [d.get(c, 0) for c in ROLLUP_COLS]
                    self._db.execute(
                        f"INSERT INTO rollup(bucket,{','.join(ROLLUP_COLS)}) VALUES(?,{','.join('?' * len(ROLLUP_COLS))}) "
                        f"ON CONFLICT(bucket) DO UPDATE SET "
                        + ",".join(f"{c}={c}+excluded.{c}" for c in ROLLUP_COLS),
                        [bucket, *vals])
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def insert_alert(self, a: Dict, techniques: List[Dict]) -> int:
        with self._lock:
            self._db.execute("BEGIN")
            try:
                cur = self._db.execute(
                    "INSERT INTO alerts(ts,title,severity,sev_rank,classification,disposition,scenario,origin,"
                    "ext_ip,direction,geo,target_site,host,user,event_count,anomaly_count,stages,summary,"
                    "confidence,pipeline_ms,result) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (a["ts"], a["title"], a["severity"], SEV_RANK.get(a["severity"], 0), a.get("classification"),
                     a.get("disposition"), a.get("scenario"), a.get("origin", "simulator"), a.get("ext_ip"),
                     a.get("direction"), json.dumps(a["geo"]) if a.get("geo") else None, a.get("target_site"),
                     a.get("host"), a.get("user"), a.get("event_count", 1), a.get("anomaly_count", 0),
                     json.dumps(a.get("stages", [])), a.get("summary"), a.get("confidence"),
                     a.get("pipeline_ms"), pack(a["result"])))
                alert_id = cur.lastrowid
                self._db.executemany(
                    "INSERT INTO alert_techniques(alert_id,ts,technique_id,technique_name,tactic) VALUES(?,?,?,?,?)",
                    [(alert_id, a["ts"], t["technique_id"], t.get("technique_name"), t.get("attack_stage"))
                     for t in techniques if t.get("technique_id") and t["technique_id"] != "T0000"])
                self._db.execute("COMMIT")
                return alert_id
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def insert_incident(self, alert_id: int, created_ts: float, title: str, severity: str,
                        schedule: Optional[Dict[str, float]], status: str = "Investigating",
                        history: Optional[List[Tuple[float, Optional[str], str, str, Optional[str]]]] = None) -> int:
        with self._lock:
            self._db.execute("BEGIN")
            try:
                updated = max([created_ts] + [h[0] for h in (history or [])])
                resolved = next((h[0] for h in (history or []) if h[2] == "Resolved"), None)
                cur = self._db.execute(
                    "INSERT INTO incidents(alert_id,created_ts,updated_ts,title,severity,sev_rank,status,manual,"
                    "schedule,resolved_ts) VALUES(?,?,?,?,?,?,?,0,?,?)",
                    (alert_id, created_ts, updated, title, severity, SEV_RANK.get(severity, 0), status,
                     json.dumps(schedule) if schedule else None, resolved))
                inc_id = cur.lastrowid
                self._db.execute("UPDATE alerts SET incident_id=? WHERE id=?", (inc_id, alert_id))
                self._db.executemany(
                    "INSERT INTO incident_history(incident_id,ts,from_status,to_status,actor,note) VALUES(?,?,?,?,?,?)",
                    [(inc_id, *h) for h in (history or [])])
                self._db.execute("COMMIT")
                return inc_id
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def set_incident_status(self, inc_id: int, status: str, ts: float, actor: str,
                            note: Optional[str] = None, manual: bool = False) -> Optional[Dict]:
        with self._lock:
            row = self._db.execute("SELECT * FROM incidents WHERE id=?", (inc_id,)).fetchone()
            if row is None:
                return None
            if row["status"] == status and not note:
                return dict(row)
            resolved_ts = ts if status == "Resolved" else None
            self._db.execute("BEGIN")
            try:
                self._db.execute(
                    "UPDATE incidents SET status=?, updated_ts=?, resolved_ts=?, manual=MAX(manual, ?) WHERE id=?",
                    (status, ts, resolved_ts, 1 if manual else 0, inc_id))
                self._db.execute(
                    "INSERT INTO incident_history(incident_id,ts,from_status,to_status,actor,note) VALUES(?,?,?,?,?,?)",
                    (inc_id, ts, row["status"], status, actor, note))
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
            return dict(self._db.execute("SELECT * FROM incidents WHERE id=?", (inc_id,)).fetchone())

    def due_incident_transitions(self, now: float) -> List[sqlite3.Row]:
        return self._q("SELECT * FROM incidents WHERE manual=0 AND status!='Resolved' AND schedule IS NOT NULL")

    def prune_events(self, before_ts: float) -> int:
        with self._lock:
            return self._db.execute("DELETE FROM events WHERE ts < ?", (before_ts,)).rowcount

    # ── reads: dashboard aggregates ─────────────────────────────────────────

    def rollup_sum(self, start: float, end: float) -> Dict[str, int]:
        row = self._one(
            f"SELECT {','.join(f'COALESCE(SUM({c}),0) AS {c}' for c in ROLLUP_COLS)} FROM rollup "
            "WHERE bucket >= ? AND bucket < ?", (int(start), int(end)))
        return {c: int(row[c]) for c in ROLLUP_COLS}

    def rollup_series(self, start: float, end: float, step: int, cols: Sequence[str]) -> List[Dict]:
        """Sum roll-up columns into fixed `step`-second buckets covering [start, end)."""
        start = int(start // step * step)
        rows = self._q(
            f"SELECT (bucket - ?) / ? AS idx, {','.join(f'SUM({c}) AS {c}' for c in cols)} FROM rollup "
            "WHERE bucket >= ? AND bucket < ? GROUP BY idx", (start, step, start, int(end)))
        by_idx = {int(r["idx"]): r for r in rows}
        n = int((end - start + step - 1) // step)
        out = []
        for i in range(n):
            r = by_idx.get(i)
            out.append({"t": start + i * step, **{c: int(r[c]) if r else 0 for c in cols}})
        return out

    def incident_counts(self, start: float, end: float) -> Dict[str, int]:
        row = self._one(
            "SELECT "
            " SUM(CASE WHEN created_ts>=? AND created_ts<? THEN 1 ELSE 0 END) AS created,"
            " SUM(CASE WHEN created_ts>=? AND created_ts<? AND severity='Critical' THEN 1 ELSE 0 END) AS critical,"
            " SUM(CASE WHEN resolved_ts>=? AND resolved_ts<? THEN 1 ELSE 0 END) AS resolved"
            " FROM incidents", (start, end, start, end, start, end))
        return {k: int(row[k] or 0) for k in ("created", "critical", "resolved")}

    def incident_series(self, start: float, end: float, step: int) -> List[Dict]:
        start = int(start // step * step)
        n = int((end - start + step - 1) // step)
        crit = {int(r["idx"]): r["n"] for r in self._q(
            "SELECT CAST((created_ts - ?) / ? AS INTEGER) AS idx, COUNT(*) AS n FROM incidents "
            "WHERE severity='Critical' AND created_ts>=? AND created_ts<? GROUP BY idx", (start, step, start, end))}
        res = {int(r["idx"]): r["n"] for r in self._q(
            "SELECT CAST((resolved_ts - ?) / ? AS INTEGER) AS idx, COUNT(*) AS n FROM incidents "
            "WHERE resolved_ts>=? AND resolved_ts<? GROUP BY idx", (start, step, start, end))}
        return [{"t": start + i * step, "critical": crit.get(i, 0), "resolved": res.get(i, 0)} for i in range(n)]

    def technique_counts(self, start: float, end: float) -> List[sqlite3.Row]:
        """Per (technique, tactic): one technique can serve several ATT&CK tactics (e.g. T1078)."""
        return self._q(
            "SELECT technique_id, MIN(technique_name) AS technique_name, tactic, "
            "COUNT(DISTINCT alert_id) AS alerts, MAX(ts) AS last_seen FROM alert_techniques "
            "WHERE ts>=? AND ts<? GROUP BY technique_id, tactic", (start, end))

    def parent_technique_counts(self, start: float, end: float) -> List[sqlite3.Row]:
        """Distinct alerts per parent technique (T1110.001 and T1110.003 both count toward T1110)."""
        return self._q(
            "SELECT substr(technique_id, 1, instr(technique_id || '.', '.') - 1) AS parent, "
            "MIN(technique_name) AS technique_name, COUNT(DISTINCT alert_id) AS alerts, "
            "GROUP_CONCAT(DISTINCT technique_id) AS subs FROM alert_techniques "
            "WHERE ts>=? AND ts<? GROUP BY parent", (start, end))

    def alerts_with_techniques(self, start: float, end: float) -> int:
        row = self._one("SELECT COUNT(DISTINCT alert_id) AS n FROM alert_techniques WHERE ts>=? AND ts<?",
                        (start, end))
        return int(row["n"] or 0)

    def geo_alerts(self, start: float, end: float) -> List[sqlite3.Row]:
        return self._q(
            "SELECT id, ts, title, severity, sev_rank, ext_ip, direction, geo, target_site FROM alerts "
            "WHERE ts>=? AND ts<? AND geo IS NOT NULL ORDER BY ts DESC", (start, end))

    # ── reads: lists ────────────────────────────────────────────────────────

    def recent_events(self, limit: int = 100, before_id: Optional[int] = None,
                      severity: Optional[str] = None, disposition: Optional[str] = None,
                      q: Optional[str] = None, since_ts: Optional[float] = None) -> List[sqlite3.Row]:
        where, args = [], []
        if before_id:
            where.append("id < ?"); args.append(before_id)
        if severity:
            where.append("severity = ?"); args.append(severity)
        if disposition:
            where.append("disposition = ?"); args.append(disposition)
        if since_ts:
            where.append("ts >= ?"); args.append(since_ts)
        if q:
            where.append("(raw LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\' OR user LIKE ? ESCAPE '\\' "
                         "OR src_ip LIKE ? ESCAPE '\\')")
            args += [_like(q)] * 4
        sql = "SELECT * FROM events" + (" WHERE " + " AND ".join(where) if where else "")
        sql += " ORDER BY ts DESC, id DESC LIMIT ?"
        return self._q(sql, (*args, limit))

    def events_for_alert(self, alert_id: int, limit: int = 200) -> List[sqlite3.Row]:
        return self._q("SELECT * FROM events WHERE alert_id=? ORDER BY ts LIMIT ?", (alert_id, limit))

    def list_alerts(self, limit: int = 50, offset: int = 0, min_rank: int = 0,
                    severity: Optional[str] = None, q: Optional[str] = None,
                    since_ts: Optional[float] = None) -> Tuple[List[sqlite3.Row], int]:
        where, args = ["sev_rank >= ?"], [min_rank]
        if severity:
            where.append("severity = ?"); args.append(severity)
        if since_ts:
            where.append("ts >= ?"); args.append(since_ts)
        if q:
            where.append("(title LIKE ? ESCAPE '\\' OR ext_ip LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\' "
                         "OR user LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\')")
            args += [_like(q)] * 5
        w = " WHERE " + " AND ".join(where)
        total = self._one("SELECT COUNT(*) AS n FROM alerts" + w, args)["n"]
        rows = self._q(
            "SELECT id,ts,title,severity,classification,disposition,scenario,origin,ext_ip,direction,geo,"
            "target_site,host,user,event_count,anomaly_count,stages,summary,confidence,pipeline_ms,incident_id "
            "FROM alerts" + w + " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?", (*args, limit, offset))
        return rows, int(total)

    def get_alert(self, alert_id: int) -> Optional[sqlite3.Row]:
        return self._one("SELECT * FROM alerts WHERE id=?", (alert_id,))

    def list_incidents(self, limit: int = 50, offset: int = 0, status: Optional[str] = None,
                       severity: Optional[str] = None, open_only: bool = False,
                       q: Optional[str] = None, order: str = "created") -> Tuple[List[sqlite3.Row], int]:
        where, args = [], []
        if status:
            where.append("i.status = ?"); args.append(status)
        if open_only:
            where.append("i.status != 'Resolved'")
        if severity:
            where.append("i.severity = ?"); args.append(severity)
        if q:
            num = parse_incident_number(q)
            clause = "(i.title LIKE ? ESCAPE '\\' OR a.ext_ip LIKE ? ESCAPE '\\' OR a.host LIKE ? ESCAPE '\\')"
            qargs = [_like(q)] * 3
            if num is not None:
                clause = f"({clause[1:-1]} OR i.id = ?)"
                qargs.append(num)
            where.append(clause); args += qargs
        w = (" WHERE " + " AND ".join(where)) if where else ""
        base = " FROM incidents i JOIN alerts a ON a.id = i.alert_id" + w
        total = self._one("SELECT COUNT(*) AS n" + base, args)["n"]
        order_sql = "i.updated_ts DESC" if order == "updated" else "i.created_ts DESC"
        rows = self._q(
            "SELECT i.*, a.ext_ip, a.host, a.user, a.target_site, a.geo, a.summary, a.event_count, a.scenario"
            + base + f" ORDER BY {order_sql}, i.id DESC LIMIT ? OFFSET ?", (*args, limit, offset))
        return rows, int(total)

    def get_incident(self, inc_id: int) -> Optional[sqlite3.Row]:
        return self._one("SELECT * FROM incidents WHERE id=?", (inc_id,))

    def incident_history(self, inc_id: int) -> List[sqlite3.Row]:
        return self._q("SELECT * FROM incident_history WHERE incident_id=? ORDER BY ts, id", (inc_id,))

    def open_incident_counts(self) -> Dict[str, int]:
        rows = self._q("SELECT severity, status, COUNT(*) AS n FROM incidents WHERE status!='Resolved' "
                       "GROUP BY severity, status")
        out: Dict[str, int] = {}
        for r in rows:
            out[f"{r['severity']}|{r['status']}"] = r["n"]
        return out

    def counts(self) -> Dict[str, int]:
        row = self._one("SELECT (SELECT COUNT(*) FROM events) AS events, (SELECT COUNT(*) FROM alerts) AS alerts, "
                        "(SELECT COUNT(*) FROM incidents) AS incidents")
        return dict(row)

    def last_alert_ts(self) -> Optional[float]:
        row = self._one("SELECT MAX(ts) AS t FROM alerts")
        return row["t"] if row else None
