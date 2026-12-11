"""
API tests for the dashboard server (FastAPI). A seeded simulator backfills a
small in-memory history so every endpoint has real pipeline output to serve.
"""

import asyncio
import random
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from fastapi.testclient import TestClient  # noqa: E402

from server.app import create_app  # noqa: E402
from server.bus import EventBus  # noqa: E402
from server.config import Settings  # noqa: E402
from server.engine import Engine, IngestBuffer  # noqa: E402
from server.simulator import DOC_RANGES  # noqa: E402
from server.store import Store, unpack  # noqa: E402


@pytest.fixture(scope="module")
def client():
    settings = Settings(db_path=":memory:", backfill_days=3, seed=1234, tick_seconds=0.5,
                        baseline_events_per_hour=150, threat_rate_multiplier=2.0, ingest_api_key="test-key")
    app = create_app(settings)
    with TestClient(app) as c:
        assert app.state.engine.wait_until_ready(60)
        time.sleep(1.5)       # a couple of live ticks + some baseline
        yield c


def test_health(client):
    h = client.get("/api/health").json()
    assert h["status"] == "Operational"
    assert h["threats_backfilled"] and h["alerts"] > 0 and h["incidents"] > 0


def test_overview_shape(client):
    ov = client.get("/api/overview").json()
    assert set(ov["kpis"]) == {"total_events", "threats_detected", "critical_incidents", "resolved"}
    assert ov["severity"]["total"] == sum(ov["severity"]["counts"].values())
    assert ov["posture"]["level"] in ("Healthy", "Elevated", "At Risk")
    assert len(ov["pipeline"]) == 5
    assert all(len(k["spark"]) >= 24 for k in ov["kpis"].values())
    for a in ov["recent_alerts"]:
        assert a["severity"] in ("Medium", "High", "Critical")


def test_alert_severity_is_the_pipelines_verdict(client):
    alerts = client.get("/api/alerts?limit=30").json()["alerts"]
    assert alerts
    for a in alerts[:15]:
        detail = client.get(f"/api/alerts/{a['id']}").json()
        assert detail["result"]["severity"] == a["severity"]
        assert detail["result"]["pipeline_path"] == "full"      # closed events never become alerts


def test_incidents_only_for_high_and_critical(client):
    incs = client.get("/api/incidents?limit=200").json()["incidents"]
    assert incs and all(i["severity"] in ("High", "Critical") for i in incs)
    nums = [int(i["number"][4:]) for i in sorted(incs, key=lambda i: i["created_ts"])]
    assert nums == sorted(nums), "incident numbers must follow creation time"


def test_incident_workflow(client):
    inc = client.get("/api/incidents?limit=1").json()["incidents"][0]
    r = client.patch(f"/api/incidents/{inc['number']}", json={"status": "Resolved", "note": "closed in test"})
    assert r.status_code == 200 and r.json()["status"] == "Resolved" and r.json()["manual"] is True
    detail = client.get(f"/api/incidents/{inc['number']}").json()
    assert detail["history"][-1]["note"] == "closed in test"
    assert "| Status | Resolved |" in detail["markdown"]
    assert inc["number"] in detail["markdown"]
    assert client.patch(f"/api/incidents/{inc['number']}", json={"status": "Bogus"}).status_code == 422
    assert client.get("/api/incidents/INC-999999").status_code == 404


def test_report_download(client):
    inc = client.get("/api/incidents?limit=1").json()["incidents"][0]
    r = client.get(f"/api/incidents/{inc['number']}/report.md")
    assert r.status_code == 200 and r.text.startswith("# INCIDENT REPORT")
    assert "attachment" in r.headers["content-disposition"]


@pytest.mark.parametrize("rng,points", [("1h", (12, 13)), ("24h", (24, 25)), ("7d", (28, 29)), ("30d", (30, 31))])
def test_trend_ranges(client, rng, points):
    t = client.get(f"/api/trend?range={rng}").json()
    assert len(t["points"]) in points


def test_threat_map_uses_only_test_addresses(client):
    m = client.get("/api/threat-map?window=7d").json()
    assert m["geo_simulated"] is True and m["origins"]
    for o in m["origins"]:
        assert all(ip.startswith(DOC_RANGES) for ip in o["ips"])


def test_mitre(client):
    m = client.get("/api/mitre?window=7d").json()
    assert [t["name"] for t in m["tactics"]][:2] == ["Initial Access", "Execution"]
    assert len(m["tactics"]) == 12
    assert all(0 <= t["pct"] <= 100 for t in m["top"])
    tid = next(t["techniques"][0]["id"] for t in m["tactics"] if t["techniques"])
    assert client.get(f"/api/mitre/{tid}/alerts").json()["alerts"]


def test_search_by_incident_number(client):
    inc = client.get("/api/incidents?limit=1").json()["incidents"][0]
    res = client.get(f"/api/search?q={inc['number']}").json()
    assert any(i["number"] == inc["number"] for i in res["incidents"])


def test_events_filter(client):
    ev = client.get("/api/events?disposition=closed&limit=20").json()["events"]
    assert ev and all(e["disposition"] == "closed" for e in ev)


def test_analyze_sandbox(client):
    before = client.get("/api/health").json()["alerts"]
    r = client.post("/api/analyze", json={
        "raw_log": "Failed password for root from 203.0.113.9",
        "events": [{"user": "root", "src_ip": "203.0.113.9", "result": "Failed"}] * 6}).json()
    assert r["result"]["severity"] in ("High", "Critical") and len(r["steps"]) == 5
    assert r["markdown"].startswith("# INCIDENT REPORT")
    benign = client.post("/api/analyze", json={"raw_log": "host=dc01 EventID=4624 Account=CORP\\a"}).json()
    assert benign["result"]["pipeline_path"] == "early_close"
    after = client.get("/api/health").json()["alerts"]
    assert after - before < 20      # sandbox runs are not stored (only live simulator traffic arrives)
    too_big = client.post("/api/analyze", json={"raw_log": "x", "events": [{}] * 501})
    assert too_big.status_code == 413


def test_scenarios(client):
    names = [s["name"] for s in client.get("/api/scenarios").json()["scenarios"]]
    assert "kill_chain" in names
    r = client.post("/api/scenarios/kill_chain/run").json()
    assert r["result"]["severity"] == "Critical" and r["raw_lines"]
    assert client.post("/api/scenarios/nope/run").status_code == 404


def test_ingest_requires_key(client):
    body = {"raw_log": "host=fw1 firewall action=DENY src=203.0.113.200 dst=10.0.0.1"}
    assert client.post("/api/ingest", json=body).status_code == 401
    r = client.post("/api/ingest", json=body, headers={"X-API-Key": "test-key"})
    assert r.status_code == 201 and r.json()["alert"]["severity"] == "Low"


def test_ingest_disabled_without_key():
    app = create_app(Settings(db_path=":memory:", simulate=False, ingest_api_key=None), start_engine=False)
    with TestClient(app) as c:
        assert c.post("/api/ingest", json={"raw_log": "x"}).status_code == 403


def test_frontend_served(client):
    r = client.get("/")
    assert r.status_code == 200 and "ThreatFlow" in r.text
    assert client.get("/assets/js/main.js").status_code == 200


# ── engine / bus units ───────────────────────────────────────────────────────

def test_simulated_analyst_progresses_incidents():
    store = Store(":memory:")
    engine = Engine(Settings(db_path=":memory:", simulate=False, simulate_analyst=True), store)
    batch = engine.sim.scenario("kill_chain", rng=random.Random(2))
    now = batch.ts
    alert = engine.process(batch, engine._orch_live, IngestBuffer(), raw_since=0, now=now)
    inc_id = alert["incident"]["id"]
    assert store.get_incident(inc_id)["status"] == "Investigating"
    engine.analyst_step(now + 2 * 86400)                # two days later every step is due
    assert store.get_incident(inc_id)["status"] == "Resolved"
    assert [h["to_status"] for h in store.incident_history(inc_id)] == \
        ["Investigating", "Containment", "Monitoring", "Resolved"]


def test_manual_status_stops_simulation():
    store = Store(":memory:")
    engine = Engine(Settings(db_path=":memory:", simulate=False), store)
    batch = engine.sim.scenario("credential_dumping", rng=random.Random(3))
    alert = engine.process(batch, engine._orch_live, IngestBuffer(), raw_since=0, now=batch.ts)
    inc_id = alert["incident"]["id"]
    store.set_incident_status(inc_id, "Containment", batch.ts + 1, "analyst", manual=True)
    engine.analyst_step(batch.ts + 5 * 86400)
    assert store.get_incident(inc_id)["status"] == "Containment"


def test_slim_result_drops_bulk_but_keeps_report():
    store = Store(":memory:")
    engine = Engine(Settings(db_path=":memory:", simulate=False), store)
    batch = engine.sim.scenario("ssh_bruteforce", rng=random.Random(4))
    alert = engine.process(batch, engine._orch_live, IngestBuffer(), raw_since=0, now=batch.ts)
    stored = unpack(store.get_alert(alert["id"])["result"])
    assert "markdown_report" not in stored["incident_report"]
    assert stored["incident_report"]["executive_summary"]
    corr = stored["agent_outputs"]["threat_correlation"]["correlated_events"]
    assert all("original" not in c for c in corr)


def test_agent_stats_survive_restart():
    store = Store(":memory:")
    engine = Engine(Settings(db_path=":memory:", simulate=False), store)
    batch = engine.sim.scenario("c2_beacon", rng=random.Random(5))
    engine.process(batch, engine._orch_live, IngestBuffer(), raw_since=0, now=batch.ts)
    engine.save_stats()
    restored = Engine(Settings(db_path=":memory:", simulate=False), store)
    snap = {a["key"]: a for a in restored.stats.snapshot()}
    assert snap["anomaly"]["runs_total"] == 1 and snap["anomaly"]["avg_ms"] is not None


def test_event_bus_delivers_across_threads():
    async def scenario():
        bus = EventBus()
        bus.bind(asyncio.get_running_loop())
        q = bus.subscribe()
        await asyncio.get_running_loop().run_in_executor(None, bus.publish, "alert", {"id": 1})
        msg = await asyncio.wait_for(q.get(), 2)
        bus.unsubscribe(q)
        return msg
    msg = asyncio.run(scenario())
    assert msg.startswith("event: alert") and '"id":1' in msg
