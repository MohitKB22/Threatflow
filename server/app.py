"""
ThreatFlow dashboard API.

Run:  uvicorn server.app:app --port 8000      (or: python main.py --mode serve)
Docs: http://localhost:8000/api/docs
"""

from __future__ import annotations

import asyncio
import logging
import random
import time
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Literal, Optional

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from agents import SOCOrchestrator

from .bus import EventBus
from .config import ROOT, Settings
from .engine import Engine
from .queries import Queries, alert_row, incident_row
from .store import SEV_RANK, Store, parse_incident_number

log = logging.getLogger("threatflow")
WEB_DIR = ROOT / "web"


# ──────────────────────────────────────────────────────────────────────────────
# Request models
# ──────────────────────────────────────────────────────────────────────────────


class AnalyzeRequest(BaseModel):
    raw_log: str = Field(..., min_length=1, description="A raw log line (triage input).")
    events: List[Dict[str, Any]] = Field(default_factory=list,
                                         description="Optional structured events for behavioural analysis.")


class IncidentUpdate(BaseModel):
    status: Literal["Investigating", "Containment", "Monitoring", "Resolved"]
    note: Optional[str] = Field(None, max_length=500)


class IngestRequest(AnalyzeRequest):
    source: str = Field("api", max_length=40)


# ──────────────────────────────────────────────────────────────────────────────
# App factory
# ──────────────────────────────────────────────────────────────────────────────


def create_app(settings: Optional[Settings] = None, start_engine: bool = True) -> FastAPI:
    settings = settings or Settings()
    store = Store(settings.db_path)
    bus = EventBus()
    engine = Engine(settings, store, bus)
    queries = Queries(store, engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        bus.bind(asyncio.get_running_loop())
        if start_engine:
            engine.start()
        yield
        engine.stop()
        store.close()

    app = FastAPI(title="ThreatFlow SOC API", version="2.0.0", lifespan=lifespan,
                  docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)
    app.state.settings, app.state.store, app.state.engine, app.state.queries = settings, store, engine, queries

    def _check_size(req: AnalyzeRequest) -> None:
        if len(req.raw_log) > settings.max_raw_log_chars:
            raise HTTPException(413, f"raw_log exceeds {settings.max_raw_log_chars} characters")
        if len(req.events) > settings.max_analyze_events:
            raise HTTPException(413, f"at most {settings.max_analyze_events} events per request")

    # ── health / overview ───────────────────────────────────────────────────

    @app.get("/api/health", tags=["system"])
    def health():
        return {**engine.health(), **store.counts()}

    @app.get("/api/overview", tags=["dashboard"])
    def overview():
        return queries.overview()

    @app.get("/api/trend", tags=["dashboard"])
    def trend(range: Literal["1h", "24h", "7d", "30d"] = "24h"):
        return queries.trend(range)

    @app.get("/api/threat-map", tags=["dashboard"])
    def threat_map(window: Literal["1h", "24h", "7d", "30d"] = "24h"):
        return queries.threat_map(window)

    # ── events / alerts ─────────────────────────────────────────────────────

    @app.get("/api/events", tags=["events"])
    def events(limit: int = Query(100, ge=1, le=500), before_id: Optional[int] = None,
               severity: Optional[str] = None,
               disposition: Optional[Literal["closed", "monitor", "escalate"]] = None,
               q: Optional[str] = Query(None, max_length=200)):
        rows = store.recent_events(limit=limit, before_id=before_id, severity=severity,
                                   disposition=disposition, q=q)
        return {"events": [dict(r) for r in rows]}

    @app.get("/api/alerts", tags=["alerts"])
    def alerts(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
               severity: Optional[str] = None, q: Optional[str] = Query(None, max_length=200),
               min_severity: Optional[str] = None):
        rows, total = store.list_alerts(limit=limit, offset=offset, severity=severity, q=q,
                                        min_rank=SEV_RANK.get(min_severity or "", 0))
        return {"alerts": [alert_row(r) for r in rows], "total": total}

    @app.get("/api/alerts/{alert_id}", tags=["alerts"])
    def alert_detail(alert_id: int):
        d = queries.alert_detail(alert_id)
        if d is None:
            raise HTTPException(404, "alert not found")
        return d

    # ── incidents ───────────────────────────────────────────────────────────

    def _incident_id(ref: str) -> int:
        inc_id = parse_incident_number(ref)
        if inc_id is None or store.get_incident(inc_id) is None:
            raise HTTPException(404, "incident not found")
        return inc_id

    @app.get("/api/incidents", tags=["incidents"])
    def incidents(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                  status: Optional[Literal["Investigating", "Containment", "Monitoring", "Resolved"]] = None,
                  severity: Optional[str] = None, open_only: bool = False,
                  q: Optional[str] = Query(None, max_length=200),
                  order: Literal["created", "updated"] = "created"):
        rows, total = store.list_incidents(limit=limit, offset=offset, status=status, severity=severity,
                                           open_only=open_only, q=q, order=order)
        return {"incidents": [incident_row(r) for r in rows], "total": total}

    @app.get("/api/incidents/{ref}", tags=["incidents"])
    def incident_detail(ref: str):
        return queries.incident_detail(_incident_id(ref))

    @app.patch("/api/incidents/{ref}", tags=["incidents"])
    def update_incident(ref: str, body: IncidentUpdate):
        inc_id = _incident_id(ref)
        updated = store.set_incident_status(inc_id, body.status, time.time(), "analyst", body.note, manual=True)
        payload = incident_row(updated)
        bus.publish("incident_update", {"id": inc_id, "number": payload["number"], "status": body.status,
                                        "severity": payload["severity"], "title": payload["title"],
                                        "updated_ts": payload["updated_ts"]})
        return payload

    @app.get("/api/incidents/{ref}/report.md", tags=["incidents"], response_class=PlainTextResponse)
    def incident_report(ref: str):
        d = queries.incident_detail(_incident_id(ref))
        return Response(d["markdown"], media_type="text/markdown; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{d["number"]}.md"'})

    # ── MITRE / agents / search ─────────────────────────────────────────────

    @app.get("/api/mitre", tags=["dashboard"])
    def mitre(window: Literal["24h", "7d", "30d"] = "7d"):
        return queries.mitre_matrix(window)

    @app.get("/api/mitre/{technique_id}/alerts", tags=["dashboard"])
    def mitre_alerts(technique_id: str, window: Literal["24h", "7d", "30d"] = "7d"):
        return {"technique_id": technique_id, "alerts": queries.technique_alerts(technique_id, window)}

    @app.get("/api/agents", tags=["agents"])
    def agents():
        return queries.agents()

    @app.get("/api/search", tags=["dashboard"])
    def search(q: str = Query(..., min_length=1, max_length=200)):
        return queries.search(q)

    # ── analysis sandbox (never persisted) ──────────────────────────────────

    def _run_pipeline(payload: Dict) -> Dict:
        orch = SOCOrchestrator()            # fresh instance: requests run concurrently
        run = orch.run(payload)
        out = run.get("result") or {}
        report = out.get("incident_report") or {}
        steps = [e for e in out.get("pipeline_log", []) if e.get("status") != "starting"]
        return {"status": run.get("status"), "error": run.get("error"),
                "elapsed_ms": round(run.get("elapsed_seconds", 0) * 1000, 3),
                "steps": steps, "result": out, "markdown": report.get("markdown_report", "")}

    @app.post("/api/analyze", tags=["analysis"])
    def analyze(req: AnalyzeRequest):
        """Run the full agent pipeline on your own log line/events. Nothing is stored."""
        _check_size(req)
        payload: Dict[str, Any] = {"raw_log": req.raw_log}
        if req.events:
            payload["events"] = req.events
        return {"input": payload, **_run_pipeline(payload)}

    @app.get("/api/scenarios", tags=["analysis"])
    def scenarios():
        return {"scenarios": [{"name": s.name, "label": s.label, "kind": s.kind,
                               "rate_per_hour": s.rate_per_hour} for s in engine.sim.scenarios]}

    @app.post("/api/scenarios/{name}/run", tags=["analysis"])
    def run_scenario(name: str):
        """Generate one fresh instance of a simulator scenario and analyse it (not stored)."""
        if name not in engine.sim.by_name:
            raise HTTPException(404, "unknown scenario")
        batch = engine.sim.scenario(name, rng=random.Random())
        payload = batch.payload()
        return {"scenario": name, "label": engine.sim.by_name[name].label, "input": payload,
                "raw_lines": [e.raw for e in batch.events], **_run_pipeline(payload)}

    # ── external ingest (disabled unless THREATFLOW_INGEST_KEY is set) ──────

    @app.post("/api/ingest", tags=["analysis"], status_code=201)
    def ingest(req: IngestRequest, x_api_key: Optional[str] = Header(None)):
        """Push real telemetry into the dashboard. Requires the X-API-Key header."""
        if not settings.ingest_api_key:
            raise HTTPException(403, "ingest is disabled (set THREATFLOW_INGEST_KEY)")
        if x_api_key != settings.ingest_api_key:
            raise HTTPException(401, "invalid API key")
        _check_size(req)
        res = engine.ingest_external(req.raw_log, req.events, req.source)
        return res

    # ── live stream ─────────────────────────────────────────────────────────

    @app.get("/api/stream", tags=["system"])
    async def stream(request: Request):
        q = bus.subscribe()

        async def gen():
            try:
                yield "retry: 3000\n\n"
                yield f"event: hello\ndata: {{\"ts\": {time.time()}}}\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        msg = await asyncio.wait_for(q.get(), timeout=15)
                        yield msg
                    except asyncio.TimeoutError:
                        yield ": keep-alive\n\n"
            finally:
                bus.unsubscribe(q)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    # ── front-end ───────────────────────────────────────────────────────────

    if WEB_DIR.exists():
        app.mount("/assets", StaticFiles(directory=WEB_DIR / "assets"), name="assets")

        @app.get("/", include_in_schema=False)
        def index():
            return FileResponse(WEB_DIR / "index.html", headers={"Cache-Control": "no-cache"})

    return app


# `uvicorn server.app:app` works, but the app is only built on first access so that
# importing this module (e.g. from tests) does not open the default database.
_app: Optional[FastAPI] = None


def __getattr__(name: str):
    global _app
    if name == "app":
        if _app is None:
            _app = create_app()
        return _app
    raise AttributeError(name)
