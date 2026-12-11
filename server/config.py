"""Runtime settings, read once from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, default))
    except ValueError:
        return default


@dataclass
class Settings:
    # SQLite file. ":memory:" is supported (used by the test-suite).
    db_path: str = field(default_factory=lambda: os.getenv(
        "THREATFLOW_DB", str(ROOT / "var" / "threatflow.db")))

    # Built-in telemetry simulator. When disabled, data only arrives via POST /api/ingest.
    simulate: bool = field(default_factory=lambda: _bool("THREATFLOW_SIMULATE", True))

    # How much history to synthesise on first start (alerts/incidents for the whole
    # window are generated immediately; the benign baseline fills in the background).
    backfill_days: int = field(default_factory=lambda: _int("THREATFLOW_BACKFILL_DAYS", 30))

    # Mean benign log lines per hour across all sites (modulated by a day/night curve).
    baseline_events_per_hour: float = field(default_factory=lambda: _float(
        "THREATFLOW_EVENTS_PER_HOUR", 1000.0))

    # Multiplier on attack / noise scenario rates.
    threat_rate_multiplier: float = field(default_factory=lambda: _float(
        "THREATFLOW_THREAT_RATE", 1.0))

    # Seconds between live simulator ticks.
    tick_seconds: float = field(default_factory=lambda: _float("THREATFLOW_TICK_SECONDS", 2.0))

    # Simulated analysts progress incidents Investigating → Containment → Monitoring → Resolved.
    simulate_analyst: bool = field(default_factory=lambda: _bool("THREATFLOW_SIMULATE_ANALYST", True))

    # Raw events are kept this long for the Live Events view / search; older data
    # survives as 5-minute roll-ups (charts) plus alerts and incidents.
    raw_retention_hours: int = field(default_factory=lambda: _int("THREATFLOW_RAW_RETENTION_HOURS", 48))

    # Deterministic simulator output (useful for tests and reproducible demos).
    seed: int | None = field(default_factory=lambda: (
        int(os.environ["THREATFLOW_SEED"]) if os.getenv("THREATFLOW_SEED") else None))

    # POST /api/ingest is disabled unless a key is configured; callers send it as X-API-Key.
    ingest_api_key: str | None = field(default_factory=lambda: os.getenv("THREATFLOW_INGEST_KEY") or None)

    # Upper bounds for user-submitted analysis payloads (POST /api/analyze).
    max_analyze_events: int = 500
    max_raw_log_chars: int = 8_000
