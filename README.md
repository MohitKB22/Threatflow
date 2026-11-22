# ThreatFlow — Multi-Agent SOC Platform

![ThreatFlow dashboard](docs/dashboard-overview.png)

ThreatFlow is a Security Operations Centre (SOC) platform built around a pipeline of
five specialised, deterministic analysis agents coordinated by a master orchestrator.
Raw security telemetry goes in. Triage decisions, behavioural anomalies, an ATT&CK
kill chain, a mitigation plan and an incident report come out. A live web
dashboard shows all of it.

- **Agent pipeline:** pure Python with no ML/LLM dependencies. Log triage → anomaly detection → threat correlation → mitigation planning → incident reporting.
- **Dashboard:** a FastAPI backend with a live Server-Sent-Events stream, plus a zero-build front-end (vanilla JS modules, hand-written SVG charts). Pages: overview, live events, agent monitoring, incident response, MITRE ATT&CK matrix, reports.
- **Telemetry simulator:** a three-site fictional company that generates realistic logs (logons, SSH, CloudTrail, proxy, DNS, EDR) plus 14 attack and noise scenarios. **The simulator only decides what traffic exists. Every event is analysed by the real agent pipeline, and every severity, detection, technique and incident on screen is the agents' output.**

---

## Quick start

```bash
pip install -r requirements.txt
python main.py --mode serve            # → http://localhost:8000   (API docs: /api/docs)
```

On first start the server synthesises history. All alerts and incidents for the
backfill window (30 days by default) are ready within seconds. The benign baseline
(~24K events/day) then fills in newest-day-first in the background, and the
overview shows its progress.

Other modes are unchanged:

```bash
python main.py --mode demo     # 4 attack scenarios in the terminal
python main.py --mode eval     # labelled-dataset evaluation → reports/test_results.json
python main.py --mode test     # full pytest suite
python main.py --mode single   # interactive single-log analyser
```

### Docker / Render

```bash
docker build -t threatflow . && docker run -p 8000:8000 threatflow
```

`render.yaml` is a ready-made Render Blueprint (free plan, 14-day backfill). Run a
**single worker**: the simulator thread and the SQLite writer live in-process.

---

## What is real and what is simulated

| | Source |
|---|---|
| Severity, classification, triage decision (close / monitor / escalate) | **Log Triage agent** |
| Anomalies (brute force, spraying, beaconing, exfiltration, …) | **Anomaly Detection agent** |
| Attack timeline, ATT&CK stages and techniques, attacker objectives | **Threat Correlation agent** |
| Containment actions, remediation, detection rules | **Mitigation Planning agent** |
| Incident reports (markdown) | **Incident Report agent** |
| Kill-chain severity escalation, quality-control notes | **SOC Orchestrator** |
| Which log lines exist, and when | Simulator |
| Geolocation of external IPs | Simulated. External addresses come only from the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), so no real host is ever shown as an attacker. Malicious domains use the reserved `.example` TLD. |
| Incident status changes over time | A simulated analyst follows the mitigation plan (Investigating → Containment → Monitoring → Resolved) unless a human changes the status in the UI. Toggle with `THREATFLOW_SIMULATE_ANALYST`. |

The UI labels simulated data as such: a "Simulated telemetry · real agent analysis"
chip, "Simulated geo" on the map, and a separate **"Simulator ground truth"** tag
next to the agents' verdict on every alert and incident.

To analyse **real** telemetry, set `THREATFLOW_INGEST_KEY` (and optionally
`THREATFLOW_SIMULATE=false`), then `POST /api/ingest` with an `X-API-Key` header.

---

## Dashboard

| Page | What it shows |
|---|---|
| **Overview** | 24 h KPIs with deltas vs the previous 24 h, threat-activity trend (1h/24h/7d/30d, crosshair tooltip), global threat map (origins → targeted site), recent alerts, live agent pipeline status, severity donut, top ATT&CK techniques, active incidents, security posture |
| **Live Events** | Streaming log lines with the triage decision; filter by text, severity and decision; pause/resume |
| **AI Agents** | Per-agent runs, live throughput, avg/p95 latency and errors. A **sandbox** generates a fresh scenario (or takes your own log + events JSON) and shows each agent's output step by step. Nothing is stored. |
| **Incidents** | Incidents and all alerts. The incident page has a response workflow with an audit trail, correlated timeline, P1/P2/P3 actions, remediation, detection rules, IOCs, ATT&CK techniques, QC notes and raw events. |
| **MITRE ATT&CK** | Technique-by-tactic coverage matrix (24h/7d/30d); click a technique to list the alerts behind it |
| **Reports** | Incident Report agent output re-rendered with the live status; copy or download `.md` |

Global search (top bar) covers incidents, alerts and the last 48 h of raw events.
The bell lists unread High/Critical alerts. A toast fires when a Critical incident opens.

### Data flow

```
 Simulator ──┐                       ┌─► alerts (not closed by triage)
 (or /api/   ├─► SOCOrchestrator ────┤     └─► incidents (severity ≥ High) ─► simulated analyst
  ingest)    │   5 agents per batch  └─► 5-min roll-ups + 48 h raw events
             │                                   │
             └──────────── SQLite (WAL) ◄────────┘
                               │
                 FastAPI  /api/*  ── SSE /api/stream ──►  web/ (vanilla JS, SVG charts)
```

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `THREATFLOW_DB` | `var/threatflow.db` | SQLite path |
| `THREATFLOW_SIMULATE` | `true` | Run the built-in telemetry simulator |
| `THREATFLOW_BACKFILL_DAYS` | `30` | History synthesised on first start |
| `THREATFLOW_EVENTS_PER_HOUR` | `1000` | Mean benign log lines/hour (day/night curve applied) |
| `THREATFLOW_THREAT_RATE` | `1.0` | Multiplier on attack/noise scenario rates |
| `THREATFLOW_SIMULATE_ANALYST` | `true` | Progress incident statuses automatically |
| `THREATFLOW_RAW_RETENTION_HOURS` | `48` | Raw-event retention (charts use roll-ups beyond this) |
| `THREATFLOW_SEED` | unset | Deterministic simulator output |
| `THREATFLOW_INGEST_KEY` | unset | Enables `POST /api/ingest` (send as `X-API-Key`) |

### API

| Method & path | Purpose |
|---|---|
| `GET /api/health` | Pipeline status, backfill progress, ingest rate, counts |
| `GET /api/overview` | Everything on the Overview page |
| `GET /api/trend?range=1h\|24h\|7d\|30d` | Suspicious events, alerts and total events per bucket |
| `GET /api/threat-map?window=…` | Origins, arcs to targeted sites |
| `GET /api/events`, `/api/alerts`, `/api/alerts/{id}` | Raw events / alerts (full pipeline output in detail) |
| `GET /api/incidents`, `/api/incidents/{INC-n}` | Incidents with alert, history and rendered report |
| `PATCH /api/incidents/{INC-n}` | `{status, note}`: analyst workflow |
| `GET /api/incidents/{INC-n}/report.md` | Markdown report download |
| `GET /api/mitre?window=…`, `/api/mitre/{technique}/alerts` | ATT&CK matrix |
| `GET /api/agents` | Per-agent statistics |
| `GET /api/search?q=` | Incidents, alerts, raw events |
| `POST /api/analyze` | Run the pipeline on your input (not stored) |
| `GET /api/scenarios`, `POST /api/scenarios/{name}/run` | Simulator scenario library |
| `POST /api/ingest` | Push real telemetry (needs `THREATFLOW_INGEST_KEY`) |
| `GET /api/stream` | SSE: `events`, `alert`, `incident`, `incident_update`, `tick` |

---

## Agent pipeline

```
Raw Log / Events
       │
       ▼
┌─────────────────────┐
│ 1. Log Triage Agent │  Parse, extract indicators, classify, assign severity
└──────────┬──────────┘
           │  (Close → early exit; Monitor / Escalate → continue)
           ▼
┌───────────────────────────┐
│ 2. Anomaly Detection Agent│  12 detectors: brute force, spraying, impossible travel,
│                           │  PowerShell abuse, beaconing, exfiltration, off-hours,
│                           │  cloud IAM abuse, credential dumping, lateral movement,
│                           │  privileged-group changes, DNS tunnelling
└──────────┬────────────────┘
           ▼
┌────────────────────────────┐
│ 3. Threat Correlation Agent│  ATT&CK kill-chain staging (12 tactics incl. Command and
│                            │  Control), technique mapping, timeline, objectives
└──────────┬─────────────────┘
           ▼
┌──────────────────────────────┐
│ 4. Mitigation Planning Agent │  P1/P2/P3 actions, short-term remediation, long-term
│                              │  hardening, detection rules, validation checklist
└──────────┬───────────────────┘
           ▼
┌─────────────────────────────┐
│ 5. Incident Report Agent    │  Executive summary, IOCs, impact, RCA, markdown report
└──────────┬──────────────────┘
           ▼
┌──────────────────────────────┐
│ 6. SOC Orchestrator (Master) │  Sequencing, early close, authoritative severity
│                              │  (triage ∪ anomaly risk ∪ kill-chain escalation), QC
└──────────────────────────────┘
```

Severity is decided once, after correlation and **before** mitigation and reporting,
so the plan, the report and the summary always agree. A correlated chain that spans
≥ 4 ATT&CK tactics, or ≥ 3 that reach Exfiltration/Impact, is escalated to Critical
with a QC note explaining why.

### Detection coverage (MITRE ATT&CK)

| Technique | Name | Source |
|---|---|---|
| T1110.001 / .003 | Brute Force: Password Guessing / Spraying | anomaly |
| T1078 | Valid Accounts (impossible travel, off-hours use) | anomaly |
| T1133 | External Remote Services (internet-facing SSH) | correlation |
| T1059 / .001 | Command and Scripting Interpreter / PowerShell | anomaly + correlation |
| T1047 | Windows Management Instrumentation | correlation |
| T1021 / .002 | Remote Services (lateral movement, SMB admin shares) | anomaly + correlation |
| T1071.001 | Application Layer Protocol: Web (C2 beaconing) | anomaly |
| T1071.004 | Application Layer Protocol: DNS (tunnelling) | anomaly |
| T1003 / .001 | OS Credential Dumping / LSASS | anomaly + correlation |
| T1098 / .001 | Account Manipulation / Additional Cloud Credentials | anomaly + correlation |
| T1098.007 | Additional Local or Domain Groups | anomaly |
| T1078.002 | Valid Accounts: Domain Accounts | correlation |
| T1074 | Data Staged | correlation |
| T1041 | Exfiltration Over C2 Channel | anomaly |
| T1486 | Data Encrypted for Impact | correlation |

### Using the pipeline programmatically

```python
from agents import SOCOrchestrator

result = SOCOrchestrator().run({
    "raw_log": "Jun 01 02:14:33 dc01 sshd: Failed password for root from 198.51.100.22",
    "events": [
        {"time": "02:14:33", "user": "admin", "src_ip": "198.51.100.22",
         "action": "SSH login", "result": "Failed", "host": "dc01"},
        # ... more events
    ],
})
out = result["result"]
out["severity"]                          # e.g. "Critical"
out["pipeline_path"]                     # "early_close" | "full"
out["key_findings"]                      # list of findings
out["recommended_actions"]["P1"]         # immediate actions
out["pipeline_log"]                      # per-agent status + elapsed_ms
out["incident_report"]["markdown_report"]
```

---

## Tests & evaluation

- **132 pytest tests, all passing:** 68 original agent tests, 40 covering the pipeline fixes and simulator guarantees (`tests/test_enhancements.py`), and 24 API/engine tests (`tests/test_server.py`).
- **Labelled-dataset evaluation** (`python main.py --mode eval`): overall **0.7288 (B)**, up from 0.7182. Full-pipeline integration is **0.9375 (A+)**, up from 0.875; the 4-stage brute-force → privilege-escalation → exfiltration scenario is now rated Critical, as labelled. Per agent: triage 0.93, mitigation 1.00, correlation 0.75, anomaly 0.48, report 0.28. The last two score against free-text expected outputs with fuzzy string matching and were not tuned here.

## Changelog: pipeline fixes made with the dashboard

1. `--mode eval` crashed with `NameError` (missing `datetime` import in `models/evaluator.py`).
2. Multi-stage attacks were under-rated. Added kill-chain escalation. Severity is now decided before mitigation/reporting (the report previously used triage severity while the final output used a different one).
3. Two techniques had mappings but no detector. Added **privileged-group modification** (Windows events 4728/4732/4756, `net group … /add`, `Add-ADGroupMember`, `usermod -aG sudo`) and **DNS tunnelling** (long encoded labels to one domain).
4. MITRE corrections. C2 beaconing and DNS tunnelling now map to **Command and Control** (TA0011), not Exfiltration. "Cloud Privilege Escalation" was caught by the generic `privilege escalation` keyword (T1068) and is now T1098. Internet-facing SSH maps to T1133 instead of T1021.004, which is lateral movement. One training label was updated to match.
5. Readable timelines. Off-hours findings are aggregated per user (previously one per event). Failed logons no longer count as user activity. Repeated raw events collapse into one entry ("SSH login on web-01 — 25 events"). Raw-event descriptions no longer read "Event on ?". Anomalies carry first/last-seen times, so timelines no longer say "Unknown". PowerShell findings list indicators instead of regex source.
6. Reports are named after the highest-risk anomaly instead of "Security Incident". Markdown tables escape `|`.
7. Syslog timestamps (no year) parsed as 1900 and now use the current year.
8. `datetime.utcnow()` deprecation (265 warnings per test run) replaced with timezone-aware time.
9. Agent run history grew without bound, a memory leak in a long-running service. It is now a bounded deque.
10. `pipeline_log` records per-agent `elapsed_ms`, and the early-close path keeps the triage step.
11. `.gitignore` was an Eagle PCB template. Replaced with Python/Node ignores.

## Known limitations

- The agents are deterministic rule engines. "AI agents" in the UI follows the product framing, not machine learning.
- No authentication: anyone with the URL can change incident statuses. That is fine for a public demo on ephemeral storage; add auth before any real use.
- Real ingested IPs get no geolocation (no GeoIP database is bundled), so they don't appear on the map.
- Single process / single worker. SQLite fits a demo or a small team, not a production SOC.

## Project structure

```
agents/      the six agents (pipeline)            server/   FastAPI app, engine, simulator, store, queries
web/         dashboard (index.html, css, js)      tests/    agent, enhancement and API tests
data/ models/ reports/   evaluation dataset, evaluator, results
scripts/     build-time only: regenerates web/assets/vendor (map dots, icons, fonts, marked)
```

Vendored front-end assets: [Lucide](https://lucide.dev) icons (ISC), [Inter](https://rsms.me/inter/) (OFL),
[marked](https://marked.js.org) (MIT), and the land dot-grid derived from Natural Earth via
[world-atlas](https://github.com/topojson/world-atlas) (public domain).

## Extending

- **New triage rule:** add a tuple to `TRIAGE_RULES` in `agents/log_triage_agent.py`.
- **New anomaly detector:** add a `_detect_*` method in `agents/anomaly_detection_agent.py` and register it in `analyze()`.
- **New ATT&CK mapping:** add a tuple to `ANOMALY_TO_STAGE` in `agents/threat_correlation_agent.py`. First match wins, so put specific keywords before generic ones.
- **New mitigation rule:** `IMMEDIATE_RULES`, `SHORT_TERM_RULES`, `LONG_TERM_RULES` or `DETECTION_RULES` in `agents/mitigation_planning_agent.py`.
- **New simulator scenario:** add a `ScenarioSpec` in `server/simulator.py`. `tests/test_enhancements.py` automatically checks it runs through the full pipeline.
