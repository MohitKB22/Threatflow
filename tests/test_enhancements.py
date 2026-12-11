"""
Tests for the agent-pipeline fixes and additions made alongside the dashboard:
new detectors, kill-chain severity escalation, readable timelines, MITRE mapping
corrections and the simulator's honesty guarantees.
"""

import random
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from agents import AnomalyDetectionAgent, LogTriageAgent, SOCOrchestrator, ThreatCorrelationAgent  # noqa: E402
from agents.base_agent import RUN_HISTORY_LIMIT  # noqa: E402
from server.simulator import DOC_RANGES, TelemetrySimulator, geo_for_ip  # noqa: E402


def _types(result):
    return [a["anomaly_type"] for a in result["result"]["detected_anomalies"]]


# ── Anomaly detection ────────────────────────────────────────────────────────

class TestNewDetectors:
    def test_privileged_group_change_from_cmdline(self):
        out = AnomalyDetectionAgent().run({"events": [
            {"host": "dc01", "user": "admin", "cmdline": 'net group "Domain Admins" eve /add /domain'}]})
        anomaly = next(a for a in out["result"]["detected_anomalies"] if a["anomaly_type"] == "Privileged Group Modification")
        assert anomaly["risk"] == "Critical"
        assert anomaly["evidence"]["target_user"] == "eve"
        assert anomaly["mitre_technique"].startswith("T1098.007")

    def test_privileged_group_change_from_event_id(self):
        out = AnomalyDetectionAgent().run({"events": [{"host": "dc01", "event_id": "4732", "user": "x"}]})
        assert "Privileged Group Modification" in _types(out)

    def test_dns_tunneling(self):
        events = [{"host": "ws1", "query": f"{'q' * 48}{i}.c2.example"} for i in range(6)]
        out = AnomalyDetectionAgent().run({"events": events})
        assert "DNS Tunneling" in _types(out)

    def test_short_dns_queries_are_not_tunneling(self):
        events = [{"host": "ws1", "query": f"www{i}.example.com"} for i in range(20)]
        assert "DNS Tunneling" not in _types(AnomalyDetectionAgent().run({"events": events}))

    def test_off_hours_is_aggregated_per_user(self):
        events = [{"time": f"02:0{i}:00", "user": "bob", "host": "srv", "result": "Success"} for i in range(5)]
        found = [a for a in AnomalyDetectionAgent().run({"events": events})["result"]["detected_anomalies"]
                 if a["anomaly_type"] == "Off-Hours Activity"]
        assert len(found) == 1
        assert found[0]["evidence"]["event_count"] == 5

    def test_failed_logons_are_not_user_activity(self):
        events = [{"time": "03:00:00", "user": "root", "src_ip": "203.0.113.9", "result": "Failed"}]
        assert "Off-Hours Activity" not in _types(AnomalyDetectionAgent().run({"events": events}))

    def test_powershell_description_is_readable(self):
        out = AnomalyDetectionAgent().run({"events": [{"host": "ws", "process": "powershell.exe",
                                                       "cmdline": "powershell -nop -w hidden -enc AAAA"}]})
        desc = next(a for a in out["result"]["detected_anomalies"] if "PowerShell" in a["anomaly_type"])["description"]
        assert "\\s" not in desc and "-EncodedCommand" in desc

    def test_anomalies_carry_time_evidence(self):
        events = [{"time": f"10:00:0{i}", "user": "root", "src_ip": "203.0.113.9", "result": "Failed"} for i in range(5)]
        bf = next(a for a in AnomalyDetectionAgent().run({"events": events})["result"]["detected_anomalies"]
                  if a["anomaly_type"] == "Brute Force Authentication")
        assert bf["evidence"]["first_seen"] == "10:00:00" and bf["evidence"]["last_seen"] == "10:00:04"


# ── Correlation ──────────────────────────────────────────────────────────────

class TestCorrelation:
    def test_beaconing_is_command_and_control(self):
        out = ThreatCorrelationAgent().run({"anomalies": [{"anomaly_type": "C2 Beaconing", "confidence": 0.9}]})
        assert out["result"]["mitre_attack_mapping"][0]["attack_stage"] == "Command and Control"

    def test_cloud_privilege_escalation_maps_to_t1098(self):
        out = ThreatCorrelationAgent().run({"anomalies": [{"anomaly_type": "Cloud Privilege Escalation"}]})
        assert out["result"]["mitre_attack_mapping"][0]["technique_id"] == "T1098"

    def test_repeated_raw_events_are_collapsed(self):
        events = [{"user": "root", "src_ip": "203.0.113.9", "action": "SSH login", "result": "Failed", "host": "web1"}] * 25
        staged = ThreatCorrelationAgent().run({"anomalies": [], "events": events})["result"]["correlated_events"]
        assert len(staged) == 1
        assert staged[0]["event_count"] == 25 and "25 events" in staged[0]["description"]

    def test_raw_event_description_has_no_placeholder(self):
        out = ThreatCorrelationAgent().run({"anomalies": [], "events": [
            {"src_host": "dc01", "dst_host": "fin02", "method": "WMI", "user": "x"}]})
        assert all("?" not in t["event"] for t in out["result"]["attack_timeline"])


# ── Orchestrator ─────────────────────────────────────────────────────────────

class TestOrchestrator:
    def test_kill_chain_escalates_to_critical(self):
        events = [{"user": "u", "src_ip": "203.0.113.9", "action": "SSH login", "result": "Failed", "host": "b"}] * 5 + [
            {"src_host": "b", "dst_host": "f", "method": "WMI", "user": "u"},
            {"host": "f", "dst_ip": "203.0.113.9", "size_mb": 300},
        ]
        out = SOCOrchestrator().run({"raw_log": "host=b sshd: Failed password for u from 203.0.113.9", "events": events})["result"]
        assert out["severity"] == "Critical"
        assert any("Critical" in n for n in out["quality_control_notes"])

    def test_report_and_final_severity_agree(self):
        events = [{"host": "ws", "process": "powershell.exe", "cmdline": "powershell IEX(New-Object Net.WebClient).DownloadString('x')"}]
        out = SOCOrchestrator().run({"raw_log": "host=ws unknown thing", "events": events})["result"]
        assert out["incident_report"]["incident_overview"]["severity"] == out["severity"] == "Critical"

    def test_pipeline_log_has_per_agent_timing(self):
        out = SOCOrchestrator().run({"raw_log": "Failed password for root from 203.0.113.9",
                                     "events": [{"user": "root", "src_ip": "203.0.113.9", "result": "Failed"}] * 5})["result"]
        done = [e for e in out["pipeline_log"] if e["status"] != "starting"]
        assert len(done) == 5 and all("elapsed_ms" in e for e in done)

    def test_early_close_keeps_triage_step(self):
        out = SOCOrchestrator().run({"raw_log": "2026-01-01T09:00:00Z host=dc01 EventID=4624 Account=CORP\\a"})["result"]
        assert out["pipeline_path"] == "early_close"
        assert [e["step"] for e in out["pipeline_log"]][-1] == "Early Close"
        assert any(e["step"] == "Step 1: Log Triage" for e in out["pipeline_log"])

    def test_report_named_after_primary_anomaly(self):
        events = [{"user": f"u{i}", "src_ip": "203.0.113.9", "result": "Failed"} for i in range(5)]
        out = SOCOrchestrator().run({"raw_log": "EventID=4625 x", "events": events})["result"]
        assert "Password Spraying" in out["executive_summary"]


class TestBaseAgent:
    def test_syslog_timestamp_gets_current_year(self):
        ts = LogTriageAgent().run({"raw_log": "Nov 22 10:50:23 h sshd: Failed password for root from 1.2.3.4"})
        assert not ts["result"]["extracted_indicators"]["timestamp"].startswith("1900")

    def test_run_history_is_bounded(self):
        agent = LogTriageAgent()
        for _ in range(RUN_HISTORY_LIMIT + 25):
            agent.run({"raw_log": "x"})
        assert len(agent.get_run_history()) == RUN_HISTORY_LIMIT


# ── Simulator honesty guarantees ─────────────────────────────────────────────

@pytest.fixture(scope="module")
def batches():
    now = time.time()
    return TelemetrySimulator(threat_rate_multiplier=3).threats(now - 3 * 86400, now, random.Random(3))


class TestSimulator:
    def test_no_future_dated_events(self, batches):
        for b in batches:
            assert all(e.ts <= b.ts + 1e-6 for e in b.events), b.scenario

    def test_external_addresses_are_documentation_ranges(self, batches):
        for b in batches:
            if b.ext_ip:
                assert b.ext_ip.startswith(DOC_RANGES)
                assert geo_for_ip(b.ext_ip)["simulated"] is True

    def test_real_ips_get_no_fake_geolocation(self):
        assert geo_for_ip("8.8.8.8") is None and geo_for_ip("10.0.0.1") is None

    def test_benign_baseline_is_closed_by_triage(self):
        now = time.time()
        orch = SOCOrchestrator()
        for b in TelemetrySimulator(baseline_events_per_hour=600).benign(now - 3600, now, random.Random(5)):
            assert orch.run(b.payload())["result"]["pipeline_path"] == "early_close", b.raw_log

    @pytest.mark.parametrize("name", [s.name for s in TelemetrySimulator().scenarios])
    def test_every_scenario_runs_through_pipeline(self, name):
        batch = TelemetrySimulator().scenario(name, rng=random.Random(11))
        run = SOCOrchestrator().run(batch.payload())
        assert run["status"] == "success"
        assert run["result"]["pipeline_path"] == "full"     # nothing in the threat library is closed as benign
