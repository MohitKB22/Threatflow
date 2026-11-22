"""
Agent 2 – Anomaly Detection Agent
Identifies suspicious behavioural patterns from batches of security events.
"""

from collections import Counter
from datetime import datetime
from typing import Any, Dict, List, Optional

from .base_agent import BaseAgent


# ──────────────────────────────────────────────────────────────────────────────
# Thresholds / knobs
# ──────────────────────────────────────────────────────────────────────────────

BRUTE_FORCE_THRESHOLD = 4           # failed logins from same IP within window
SPRAY_USER_THRESHOLD = 3            # distinct users tried from same IP
BEACON_REGULARITY_THRESHOLD = 0.85  # 0-1, how uniform the intervals are
LARGE_TRANSFER_MB = 100             # bytes → consider suspicious

# MITRE mapping for detected patterns
TECHNIQUE_MAP = {
    "brute_force":          ("T1110.001", "Brute Force: Password Guessing"),
    "password_spraying":    ("T1110.003", "Brute Force: Password Spraying"),
    "impossible_travel":    ("T1078",     "Valid Accounts"),
    "mfa_bypass":           ("T1556.006", "Modify Authentication Process: MFA"),
    "powershell_abuse":     ("T1059.001", "Command and Scripting Interpreter: PowerShell"),
    "script_abuse":         ("T1059",     "Command and Scripting Interpreter"),
    "beaconing":            ("T1071.001", "Application Layer Protocol: Web Protocols"),
    "dns_tunneling":        ("T1071.004", "Application Layer Protocol: DNS"),
    "lateral_movement":     ("T1047",     "Windows Management Instrumentation"),
    "data_exfiltration":    ("T1041",     "Exfiltration Over C2 Channel"),
    "privilege_escalation": ("T1078.002", "Valid Accounts: Domain Accounts"),
    "cloud_iam_abuse":      ("T1098",     "Account Manipulation"),
    "credential_dumping":   ("T1003",     "OS Credential Dumping"),
    "persistence":          ("T1547",     "Boot or Logon Autostart Execution"),
    "process_injection":    ("T1055",     "Process Injection"),
    "off_hours_activity":   ("T1078",     "Valid Accounts – off-hours use"),
    "privileged_group":     ("T1098.007", "Account Manipulation: Additional Local or Domain Groups"),
}

# Privileged-group membership changes (Windows event IDs + command patterns)
PRIV_GROUP_EVENT_IDS = {"4728", "4732", "4756"}
PRIV_GROUP_PATTERNS = [
    r"net(?:1)?(?:\.exe)?\s+(?:local)?group\s+.*admin.*\s/add",
    r"Add-ADGroupMember\s+.*(?:Admins|Administrators)",
    r"Add-LocalGroupMember\s+.*Administrators",
    r"usermod\s+-aG\s+(?:sudo|wheel|root)",
]

# DNS tunnelling heuristics
DNS_LABEL_LEN_THRESHOLD = 40        # a single DNS label this long is highly unusual
DNS_TUNNEL_MIN_QUERIES = 5          # long-label queries to the same base domain


class AnomalyDetectionAgent(BaseAgent):
    """
    Runs a suite of heuristic detectors over a list of security events
    and returns structured anomaly findings.
    """

    def __init__(self):
        super().__init__(
            name="AnomalyDetectionAgent",
            description="Identifies suspicious behavioural patterns using heuristic detectors."
        )

    # ──────────────────────────────────────────────────────────────────────
    # Core analysis
    # ──────────────────────────────────────────────────────────────────────

    def analyze(self, data: Any) -> Dict:
        events: List[Dict] = self._normalise_input(data)
        anomalies: List[Dict] = []

        # Run every detector
        detectors = [
            self._detect_brute_force,
            self._detect_password_spray,
            self._detect_impossible_travel,
            self._detect_powershell_abuse,
            self._detect_beaconing,
            self._detect_large_transfer,
            self._detect_off_hours,
            self._detect_cloud_priv_escalation,
            self._detect_credential_dumping,
            self._detect_lateral_movement,
            self._detect_privileged_group_change,
            self._detect_dns_tunneling,
        ]
        for detector in detectors:
            try:
                found = detector(events)
                if found:
                    anomalies.extend(found if isinstance(found, list) else [found])
            except Exception:       # noqa: BLE001 — keep pipeline running
                pass

        overall_risk = self._overall_risk(anomalies)
        return {
            "detected_anomalies": anomalies,
            "total_anomalies": len(anomalies),
            "overall_threat_assessment": overall_risk,
            "recommended_next_steps": self._next_steps(anomalies),
        }

    # ──────────────────────────────────────────────────────────────────────
    # Input normalisation
    # ──────────────────────────────────────────────────────────────────────

    @staticmethod
    def _normalise_input(data: Any) -> List[Dict]:
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            return data.get("events", [data])
        return []

    # ──────────────────────────────────────────────────────────────────────
    # Detectors
    # ──────────────────────────────────────────────────────────────────────

    def _detect_brute_force(self, events: List[Dict]) -> Optional[List[Dict]]:
        """Same IP → many failed auth attempts against same user."""
        counter: Counter = Counter()
        times: Dict[tuple, List[str]] = {}
        hosts: Dict[tuple, set] = {}
        for e in events:
            if str(e.get("result", "")).lower() in ("failed", "failure") and e.get("src_ip"):
                key = (e["src_ip"], e.get("user", e.get("username", "?")))
                counter[key] += 1
                if e.get("time"):
                    times.setdefault(key, []).append(str(e["time"]))
                if e.get("host"):
                    hosts.setdefault(key, set()).add(e["host"])

        findings = []
        for (ip, user), count in counter.items():
            if count >= BRUTE_FORCE_THRESHOLD:
                tid, tname = TECHNIQUE_MAP["brute_force"]
                findings.append(self._build_anomaly(
                    atype="Brute Force Authentication",
                    description=f"{count} failed login attempts for '{user}' from {ip}.",
                    evidence={"source_ip": ip, "target_user": user, "failed_attempts": count,
                              **self._time_span(times.get((ip, user))),
                              **({"hosts": sorted(hosts[(ip, user)])} if (ip, user) in hosts else {})},
                    confidence=min(0.99, 0.70 + count * 0.03),
                    risk="Critical" if count > 10 else "High",
                    technique_id=tid, technique_name=tname,
                ))
        return findings or None

    def _detect_password_spray(self, events: List[Dict]) -> Optional[List[Dict]]:
        """Same IP, multiple distinct users failed."""
        ip_users: Dict[str, set] = {}
        ip_times: Dict[str, List[str]] = {}
        for e in events:
            if str(e.get("result", "")).lower() in ("failed", "failure") and e.get("src_ip"):
                ip = e["src_ip"]
                user = e.get("user", e.get("username", "?"))
                ip_users.setdefault(ip, set()).add(user)
                if e.get("time"):
                    ip_times.setdefault(ip, []).append(str(e["time"]))

        findings = []
        for ip, users in ip_users.items():
            if len(users) >= SPRAY_USER_THRESHOLD:
                tid, tname = TECHNIQUE_MAP["password_spraying"]
                findings.append(self._build_anomaly(
                    atype="Password Spraying",
                    description=f"{len(users)} distinct accounts targeted from {ip}.",
                    evidence={"source_ip": ip, "targeted_accounts": sorted(users),
                              **self._time_span(ip_times.get(ip))},
                    confidence=0.90,
                    risk="High",
                    technique_id=tid, technique_name=tname,
                ))
        return findings or None

    def _detect_impossible_travel(self, events: List[Dict]) -> Optional[List[Dict]]:
        """Same user, two geographically distant locations in short window."""
        user_events: Dict[str, List[Dict]] = {}
        for e in events:
            user = e.get("user", e.get("username"))
            if user and e.get("location"):
                user_events.setdefault(user, []).append(e)

        findings = []
        for user, evts in user_events.items():
            locations = list({e["location"] for e in evts})
            if len(locations) >= 2:
                tid, tname = TECHNIQUE_MAP["impossible_travel"]
                findings.append(self._build_anomaly(
                    atype="Impossible Travel",
                    description=f"User '{user}' authenticated from {locations} — impossible without credential compromise.",
                    evidence={"user": user, "locations": locations,
                              **self._time_span([str(e["time"]) for e in evts if e.get("time")])},
                    confidence=0.95,
                    risk="Critical",
                    technique_id=tid, technique_name=tname,
                ))
        return findings or None

    @staticmethod
    def _detect_powershell_abuse(events: List[Dict]) -> Optional[List[Dict]]:
        """Suspicious PowerShell execution patterns."""
        import re
        # (regex, analyst-friendly label)
        SUSPICIOUS_PATTERNS = [
            (r"-[Ee]nc(?:odedCommand)?\b", "-EncodedCommand"),
            (r"-[Nn][Oo][Pp](?:rofile)?\b", "-NoProfile"),
            (r"-[Ww](?:indowStyle)?\s*[Hh]idden", "hidden window"),
            (r"IEX\s*\(", "IEX"),
            (r"Invoke-Expression", "Invoke-Expression"),
            (r"DownloadString|DownloadFile", "remote download"),
            (r"FromBase64String", "Base64 decode"),
            (r"Net\.WebClient|WebClient", "Net.WebClient"),
        ]
        findings = []
        for e in events:
            cmdline = e.get("cmdline", e.get("command_line", ""))
            proc = e.get("process", "")
            if "powershell" not in proc.lower() and "powershell" not in cmdline.lower():
                continue
            hits = [label for p, label in SUSPICIOUS_PATTERNS if re.search(p, cmdline, re.IGNORECASE)]
            if hits:
                findings.append({
                    "anomaly_type": "Suspicious PowerShell Execution",
                    "description": (
                        f"PowerShell on {e.get('host', '?')} executed with suspicious "
                        f"patterns: {', '.join(hits)}."
                    ),
                    "evidence": {"host": e.get("host"), "user": e.get("user"), "cmdline": cmdline,
                                 "time": e.get("time")},
                    "risk": "Critical",
                    "confidence": 0.97,
                    "mitre_technique": "T1059.001 – PowerShell",
                })
        return findings or None

    def _detect_beaconing(self, events: List[Dict]) -> Optional[List[Dict]]:
        """Detect regular periodic outbound connections (C2 beacon)."""
        # Group by (host, dst_ip)
        sessions: Dict[tuple, List] = {}
        for e in events:
            key = (e.get("host"), e.get("dst_ip"))
            if all(key):
                sessions.setdefault(key, []).append(e)

        findings = []
        for (host, dst), evts in sessions.items():
            if len(evts) < 4:
                continue
            intervals = [e.get("interval_sec") for e in evts]
            intervals = [i for i in intervals if isinstance(i, (int, float))]
            if not intervals:
                continue
            avg = sum(intervals) / len(intervals)
            regularity = 1 - (max(intervals) - min(intervals)) / (avg + 1e-9)
            if regularity >= BEACON_REGULARITY_THRESHOLD:
                tid, tname = TECHNIQUE_MAP["beaconing"]
                findings.append(self._build_anomaly(
                    atype="C2 Beaconing",
                    description=f"Host {host} beaconing to {dst} every ~{avg:.0f}s (regularity={regularity:.2f}).",
                    evidence={"host": host, "dst_ip": dst, "beacon_interval_sec": round(avg), "samples": len(evts),
                              **self._time_span([str(e["time"]) for e in evts if e.get("time")])},
                    confidence=min(0.99, 0.70 + regularity * 0.29),
                    risk="High",
                    technique_id=tid, technique_name=tname,
                ))
        return findings or None

    def _detect_large_transfer(self, events: List[Dict]) -> Optional[List[Dict]]:
        findings = []
        for e in events:
            mb = e.get("size_mb") or (e.get("bytes", 0) / 1_000_000)
            if mb >= LARGE_TRANSFER_MB:
                tid, tname = TECHNIQUE_MAP["data_exfiltration"]
                findings.append(self._build_anomaly(
                    atype="Potential Data Exfiltration",
                    description=f"{mb:.1f} MB transferred from {e.get('host')} to {e.get('dst_ip')}.",
                    evidence={"host": e.get("host"), "dst_ip": e.get("dst_ip"), "size_mb": mb,
                              "time": e.get("time")},
                    confidence=0.80,
                    risk="High",
                    technique_id=tid, technique_name=tname,
                ))
        return findings or None

    @staticmethod
    def _detect_off_hours(events: List[Dict]) -> Optional[List[Dict]]:
        """Activity between 22:00–05:00 for non-service accounts.

        Aggregated to ONE finding per user so a burst of after-hours events
        produces a single anomaly (with the event count and time span) instead
        of flooding the timeline with near-identical findings.
        """
        per_user: Dict[str, Dict] = {}
        for e in events:
            t = e.get("time", "")
            user = e.get("user", e.get("username", ""))
            if not t or not user or "svc_" in str(user).lower():
                continue
            # A failed logon is an attempt *against* the account, not activity by it.
            if str(e.get("result", "")).lower() in ("failed", "failure"):
                continue
            try:
                hour = int(str(t).split(":")[0])
            except (ValueError, IndexError):
                continue
            if hour >= 22 or hour <= 5:
                bucket = per_user.setdefault(user, {"times": [], "hosts": set()})
                bucket["times"].append(str(t))
                host = e.get("host") or e.get("src_host")
                if host:
                    bucket["hosts"].add(host)

        findings = []
        for user, info in per_user.items():
            times = sorted(info["times"])
            count = len(times)
            span = times[0] if count == 1 else f"{times[0]}–{times[-1]}"
            findings.append({
                "anomaly_type": "Off-Hours Activity",
                "description": (
                    f"User '{user}' active at {span} — outside business hours"
                    + (f" ({count} events)." if count > 1 else ".")
                ),
                "evidence": {"user": user, "time": times[0], "times": times,
                             "event_count": count, "hosts": sorted(info["hosts"])},
                "risk": "Medium",
                "confidence": 0.70 if count == 1 else min(0.85, 0.70 + 0.03 * count),
                "mitre_technique": "T1078 – Valid Accounts",
            })
        return findings or None

    @staticmethod
    def _detect_cloud_priv_escalation(events: List[Dict]) -> Optional[List[Dict]]:
        HIGH_RISK_ACTIONS = {"createaccesskey", "attachuserpolicy", "putrolepolicy", "administeraccounts"}
        findings = []
        for e in events:
            action = str(e.get("action", "")).lower()
            policy = str(e.get("policy", "")).lower()
            if action in HIGH_RISK_ACTIONS or "administratoraccess" in policy:
                findings.append({
                    "anomaly_type": "Cloud Privilege Escalation",
                    "description": f"High-risk cloud IAM action '{e.get('action')}' by '{e.get('user')}'.",
                    "evidence": {"user": e.get("user"), "action": e.get("action"), "policy": e.get("policy"),
                                 "src_ip": e.get("src_ip"), "time": e.get("time")},
                    "risk": "Critical",
                    "confidence": 0.95,
                    "mitre_technique": "T1098 – Account Manipulation",
                })
        return findings or None

    @staticmethod
    def _detect_credential_dumping(events: List[Dict]) -> Optional[List[Dict]]:
        import re
        patterns = [r"mimikatz", r"lsass", r"procdump", r"sekurlsa", r"ntds\.dit", r"vssadmin"]
        findings = []
        for e in events:
            cmdline = e.get("cmdline", e.get("command_line", ""))
            hits = [p for p in patterns if re.search(p, cmdline, re.IGNORECASE)]
            if hits:
                findings.append({
                    "anomaly_type": "Credential Dumping",
                    "description": f"Credential-dumping tool indicators found: {hits}",
                    "evidence": {"host": e.get("host"), "user": e.get("user"), "cmdline": cmdline,
                                 "time": e.get("time")},
                    "risk": "Critical",
                    "confidence": 0.98,
                    "mitre_technique": "T1003 – OS Credential Dumping",
                })
        return findings or None

    @staticmethod
    def _detect_lateral_movement(events: List[Dict]) -> Optional[List[Dict]]:
        LM_METHODS = {"wmi", "psexec", "wmiexec", "smbexec", "pass-the-hash", "pass-the-ticket"}
        findings = []
        for e in events:
            method = str(e.get("method", "")).lower()
            if method in LM_METHODS:
                findings.append({
                    "anomaly_type": "Lateral Movement",
                    "description": f"Lateral movement via {e.get('method')} from {e.get('src_host')} to {e.get('dst_host')}.",
                    "evidence": {"src_host": e.get("src_host"), "dst_host": e.get("dst_host"), "method": e.get("method"),
                                 "user": e.get("user"), "time": e.get("time")},
                    "risk": "High",
                    "confidence": 0.90,
                    "mitre_technique": "T1047 – WMI / T1021 – Remote Services",
                })
        return findings or None

    def _detect_privileged_group_change(self, events: List[Dict]) -> Optional[List[Dict]]:
        """Accounts added to Domain Admins / local Administrators / sudo groups."""
        import re
        findings = []
        for e in events:
            cmdline = str(e.get("cmdline", e.get("command_line", "")))
            event_id = str(e.get("event_id", e.get("EventID", "")))
            hit = event_id in PRIV_GROUP_EVENT_IDS or any(
                re.search(p, cmdline, re.IGNORECASE) for p in PRIV_GROUP_PATTERNS
            )
            if not hit:
                continue
            tid, tname = TECHNIQUE_MAP["privileged_group"]
            target = e.get("target_user") or self._group_add_target(cmdline)
            findings.append(self._build_anomaly(
                atype="Privileged Group Modification",
                description=(
                    f"Account '{target or '?'}' added to a privileged group on "
                    f"{e.get('host', '?')} by '{e.get('user', '?')}'."
                ),
                evidence={"host": e.get("host"), "user": e.get("user"),
                          "target_user": target, "cmdline": cmdline or None,
                          "event_id": event_id or None, "time": e.get("time")},
                confidence=0.93,
                risk="Critical",
                technique_id=tid, technique_name=tname,
            ))
        return findings or None

    @staticmethod
    def _group_add_target(cmdline: str) -> Optional[str]:
        import re
        m = re.search(r"group\s+(?:'[^']+'|\"[^\"]+\"|\S+)\s+(\S+)\s+/add", cmdline, re.IGNORECASE)
        return m.group(1).strip("'\"") if m else None

    def _detect_dns_tunneling(self, events: List[Dict]) -> Optional[List[Dict]]:
        """Many DNS queries with abnormally long labels to the same base domain."""
        per_domain: Dict[tuple, List[str]] = {}
        dns_times: Dict[tuple, List[str]] = {}
        for e in events:
            query = str(e.get("query", e.get("dns_query", "")))
            if not query or "." not in query:
                continue
            labels = query.strip(".").split(".")
            if max(len(l) for l in labels) < DNS_LABEL_LEN_THRESHOLD:
                continue
            base = ".".join(labels[-2:])
            per_domain.setdefault((e.get("host"), base), []).append(query)
            if e.get("time"):
                dns_times.setdefault((e.get("host"), base), []).append(str(e["time"]))

        findings = []
        for (host, base), queries in per_domain.items():
            if len(queries) < DNS_TUNNEL_MIN_QUERIES:
                continue
            tid, tname = TECHNIQUE_MAP["dns_tunneling"]
            findings.append(self._build_anomaly(
                atype="DNS Tunneling",
                description=(
                    f"Host {host or '?'} sent {len(queries)} DNS queries with encoded "
                    f"long subdomains to {base}."
                ),
                evidence={"host": host, "domain": base, "query_count": len(queries),
                          "sample_query": queries[0], **self._time_span(dns_times.get((host, base)))},
                confidence=min(0.97, 0.80 + 0.01 * len(queries)),
                risk="High",
                technique_id=tid, technique_name=tname,
            ))
        return findings or None

    # ──────────────────────────────────────────────────────────────────────
    # Aggregation helpers
    # ──────────────────────────────────────────────────────────────────────

    @staticmethod
    def _time_span(times: Optional[List[str]]) -> Dict:
        """{'time', 'first_seen', 'last_seen'} for a list of HH:MM:SS / ISO strings."""
        times = sorted(t for t in (times or []) if t)
        if not times:
            return {}
        return {"time": times[0], "first_seen": times[0], "last_seen": times[-1]}

    @staticmethod
    def _build_anomaly(atype, description, evidence, confidence, risk, technique_id, technique_name) -> Dict:
        return {
            "anomaly_type": atype,
            "description": description,
            "evidence": evidence,
            "risk": risk,
            "confidence": round(confidence, 2),
            "mitre_technique": f"{technique_id} – {technique_name}",
        }

    @staticmethod
    def _overall_risk(anomalies: List[Dict]) -> str:
        risk_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
        if not anomalies:
            return "No anomalies detected"
        top = max(anomalies, key=lambda a: risk_order.get(a.get("risk", "").lower(), 0))
        return f"Overall Risk: {top['risk'].upper()} — highest-risk anomaly: {top['anomaly_type']}"

    @staticmethod
    def _next_steps(anomalies: List[Dict]) -> List[str]:
        steps = set()
        for a in anomalies:
            atype = a.get("anomaly_type", "").lower()
            if "brute force" in atype or "spray" in atype:
                steps.add("Block source IP at perimeter; enforce account lockout policy.")
            if "impossible travel" in atype:
                steps.add("Immediately revoke user session tokens and force re-authentication with MFA.")
            if "powershell" in atype:
                steps.add("Capture full process tree and memory dump from affected host.")
            if "beaconing" in atype or "exfiltration" in atype:
                steps.add("Block destination IP; capture full packet capture for forensic review.")
            if "cloud" in atype:
                steps.add("Revoke IAM access keys; audit all recent AWS CloudTrail events.")
            if "credential" in atype:
                steps.add("Force password reset for all potentially harvested accounts.")
            if "lateral" in atype:
                steps.add("Segment affected network zones; review SMB/WMI access control lists.")
            if "privileged group" in atype:
                steps.add("Revert the group membership change and audit who performed it.")
            if "dns tunnel" in atype:
                steps.add("Sinkhole the tunnelling domain; inspect the host for DNS-based C2 implants.")
        return sorted(steps) or ["No specific next steps — monitor for escalation."]
