"""Small MITRE ATT&CK reference used for display (tactic order, parent technique names)."""

from __future__ import annotations

# Enterprise tactics in kill-chain order (the stages the correlation agent emits).
TACTICS = [
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
]
TACTIC_ORDER = {name: i for i, (_, name) in enumerate(TACTICS)}
TACTIC_ID = {name: tid for tid, name in TACTICS}

# Parent technique names, used to roll sub-techniques up (T1110.001 → T1110).
PARENT_NAMES = {
    "T1003": "OS Credential Dumping",
    "T1021": "Remote Services",
    "T1041": "Exfiltration Over C2 Channel",
    "T1046": "Network Service Discovery",
    "T1047": "Windows Management Instrumentation",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1053": "Scheduled Task/Job",
    "T1055": "Process Injection",
    "T1059": "Command and Scripting Interpreter",
    "T1068": "Exploitation for Privilege Escalation",
    "T1070": "Indicator Removal",
    "T1071": "Application Layer Protocol",
    "T1074": "Data Staged",
    "T1078": "Valid Accounts",
    "T1083": "File and Directory Discovery",
    "T1098": "Account Manipulation",
    "T1110": "Brute Force",
    "T1119": "Automated Collection",
    "T1133": "External Remote Services",
    "T1136": "Create Account",
    "T1485": "Data Destruction",
    "T1486": "Data Encrypted for Impact",
    "T1547": "Boot or Logon Autostart Execution",
    "T1550": "Use Alternate Authentication Material",
    "T1556": "Modify Authentication Process",
    "T1566": "Phishing",
}


def parent_id(technique_id: str) -> str:
    return technique_id.split(".")[0]


def parent_name(technique_id: str, fallback: str = "") -> str:
    return PARENT_NAMES.get(parent_id(technique_id), fallback.split(":")[0].strip() or technique_id)


def attack_url(technique_id: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"
