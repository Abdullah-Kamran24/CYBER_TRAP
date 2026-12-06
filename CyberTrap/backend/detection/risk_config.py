"""
Configurable risk thresholds and evidence weights (one place for all engines).

Defaults follow the CyberTrap demonstration policy. They are starting values
for a laboratory, not universal security standards. Override any of them
with a JSON file named by CYBERTRAP_RISK_CONFIG, for example:

    {"thresholds": {"Medium": 25}, "weights": {"decoy_access": 25}}

Severity (score is always 0..100):
    0-20 Low | 21-40 Medium | 41-70 High | 71-100 Critical
"""

import json
import os

DEFAULT_THRESHOLDS = {"Medium": 21, "High": 41, "Critical": 71}

# Evidence weights. Each rule is counted at most once per session (and once
# per observed attacker), so repeated or duplicate events never add points twice.
DEFAULT_WEIGHTS = {
    # SSH
    "failed_single": 5,         # one or two failed logins
    "failed_multiple": 15,      # repeated failed logins (3 or more)
    "failed_burst": 25,         # brute force: 5 or more failures within 60 seconds
    "username_enum": 10,
    "decoy_login": 10,          # accepted login to the decoy terminal
    "discovery": 10,
    "credential_access": 20,    # suspicious command
    "tool_download": 20,        # suspicious command
    "execution": 20,            # suspicious command
    "defense_evasion": 20,      # suspicious command
    "privilege": 20,            # suspicious command
    "ssh_decoy_access": 20,     # decoy file accessed in Cowrie
    # HTTP
    "http_failed_single": 5,
    "http_failed_multiple": 15,
    "http_login_accepted": 10,
    "probe": 10,                # suspicious URL probing
    "admin_login": 10,          # fake admin console login attempt
    "denied_decoy": 10,
    "decoy_access": 20,         # decoy file viewed or downloaded
    "multiple_decoys": 10,
    "admin_decoy": 5,           # legacy administrative decoy documents
    "advanced_level": 5,
    "honeytoken": 30,
    # Shown as context only (counted in the observed-attacker risk instead).
    "decoy_correlation": 0,
    "honeytoken_correlation": 0,
    "ssh_correlation": 0,
    # Observed-attacker aggregation
    "cross_protocol": 10,       # evidence on both SSH and HTTP honeypots
    # Isolation Forest flag (session risk only; never decides Critical)
    "ml_anomaly": 10,
}

ATTACKER_WINDOW_DAYS = 30

# Failed-login thresholds (used by rule_engine, deception_engine and attacker_risk).
REPEATED_FAILURES = 3          # 3 or more failed logins -> "repeated" (replaces the single +5)
BURST_FAILURES = 5             # SSH only: 5 or more failures ...
BURST_WINDOW_SECONDS = 60      # ... within 60 seconds -> brute force (replaces +15)

# Rules of one family are alternatives: only the highest applies, never two.
FAMILIES = {
    "ssh_failed_logins": ("failed_burst", "failed_multiple", "failed_single"),
    "http_failed_logins": ("http_failed_multiple", "http_failed_single"),
}

# rule -> (event type that triggers it, plain-language reason) for risk history,
# terminal updates and the dashboard. Event types match the stored events.
RULE_INFO = {
    "failed_single": ("cowrie.login.failed", "Failed SSH login attempt(s) on the honeypot."),
    "failed_multiple": ("cowrie.login.failed", "Repeated failed SSH logins (3 or more): password guessing."),
    "failed_burst": ("cowrie.login.failed", "SSH brute force: 5 or more failed logins within 60 seconds."),
    "username_enum": ("cowrie.login.failed", "Several different usernames tried: username enumeration."),
    "decoy_login": ("cowrie.login.success", "Logged in to the fake SSH terminal."),
    "discovery": ("cowrie.command.input", "Ran system discovery commands after logging in."),
    "credential_access": ("cowrie.command.input", "Suspicious command: tried to read credential files."),
    "tool_download": ("cowrie.command.input", "Suspicious command: tried to download tools or payloads."),
    "execution": ("cowrie.command.input", "Suspicious command: prepared execution or persistence."),
    "defense_evasion": ("cowrie.command.input", "Suspicious command: tried to erase history or logs."),
    "privilege": ("cowrie.command.input", "Suspicious command: tried to escalate privileges."),
    "ssh_decoy_access": ("decoy.accessed", "Opened a planted decoy file in the fake SSH server."),
    "http_failed_single": ("http.login.failed", "Failed login on the fake company portal."),
    "http_failed_multiple": ("http.login.failed", "Repeated failed portal logins (3 or more): password guessing."),
    "http_login_accepted": ("http.login.accepted", "Logged in to the fake portal with the demo account."),
    "probe": ("http.probe.suspicious", "Probed the web server for sensitive or hidden paths."),
    "admin_login": ("http.admin.login_attempt", "Tried to log in to the fake admin console."),
    "denied_decoy": ("http.decoy.denied", "Requested protected decoy documents without access."),
    "decoy_access": ("decoy.accessed", "Viewed or downloaded a planted decoy document."),
    "multiple_decoys": ("decoy.accessed", "Accessed several different decoy documents."),
    "admin_decoy": ("decoy.downloaded", "Downloaded an administrative decoy document."),
    "advanced_level": ("http.deception.changed", "Interaction escalated the portal's deception level."),
    "honeytoken": ("honeytoken.triggered", "Used the planted fake API key (honeytoken)."),
    "cross_protocol": ("correlation", "Same source IP produced evidence on both SSH and HTTP honeypots."),
    "ml_anomaly": ("ml.anomaly", "Machine-learning anomaly flag (context, not a confirmed attack)."),
}


def rule_event_type(rule):
    return RULE_INFO.get(rule, ("", ""))[0] or None


def rule_reason(rule):
    return RULE_INFO.get(rule, ("", ""))[1] or rule


def _load():
    thresholds = dict(DEFAULT_THRESHOLDS)
    weights = dict(DEFAULT_WEIGHTS)
    window = ATTACKER_WINDOW_DAYS
    path = os.environ.get("CYBERTRAP_RISK_CONFIG")
    if path:
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
            for name, value in (data.get("thresholds") or {}).items():
                if name in thresholds and isinstance(value, int) and 1 <= value <= 100:
                    thresholds[name] = value
            for name, value in (data.get("weights") or {}).items():
                if isinstance(value, int) and 0 <= value <= 100:
                    weights[name] = value
            if isinstance(data.get("attacker_window_days"), int) and 1 <= data["attacker_window_days"] <= 365:
                window = data["attacker_window_days"]
        except (OSError, ValueError, AttributeError) as error:
            print(f"[WARN] Risk configuration {path} ignored: {error}")
    if not thresholds["Medium"] < thresholds["High"] < thresholds["Critical"]:
        thresholds = dict(DEFAULT_THRESHOLDS)
    return thresholds, weights, window


THRESHOLDS, WEIGHTS, WINDOW_DAYS = _load()
CRITICAL_MIN = THRESHOLDS["Critical"]


def clamp(score):
    return max(0, min(100, int(score or 0)))


def level_for(score):
    if score is None:
        return None
    score = clamp(score)
    if score >= THRESHOLDS["Critical"]:
        return "Critical"
    if score >= THRESHOLDS["High"]:
        return "High"
    if score >= THRESHOLDS["Medium"]:
        return "Medium"
    return "Low"


def weight(rule):
    return WEIGHTS.get(rule, 0)


def describe():
    """Thresholds and weights for the dashboard (explainability)."""
    return {
        "thresholds": [
            {"level": "Low", "min": 0, "max": THRESHOLDS["Medium"] - 1},
            {"level": "Medium", "min": THRESHOLDS["Medium"], "max": THRESHOLDS["High"] - 1},
            {"level": "High", "min": THRESHOLDS["High"], "max": THRESHOLDS["Critical"] - 1},
            {"level": "Critical", "min": THRESHOLDS["Critical"], "max": 100},
        ],
        "weights": dict(WEIGHTS),
        "attacker_window_days": WINDOW_DAYS,
        "failed_logins": {
            "repeated_threshold": REPEATED_FAILURES, "burst_threshold": BURST_FAILURES,
            "burst_window_seconds": BURST_WINDOW_SECONDS,
            "explanation": (
                f"1-{REPEATED_FAILURES - 1} failed logins: +{WEIGHTS.get('failed_single', 0)}; "
                f"{REPEATED_FAILURES}+ failed logins: +{WEIGHTS.get('failed_multiple', 0)} (replaces the +{WEIGHTS.get('failed_single', 0)}); "
                f"SSH {BURST_FAILURES}+ within {BURST_WINDOW_SECONDS} s: +{WEIGHTS.get('failed_burst', 0)} (replaces both). "
                "Session risk counts the failures of that session once; observed-attacker risk counts the failures of "
                "all sessions from the same IP with the same thresholds, still only one tier per protocol."),
        },
        "rules": {rule: {"event_type": info[0], "reason": info[1], "points": WEIGHTS.get(rule, 0)}
                  for rule, info in RULE_INFO.items()},
        "note": "Configurable starting values for a laboratory, not universal security standards. "
                "Each evidence type counts once; scores are capped at 100.",
    }
