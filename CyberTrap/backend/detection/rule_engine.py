"""
Phase 3 - Explainable rule-based risk scoring for SSH sessions.

Every rule that fires adds points and records the evidence (the actual
stored events) that triggered it. Results are written to
risk_assessments:

    risk_score   0..100 (capped)
    risk_level   Low / Medium / High / Critical
    explanation  JSON list of "Rule title: +points" strings
    evidence     JSON list of {rule, title, points, evidence[]}

The score is an experimental investigation priority, not a probability.
Each rule counts once per session, so repeated events never add points twice.
Weights and thresholds: backend/detection/risk_config.py.
"""

import json
from datetime import datetime, timezone

from backend.correlation import CORRELATION_WINDOW, CORRELATION_WINDOW_HOURS
from backend.database import ensure_column, get_connection, initialize_database, table_exists
from backend.deception.catalog import redact_secrets, ssh_decoys_in_command
from backend.detection.risk_config import (BURST_FAILURES, BURST_WINDOW_SECONDS, REPEATED_FAILURES,
                                           level_for, weight)
from backend.intelligence.attack_classifier import classify_command, command_name

DISCOVERY = {
    "Identity discovery",
    "System discovery",
    "Network discovery",
    "Process discovery",
}

# rule id -> (title, points). Points come from backend/detection/risk_config.py.
_TITLES = {
    "decoy_login": "Successful login to the decoy terminal",
    "failed_burst": "Repeated login failures (5 or more within 60 seconds)",
    "failed_multiple": "Repeated failed logins (3 or more)",
    "failed_single": "Failed login",
    "username_enum": "Username enumeration (3 or more usernames)",
    "discovery": "System discovery sequence",
    "credential_access": "Suspicious command: sensitive credential file accessed",
    "tool_download": "Suspicious command: download of tools or payloads",
    "execution": "Suspicious command: execution preparation or persistence",
    "defense_evasion": "Suspicious command: history or log tampering",
    "privilege": "Suspicious command: privilege escalation attempt",
    "ssh_decoy_access": "SSH decoy file accessed",
    "decoy_correlation": f"Possible correlation (context only): same source IP accessed HTTP decoy documents within {CORRELATION_WINDOW_HOURS} h",
    "honeytoken_correlation": f"Possible correlation (context only): same source IP used the honeytoken within {CORRELATION_WINDOW_HOURS} h",
}
RULES = {rule: (title, weight(rule)) for rule, title in _TITLES.items()}

CORRELATION_CAVEAT = "IP-based correlation, not verified attacker identity"
DECOY_EVENT_TYPES = ("http.decoy.accessed", "decoy.accessed", "decoy.downloaded")
TOKEN_EVENT_TYPES = ("http.honeytoken.triggered", "honeytoken.triggered")


def get_risk_level(score):
    """Severity for a 0..100 score (thresholds in risk_config: 0-20 Low, 21-40 Medium, 41-70 High, 71+ Critical)."""
    return level_for(score)


def parse_time(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def repeated_failures(events, threshold=BURST_FAILURES, window_seconds=BURST_WINDOW_SECONDS):
    """True if `threshold` failed logins happened within `window_seconds`."""
    times = sorted(
        t for t in (parse_time(e["timestamp"]) for e in events if e["event_type"] == "cowrie.login.failed") if t
    )
    left = 0
    for right in range(len(times)):
        while (times[right] - times[left]).total_seconds() > window_seconds:
            left += 1
        if right - left + 1 >= threshold:
            return True
    return False


def short_time(value):
    parsed = parse_time(value)
    return parsed.strftime("%H:%M:%S") if parsed else "?"


def related_http_activity(conn, session):
    """HTTP decoy sessions from the same source IP within the correlation window."""
    if not session["source_ip"] or not table_exists(conn, "http_sessions") or not table_exists(conn, "deception_events"):
        return []

    start = parse_time(session["first_seen"])
    end = parse_time(session["last_seen"]) or start
    related = []

    for http in conn.execute("SELECT * FROM http_sessions WHERE source_ip = ?", (session["source_ip"],)):
        first = parse_time(http["first_seen"])
        last = parse_time(http["last_seen"]) or first
        if start and first and (first > end + CORRELATION_WINDOW or last < start - CORRELATION_WINDOW):
            continue
        events = conn.execute(
            """
            SELECT event_type, event_time, details FROM deception_events
            WHERE session_id = ? AND event_type IN (?, ?, ?, ?, ?)
            ORDER BY event_time
            """,
            (http["session_id"], *DECOY_EVENT_TYPES, *TOKEN_EVENT_TYPES),
        ).fetchall()
        for event in events:
            try:
                details = json.loads(event["details"] or "{}")
            except ValueError:
                details = {}
            related.append({
                "http_session": http["session_id"],
                "event_type": event["event_type"],
                "event_time": event["event_time"],
                "filename": details.get("filename"),
            })
    return related


def assess_session(conn, session):
    """Return (score, level, reasons, evidence) for one SSH session."""
    events = conn.execute(
        "SELECT * FROM events WHERE session_id = ? ORDER BY timestamp, id",
        (session["session_id"],),
    ).fetchall()

    fired = {}

    def fire(rule, items):
        if items:
            fired[rule] = items

    failures = [e for e in events if e["event_type"] == "cowrie.login.failed"]
    successes = [e for e in events if e["event_type"] == "cowrie.login.success"]
    usernames = sorted({e["username"] for e in events if e["username"]})

    fire("decoy_login", [f"{short_time(e['timestamp'])} login accepted for '{e['username']}'" for e in successes])

    failure_lines = [f"{short_time(e['timestamp'])} failed login for '{e['username']}'" for e in failures]
    if repeated_failures(events):
        fire("failed_burst", failure_lines)
    elif len(failures) >= REPEATED_FAILURES:
        fire("failed_multiple", failure_lines)
    else:
        fire("failed_single", failure_lines)

    if len(usernames) >= 3:
        fire("username_enum", [f"Usernames tried: {', '.join(usernames)}"])

    by_category = {}
    discovery_names = {}
    for event in events:
        if not event["command"]:
            continue
        category, _ = classify_command(event["command"])
        line = f"{short_time(event['timestamp'])} $ {redact_secrets(event['command'])[:160]}"
        by_category.setdefault(category, []).append(line)
        if category in DISCOVERY:
            discovery_names.setdefault(command_name(event["command"]), line)

    if len(discovery_names) >= 2:
        fire("discovery", list(discovery_names.values()))

    fire("credential_access", by_category.get("Credential access"))
    fire("tool_download", by_category.get("Tool download", []) + [
        f"{short_time(e['timestamp'])} download event recorded"
        for e in events if e["event_type"] == "cowrie.session.file_download"
    ])
    fire("execution", by_category.get("Execution preparation", []) + by_category.get("Persistence", []))
    fire("defense_evasion", by_category.get("Defense evasion"))
    fire("privilege", by_category.get("Privilege escalation"))

    decoy_lines = []
    for event in events:
        for decoy in ssh_decoys_in_command(event["command"]):
            decoy_lines.append(f"{short_time(event['timestamp'])} {decoy['decoy_id']} {decoy['location']}: $ {redact_secrets(event['command'])[:120]}")
    fire("ssh_decoy_access", decoy_lines)

    related = related_http_activity(conn, session)
    decoy_lines = [
        f"{short_time(r['event_time'])} HTTP session {r['http_session'][:13]}… accessed {r['filename']}"
        for r in related if r["event_type"] in DECOY_EVENT_TYPES
    ]
    token_lines = [
        f"{short_time(r['event_time'])} HTTP session {r['http_session'][:13]}… presented the honeytoken"
        for r in related if r["event_type"] in TOKEN_EVENT_TYPES
    ]
    caveat = f"{CORRELATION_CAVEAT}: shared source IP {session['source_ip']}"
    fire("decoy_correlation", [caveat] + decoy_lines if decoy_lines else [])
    fire("honeytoken_correlation", [caveat] + token_lines if token_lines else [])

    score = 0
    reasons = []
    evidence = []
    for rule, (title, points) in RULES.items():
        if rule not in fired:
            continue
        score += points
        reasons.append(f"{title}: +{points}" + (" (context, scored in the observed-attacker risk)" if points == 0 else ""))
        evidence.append({"rule": rule, "title": title, "points": points, "evidence": fired[rule][:20]})

    raw = score
    score = min(score, 100)
    if raw > 100:
        reasons.append(f"Rule points totalled {raw}; score capped at 100")
    if not reasons:
        reasons.append("No suspicious rule triggered: +0")

    return score, get_risk_level(score), reasons, evidence


def analyze_sessions(verbose=True):
    initialize_database()
    conn = get_connection()
    ensure_column(conn, "risk_assessments", "evidence", "TEXT")

    sessions = conn.execute("SELECT * FROM sessions ORDER BY first_seen").fetchall()
    stamp = datetime.now(timezone.utc).isoformat()

    try:
        with conn:
            for session in sessions:
                score, level, reasons, evidence = assess_session(conn, session)
                conn.execute(
                    """
                    INSERT INTO risk_assessments (session_id, risk_score, risk_level, explanation, assessed_at, evidence)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(session_id) DO UPDATE SET
                        risk_score = excluded.risk_score,
                        risk_level = excluded.risk_level,
                        explanation = excluded.explanation,
                        assessed_at = excluded.assessed_at,
                        evidence = excluded.evidence
                    """,
                    (session["session_id"], score, level, json.dumps(reasons), stamp, json.dumps(evidence)),
                )
                if verbose:
                    print("=" * 45)
                    print("Session:", session["session_id"], "| Source:", session["source_ip"])
                    print(f"Rule score: {score} / 100 ({level})")
                    for reason in reasons:
                        print("  -", reason)
    finally:
        conn.close()

    print(f"\n[OK] Rule-based risk analysis completed for {len(sessions)} SSH sessions.")


if __name__ == "__main__":
    analyze_sessions()
