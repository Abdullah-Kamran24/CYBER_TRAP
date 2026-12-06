"""
Phase 4 - Adaptive deception analysis for the HTTP decoy.

Imports HTTP decoy events (logs/http_events.json) and assesses every HTTP
session with explainable rules. Each fired rule records the events that
triggered it, so a decoy download appears in the investigation and in the
risk evidence. Safe to run repeatedly: events are de-duplicated by event_key.

All decoy documents and the honeytoken are synthetic laboratory data.

Environment overrides:
    CYBERTRAP_LOG_DIR   Directory containing http_events.json (default: logs/)
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from backend.collectors import ingress
from backend.collectors.log_reader import read_new_lines, save_position
from backend.correlation import CORRELATION_WINDOW_HOURS
from backend.database import get_connection, table_exists
from backend.deception.catalog import http_decoy_id, redact_secrets, ssh_decoys_in_command
from backend.deception.setup_deception import setup_deception
from backend.detection.risk_config import REPEATED_FAILURES, weight
from backend.detection.rule_engine import get_risk_level

ROOT = Path(__file__).resolve().parents[2]
LOG_DIR = Path(os.environ.get("CYBERTRAP_LOG_DIR", ROOT / "logs")).resolve()
LOG_PATH = LOG_DIR / "http_events.json"

ADMIN_DECOYS = {"server_config.txt", "admin_panel_backup.txt"}

# Raw decoy event types: current portal events and the earlier decoy set.
DECOY_VIEW = {"decoy.accessed"}
DECOY_DOWNLOAD = {"decoy.downloaded", "http.decoy.accessed"}
TOKEN_TRIGGER = {"honeytoken.triggered", "http.honeytoken.triggered"}
FAILED_LOGIN = {"http.login.failed"}

# Repeated access to the same decoy (or token use) from the same source within
# this many minutes is one alert with a repeat count, not a new alert.
ALERT_DEDUP_MINUTES = 10

# rule id -> (title, points). Points come from backend/detection/risk_config.py.
_TITLES = {
    "decoy_access": "Decoy document viewed or downloaded",
    "multiple_decoys": "Several different decoy documents accessed",
    "admin_decoy": "Administrative decoy file downloaded (earlier decoy set)",
    "denied_decoy": "Locked or non-existent document requested",
    "probe": "Suspicious URL probing",
    "http_failed_single": "Failed portal login",
    "http_failed_multiple": "Repeated failed portal logins (3 or more)",
    "http_login_accepted": "Accepted-looking login with the demo account",
    "admin_login": "Login attempted on the fake admin console",
    "advanced_level": "Advanced deception level reached",
    "honeytoken": "Honeytoken presented to the monitored endpoint",
    "ssh_correlation": f"Possible correlation (context only): same source IP logged into the SSH honeypot within {CORRELATION_WINDOW_HOURS} h",
}
RULES = {rule: (title, weight(rule)) for rule, title in _TITLES.items()}


def normalize_time(value):
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def import_events(conn, full=False):
    imported = duplicates = invalid = 0

    if not LOG_PATH.exists():
        print(f"[WARN] HTTP log not found at {LOG_PATH}. Export logs first: ./scripts/export_logs.sh")
        return {"imported": 0, "duplicates": 0, "invalid": 0}

    lines, position = read_new_lines(conn, LOG_PATH, full=full)
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
            sid = str(event["session_id"])
            if not sid.startswith("HTTP_") or len(sid) > 128:
                raise ValueError("Invalid session ID")
            timestamp = normalize_time(event["timestamp"])
            details = event.get("details") or {}
            if not isinstance(details, dict):
                raise ValueError("Invalid details")
            event_key = str(event["event_key"])
            event_type = str(event["event_type"])
        except (ValueError, KeyError, TypeError, AttributeError):
            invalid += 1
            continue

        conn.execute(
            """
            INSERT INTO http_sessions (session_id, source_ip, user_agent, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                source_ip = COALESCE(http_sessions.source_ip, excluded.source_ip),
                user_agent = COALESCE(http_sessions.user_agent, excluded.user_agent),
                first_seen = MIN(http_sessions.first_seen, excluded.first_seen),
                last_seen = MAX(http_sessions.last_seen, excluded.last_seen)
            """,
            (sid, event.get("source_ip"), (event.get("user_agent") or "")[:512] or None, timestamp, timestamp),
        )

        cursor = conn.execute(
            """
            INSERT OR IGNORE INTO deception_events (event_key, session_id, event_type, event_time, details)
            VALUES (?, ?, ?, ?, ?)
            """,
            (event_key, sid, event_type, timestamp, json.dumps(details, sort_keys=True)),
        )
        if cursor.rowcount == 1:
            imported += 1
        else:
            duplicates += 1
    save_position(conn, position)

    print("HTTP events imported:", imported)
    print("Already stored (duplicates ignored):", duplicates)
    print("Invalid lines skipped:", invalid)
    return {"imported": imported, "duplicates": duplicates, "invalid": invalid}


def short_time(value):
    try:
        return datetime.fromisoformat(value).strftime("%H:%M:%S")
    except (TypeError, ValueError):
        return "?"


def analyze_session(conn, session_id, verbose=True):
    events = conn.execute(
        "SELECT * FROM deception_events WHERE session_id = ? ORDER BY event_time, event_key",
        (session_id,),
    ).fetchall()
    session = conn.execute("SELECT * FROM http_sessions WHERE session_id = ?", (session_id,)).fetchone()

    fired = {}
    accessed = []
    failed_logins = []
    honeytokens = 0
    max_level = 1

    for event in events:
        try:
            details = json.loads(event["details"] or "{}")
        except ValueError:
            details = {}
        kind = event["event_type"]
        at = short_time(event["event_time"])

        if kind in DECOY_VIEW or kind in DECOY_DOWNLOAD:
            name = details.get("filename", "unknown")
            accessed.append(name)
            verb = "viewed" if kind in DECOY_VIEW else "downloaded"
            fired.setdefault("decoy_access", []).append(
                f"{at} {verb} {name}" + (f" ({details['decoy_id']})" if details.get("decoy_id") else ""))
            if name in ADMIN_DECOYS or details.get("administrative"):
                fired.setdefault("admin_decoy", []).append(f"{at} downloaded administrative decoy {name}")
        elif kind in FAILED_LOGIN:
            failed_logins.append(f"{at} failed portal login as '{details.get('username') or '(blank)'}' (password not stored)")
        elif kind == "http.login.accepted":
            fired.setdefault("http_login_accepted", []).append(
                f"{at} accepted-looking login as '{details.get('username') or '?'}' (password not stored)")
        elif kind in {"http.decoy.denied", "http.decoy.missing", "http.token.premature"}:
            fired.setdefault("denied_decoy", []).append(
                f"{at} {kind.split('.')[-1]} request for {details.get('filename') or details.get('path', '?')}"
            )
        elif kind == "http.probe.suspicious":
            fired.setdefault("probe", []).append(f"{at} {details.get('method', 'GET')} {details.get('path', '?')}")
        elif kind == "http.admin.login_attempt":
            fired.setdefault("admin_login", []).append(
                f"{at} admin login attempt as '{details.get('username') or '(blank)'}' (password not stored)"
            )
        elif kind in TOKEN_TRIGGER:
            honeytokens += 1
            fired.setdefault("honeytoken", []).append(
                f"{at} token {details.get('token_id', 'DEMO')} presented to {details.get('endpoint') or details.get('path', '?')}")
        elif kind == "http.deception.changed":
            try:
                level = int(details.get("new_level", 1))
            except (TypeError, ValueError):
                level = 1
            max_level = max(max_level, level)
            if level >= 3:
                fired.setdefault("advanced_level", []).append(
                    f"{at} level {details.get('previous_level', '?')} → {level} ({details.get('trigger', 'interactions')})"
                )

    if len(failed_logins) >= REPEATED_FAILURES:
        fired["http_failed_multiple"] = failed_logins
    elif failed_logins:
        fired["http_failed_single"] = failed_logins

    unique_decoys = len(set(accessed))
    if unique_decoys >= 2:
        fired["multiple_decoys"] = [f"{unique_decoys} different documents: {', '.join(sorted(set(accessed)))}"]

    if session and session["source_ip"] and table_exists(conn, "sessions"):
        window_days = CORRELATION_WINDOW_HOURS / 24.0
        ssh = conn.execute(
            """
            SELECT s.session_id, e.username, e.timestamp FROM sessions s
            JOIN events e ON e.session_id = s.session_id
            WHERE s.source_ip = ? AND e.event_type = 'cowrie.login.success'
              AND julianday(s.first_seen) <= julianday(?) + ?
              AND julianday(COALESCE(s.last_seen, s.first_seen)) >= julianday(?) - ?
            ORDER BY e.timestamp LIMIT 5
            """,
            (
                session["source_ip"],
                session["last_seen"] or session["first_seen"],
                window_days,
                session["first_seen"] or session["last_seen"],
                window_days,
            ),
        ).fetchall()
        if ssh:
            fired["ssh_correlation"] = [
                f"IP-based correlation, not verified attacker identity: shared source IP {session['source_ip']}"
            ] + [f"SSH session {row['session_id']} logged in as '{row['username']}'" for row in ssh]

    score = 0
    reasons = []
    evidence = []
    for rule, (title, points) in RULES.items():
        if rule in fired:
            score += points
            reasons.append(f"{title}: +{points}" + (" (context, scored in the observed-attacker risk)" if points == 0 else ""))
            evidence.append({"rule": rule, "title": title, "points": points, "evidence": fired[rule][:20]})

    if score > 100:
        reasons.append(f"Rule points totalled {score}; score capped at 100")
    score = min(score, 100)
    if not reasons:
        reasons.append("Browsing only; no suspicious decoy interaction: +0")
    level = get_risk_level(score)

    conn.execute(
        """
        INSERT INTO deception_assessments (
            session_id, total_events, decoy_accesses, unique_decoys, honeytoken_triggers,
            max_deception_level, risk_score, risk_level, reasons, updated_at, evidence
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(session_id) DO UPDATE SET
            total_events = excluded.total_events,
            decoy_accesses = excluded.decoy_accesses,
            unique_decoys = excluded.unique_decoys,
            honeytoken_triggers = excluded.honeytoken_triggers,
            max_deception_level = excluded.max_deception_level,
            risk_score = excluded.risk_score,
            risk_level = excluded.risk_level,
            reasons = excluded.reasons,
            updated_at = excluded.updated_at,
            evidence = excluded.evidence
        """,
        (
            session_id, len(events), len(accessed), unique_decoys, honeytokens, max_level,
            score, level, json.dumps(reasons), datetime.now(timezone.utc).isoformat(), json.dumps(evidence),
        ),
    )

    if verbose:
        print("=" * 45)
        print("HTTP session:", session_id)
        print(f"Events: {len(events)} | decoy downloads: {len(accessed)} | honeytokens: {honeytokens} | level: {max_level}")
        print(f"Risk: {score} / 100 ({level})")
        for reason in reasons:
            print("  -", reason)

    return score, level


def _minutes_between(a, b):
    try:
        return abs((datetime.fromisoformat(b) - datetime.fromisoformat(a)).total_seconds()) / 60
    except (TypeError, ValueError):
        return 0


def _raw_detections(conn):
    """Decoy and honeytoken detections from stored raw events (HTTP and SSH), oldest first."""
    found = []
    if table_exists(conn, "deception_events"):
        kinds = sorted(DECOY_VIEW | DECOY_DOWNLOAD | TOKEN_TRIGGER)
        marks = ",".join("?" for _ in kinds)
        for row in conn.execute(
            f"""
            SELECT e.event_key, e.session_id, e.event_type, e.event_time, e.details, h.source_ip
            FROM deception_events e LEFT JOIN http_sessions h USING(session_id)
            WHERE e.event_type IN ({marks}) ORDER BY e.event_time, e.event_key
            """,
            kinds,
        ):
            try:
                details = json.loads(row["details"] or "{}")
            except ValueError:
                details = {}
            kind = row["event_type"]
            if kind in TOKEN_TRIGGER:
                token = str(details.get("token_id") or "UNKNOWN")[:32]
                found.append({
                    "key": row["event_key"], "alert_type": "honeytoken.triggered", "protocol": "HTTP",
                    "session_id": row["session_id"], "source_ip": row["source_ip"], "decoy_id": None,
                    "filename": None, "token_id": token,
                    "token_type": str(details.get("token_type") or "API credential")[:40],
                    "path": details.get("endpoint") or details.get("path"), "time": row["event_time"],
                    "group": ("honeytoken.triggered", "HTTP", row["source_ip"], token),
                })
            else:
                name = str(details.get("filename") or "unknown")[:120]
                alert_type = "decoy.accessed" if kind in DECOY_VIEW else "decoy.downloaded"
                decoy = details.get("decoy_id") or http_decoy_id(name) or "UNKNOWN"
                found.append({
                    "key": row["event_key"], "alert_type": alert_type, "protocol": "HTTP",
                    "session_id": row["session_id"], "source_ip": row["source_ip"], "decoy_id": decoy,
                    "filename": name, "token_id": None, "token_type": None,
                    "path": details.get("path"), "time": row["event_time"],
                    "group": (alert_type, "HTTP", row["source_ip"], decoy),
                })
    if table_exists(conn, "events"):
        for row in conn.execute(
            """
            SELECT e.event_key, e.session_id, e.command, e.timestamp, s.source_ip
            FROM events e JOIN sessions s USING(session_id)
            WHERE e.command IS NOT NULL ORDER BY e.timestamp, e.id
            """
        ):
            for decoy in ssh_decoys_in_command(row["command"]):
                found.append({
                    "key": f"ssh:{row['event_key']}:{decoy['decoy_id']}", "alert_type": "decoy.accessed",
                    "protocol": "SSH", "session_id": row["session_id"], "source_ip": row["source_ip"],
                    "decoy_id": decoy["decoy_id"], "filename": decoy["filename"], "token_id": None,
                    "token_type": None, "path": decoy["location"], "time": row["timestamp"],
                    "command": redact_secrets(row["command"])[:200],
                    "group": ("decoy.accessed", "SSH", row["source_ip"], decoy["decoy_id"]),
                })
    found.sort(key=lambda d: (d["time"] or "", d["key"]))
    return found


def build_alerts(conn):
    """
    Normalised decoy and honeytoken alerts in deception_alerts.

    Rebuilt deterministically from the stored raw events on every run, so it
    is idempotent: the alert key is the first raw event's key, and repeated
    access to the same decoy (or token use) from the same source within
    ALERT_DEDUP_MINUTES only raises repeat_count. Opening or downloading a
    file never creates a honeytoken alert.
    """
    if not table_exists(conn, "deception_alerts"):
        return {"alerts": 0}
    alerts = {}
    open_groups = {}
    for item in _raw_detections(conn):
        current = open_groups.get(item["group"])
        if current and _minutes_between(current["last_seen"], item["time"]) <= ALERT_DEDUP_MINUTES:
            current["last_seen"] = item["time"]
            current["repeat_count"] += 1
            if item["session_id"] not in current["sessions"]:
                current["sessions"].append(item["session_id"])
            continue
        alert = {**item, "first_seen": item["time"], "last_seen": item["time"], "repeat_count": 1,
                 "sessions": [item["session_id"]]}
        alerts[item["key"]] = alert
        open_groups[item["group"]] = alert
    for key, a in alerts.items():
        details = {"sessions": a["sessions"][:20]}
        if a.get("command"):
            details["command"] = a["command"]
        conn.execute(
            """
            INSERT INTO deception_alerts (alert_key, alert_type, protocol, session_id, source_ip, decoy_id,
                filename, token_id, token_type, request_path, first_seen, last_seen, repeat_count, details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(alert_key) DO UPDATE SET
                source_ip = excluded.source_ip, last_seen = excluded.last_seen,
                repeat_count = excluded.repeat_count, details = excluded.details
            """,
            (key, a["alert_type"], a["protocol"], a["session_id"], a["source_ip"], a["decoy_id"], a["filename"],
             a["token_id"], a["token_type"], (a["path"] or "")[:200] or None, a["first_seen"], a["last_seen"],
             a["repeat_count"], json.dumps(details, sort_keys=True)),
        )
    # Keys no longer produced (for example after a source IP was resolved) are removed.
    stale = [r[0] for r in conn.execute("SELECT alert_key FROM deception_alerts") if r[0] not in alerts]
    for key in stale:
        conn.execute("DELETE FROM deception_alerts WHERE alert_key = ?", (key,))
    return {"alerts": len(alerts), "removed": len(stale)}


def run_deception_engine(full=False):
    from backend.migrations import migrate

    setup_deception()
    migrate(verbose=False)
    conn = get_connection()
    try:
        with conn:
            import_events(conn, full=full)
            # Real client address for traffic from the LAN ingress gateway.
            ingress.import_log(conn)
            resolved = ingress.resolve_http(conn)
            if resolved:
                print(f"Ingress gateway: {resolved} HTTP sessions resolved to the real client address")
            sessions = conn.execute("SELECT session_id FROM http_sessions ORDER BY first_seen").fetchall()
            for session in sessions:
                analyze_session(conn, session["session_id"])
            alerts = build_alerts(conn)
        print("\nDeception analysis completed. HTTP sessions assessed:", len(sessions))
        print("Decoy and honeytoken alerts (HTTP and SSH):", alerts["alerts"])
    finally:
        conn.close()


if __name__ == "__main__":
    import sys

    run_deception_engine(full="--full" in sys.argv)
