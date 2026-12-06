"""
Administrator notifications built from PERSISTED events.

A notification is created only after its event is stored in SQLite (SSH
events, HTTP honeypot events, or a de-duplicated decoy/honeytoken alert).
Each source record can create at most one notification (UNIQUE source_key),
so re-running the pipeline or reconnecting the browser never duplicates them.

Marking as read or clearing only changes the notification rows (read_at,
cleared_at). Security events are never modified or deleted here.

Notified (Update 5: only verified, important events, no connect/close noise):
  * repeated failed logins (3 or more, from one source IP, SSH or HTTP)
  * successful honeypot logins, suspicious SSH commands and download attempts
  * suspicious HTTP requests (probing) and fake admin-console login attempts
  * decoy document access and downloads, honeytoken triggers
  * sessions and attackers whose risk reaches High or Critical
Risk notifications come from the before-and-after risk history, so every one
names the previous and new score and the rule that changed it.

When the notification migration upgrades an existing database, the read
positions start at the current end, so old history does not flood the bell;
on a new database and after a demo reset (scripts/reset_demo_data.sh) every
new event is notified.

Run: python3 -m backend.notifications   (last step of ./run_pipeline.sh)
"""

import json
from datetime import datetime, timezone

from backend.database import get_connection, table_exists
from backend.deception.catalog import redact_secrets
from backend.detection.risk_config import rule_reason
from backend.intelligence.attack_classifier import classify_command

SUSPICIOUS_CATEGORIES = {
    "Privilege escalation", "Tool download", "Persistence", "Defense evasion",
    "Execution preparation", "Credential access",
}

# event type -> (title, severity)
# Single connects, closes and single failed logins are not notified (they are
# still stored and shown in Live Monitoring); repeated failures are, below.
SSH_TYPES = {
    "cowrie.login.success": ("SSH login accepted (decoy terminal)", "medium"),
    "cowrie.session.file_download": ("SSH download attempt", "high"),
}
HTTP_TYPES = {
    "http.login.accepted": ("Portal login accepted (demo account)", "medium"),
    "http.admin.login_attempt": ("Admin console login attempt", "medium"),
    "http.probe.suspicious": ("Suspicious HTTP request", "medium"),
}
ALERT_TYPES = {
    "decoy.accessed": ("{protocol} decoy accessed", "high"),
    "decoy.downloaded": ("{protocol} decoy downloaded", "high"),
    "honeytoken.triggered": ("Honeytoken triggered", "critical"),
}
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
REPEATED_RULES = {"failed_multiple", "failed_burst", "http_failed_multiple"}
LEVEL_RANK = {None: -1, "Low": 0, "Medium": 1, "High": 2, "Critical": 3}
MAX_PER_RUN = 2000


def _now():
    return datetime.now(timezone.utc).isoformat()


def _cursor(conn, source, current_max):
    row = conn.execute("SELECT last_rowid FROM notification_state WHERE source = ?", (source,)).fetchone()
    if row is None:
        return 0
    if row[0] < 0:
        # Upgrade marker from the migration: start at the current end (history is not notified).
        _save_cursor(conn, source, current_max)
        return None
    # A reset can make rowids restart below the saved position.
    return min(row[0], current_max)


def _save_cursor(conn, source, value):
    conn.execute(
        """
        INSERT INTO notification_state (source, last_rowid, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(source) DO UPDATE SET last_rowid = excluded.last_rowid, updated_at = excluded.updated_at
        """,
        (source, value, _now()),
    )


def _risk_levels(conn):
    from backend.detection.attacker_risk import current_session_risks

    return {sid: (r["risk_level"], r["risk_score"]) for sid, r in current_session_risks(conn).items() if r.get("risk_level")}


def _insert(conn, key, kind, title, severity, protocol, event_type, ip, sid, time, details):
    cursor = conn.execute(
        """
        INSERT OR IGNORE INTO notifications (source_key, kind, title, severity, protocol, event_type,
            source_ip, session_id, event_time, details, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (key, kind, title, severity, protocol, event_type, ip, sid, time,
         json.dumps({k: v for k, v in details.items() if v not in (None, "")}, sort_keys=True), _now()),
    )
    return cursor.rowcount == 1


def build(conn):
    """Create notifications for records stored since the last run. Returns the number created."""
    if not table_exists(conn, "notifications"):
        return 0
    created = 0
    risks = _risk_levels(conn)

    def risk_details(sid):
        level = risks.get(sid)
        return {"risk_level": level[0], "risk_score": level[1]} if level else {}

    if table_exists(conn, "events"):
        top = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
        start = _cursor(conn, "ssh", top)
        if start is not None:
            last = start
            for row in conn.execute(
                """
                SELECT e.id, e.session_id, e.event_type, e.username, e.command, e.timestamp,
                       COALESCE(s.source_ip, e.source_ip) AS source_ip
                FROM events e LEFT JOIN sessions s USING(session_id)
                WHERE e.id > ? ORDER BY e.id LIMIT ?
                """,
                (start, MAX_PER_RUN),
            ).fetchall():
                last = row["id"]
                kind = row["event_type"]
                if kind == "cowrie.command.input":
                    category, description = classify_command(row["command"])
                    if category not in SUSPICIOUS_CATEGORIES:
                        continue
                    title, severity = "Suspicious SSH command", "high"
                    extra = {"command": redact_secrets(row["command"] or "")[:200], "category": category}
                elif kind in SSH_TYPES:
                    title, severity = SSH_TYPES[kind]
                    extra = {"username": row["username"]}
                else:
                    continue
                created += _insert(conn, f"ssh:{row['id']}", "event", title, severity, "SSH", kind,
                                   row["source_ip"], row["session_id"], row["timestamp"],
                                   {**extra, **risk_details(row["session_id"])})
            _save_cursor(conn, "ssh", last)

    if table_exists(conn, "deception_events"):
        top = conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM deception_events").fetchone()[0]
        start = _cursor(conn, "http", top)
        if start is not None:
            last = start
            for row in conn.execute(
                """
                SELECT e.rowid AS rid, e.event_key, e.session_id, e.event_type, e.event_time, e.details, h.source_ip
                FROM deception_events e LEFT JOIN http_sessions h USING(session_id)
                WHERE e.rowid > ? ORDER BY e.rowid LIMIT ?
                """,
                (start, MAX_PER_RUN),
            ).fetchall():
                last = row["rid"]
                if row["event_type"] not in HTTP_TYPES:
                    continue
                title, severity = HTTP_TYPES[row["event_type"]]
                try:
                    details = json.loads(row["details"] or "{}")
                except ValueError:
                    details = {}
                extra = {"path": details.get("path"), "username": details.get("username"),
                         "method": details.get("method"), "reason": details.get("reason")}
                created += _insert(conn, f"http:{row['event_key']}", "event", title, severity, "HTTP",
                                   row["event_type"], row["source_ip"], row["session_id"], row["event_time"],
                                   {**extra, **risk_details(row["session_id"])})
            _save_cursor(conn, "http", last)

    if table_exists(conn, "deception_alerts"):
        top = conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM deception_alerts").fetchone()[0]
        start = _cursor(conn, "alerts", top)
        if start is not None:
            last = start
            for row in conn.execute(
                "SELECT rowid AS rid, * FROM deception_alerts WHERE rowid > ? ORDER BY rowid LIMIT ?",
                (start, MAX_PER_RUN),
            ).fetchall():
                last = row["rid"]
                template, severity = ALERT_TYPES.get(row["alert_type"], ("Deception alert", "high"))
                details = {"decoy_id": row["decoy_id"], "filename": row["filename"], "token_id": row["token_id"],
                           "token_type": row["token_type"], "path": row["request_path"]}
                created += _insert(conn, f"alert:{row['alert_key']}", "alert",
                                   template.format(protocol=row["protocol"]), severity, row["protocol"],
                                   row["alert_type"], row["source_ip"], row["session_id"], row["first_seen"],
                                   {**details, **risk_details(row["session_id"])})
            _save_cursor(conn, "alerts", last)

    created += _risk_notifications(conn)
    refresh_attribution(conn)
    return created


def _json_list(text):
    try:
        value = json.loads(text or "[]")
    except ValueError:
        return []
    return value if isinstance(value, list) else []


def _risk_notifications(conn):
    """Repeated failed logins and High/Critical crossings, from the before-and-after risk history."""
    created = 0
    session_rank = _session_level_by_ip(conn)
    sources = (("risk", "attacker_risk_history", "source_ip"), ("srisk", "session_risk_history", "session_id"))
    for source, table, key in sources:
        if not table_exists(conn, table):
            continue
        columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        if "previous_level" not in columns:
            continue
        top = conn.execute(f"SELECT COALESCE(MAX(id), 0) FROM {table}").fetchone()[0]
        start = _cursor(conn, source, top)
        if start is None:
            continue
        last = start
        for row in conn.execute(f"SELECT * FROM {table} WHERE id > ? ORDER BY id LIMIT ?", (start, MAX_PER_RUN)).fetchall():
            last = row["id"]
            row = dict(row)
            if source == "risk":
                ip, sid = row["source_ip"], row.get("trigger_session_id")
                subject = f"attacker {ip}"
            else:
                ip, sid = row.get("source_ip"), row["session_id"]
                subject = f"session {sid[:18]}"
            if source == "srisk":
                protocol = row.get("service") or "SSH"
            else:
                protocol = ("HTTP" if sid.startswith("HTTP_") else "SSH") if sid else None
            details = {"risk_score": row["risk_score"], "risk_level": row["risk_level"],
                       "previous_score": row.get("previous_score"), "previous_level": row.get("previous_level"),
                       "score_change": row.get("score_change"), "rule": row.get("trigger_rule"),
                       "explanation": row.get("explanation")}
            added = {item.get("rule") for item in _json_list(row.get("rules_added"))}
            # Repeated failed logins: notified once per observed attacker and tier (attacker history only,
            # so one attack across many connections gives one notification, not one per session).
            if source == "risk" and added & REPEATED_RULES:
                rule = sorted(added & REPEATED_RULES)[0]
                created += _insert(conn, f"repeat:{row['id']}", "risk", "Repeated failed logins", "medium",
                                   "HTTP" if rule.startswith("http_") else "SSH", "login.failed.repeated", ip, sid, row.get("trigger_event_time") or row["assessed_at"],
                                   {**details, "rule": rule, "reason": rule_reason(rule)})
            crossing = LEVEL_RANK.get(row["risk_level"], -1) >= LEVEL_RANK["High"] and \
                LEVEL_RANK.get(row["risk_level"], -1) > LEVEL_RANK.get(row.get("previous_level"), -1)
            # An attacker-level crossing is only news when no single session of that source is already
            # at that level (the session notification covers it); otherwise the aggregation raised it.
            if source == "risk" and crossing and session_rank.get(ip, -1) >= LEVEL_RANK.get(row["risk_level"], -1):
                crossing = False
            if crossing:
                level = row["risk_level"]
                created += _insert(conn, f"{source}:{row['id']}", "risk", f"{level}-risk {subject.split()[0]}",
                                   "critical" if level == "Critical" else "high", protocol,
                                   f"risk.{level.lower()}", ip, sid, row.get("trigger_event_time") or row["assessed_at"],
                                   details)
        _save_cursor(conn, source, last)
    return created


def _session_level_by_ip(conn):
    """{source_ip: highest current session level rank} for SSH and HTTP sessions."""
    levels = {sid: level for sid, (level, _) in _risk_levels(conn).items()}
    ranks = {}
    for table in ("sessions", "http_sessions"):
        if table_exists(conn, table):
            for sid, ip in conn.execute(f"SELECT session_id, source_ip FROM {table}"):
                rank = LEVEL_RANK.get(levels.get(sid), -1)
                if ip and rank > ranks.get(ip, -1):
                    ranks[ip] = rank
    return ranks


def refresh_attribution(conn):
    """Use the current session source IP (the real client once the ingress gateway log is matched)."""
    changed = 0
    for protocol, table in (("SSH", "sessions"), ("HTTP", "http_sessions")):
        if table_exists(conn, table):
            changed += conn.execute(
                f"""
                UPDATE notifications SET source_ip = (
                    SELECT t.source_ip FROM {table} t WHERE t.session_id = notifications.session_id)
                WHERE session_id IN (SELECT session_id FROM {table})
                  AND source_ip IS NOT (SELECT t.source_ip FROM {table} t WHERE t.session_id = notifications.session_id)
                  AND kind != 'risk'
                """
            ).rowcount
    return changed


# ------------------------------------------------------------------ API helpers


def _row(row):
    item = dict(row)
    try:
        item["details"] = json.loads(item.get("details") or "{}")
    except ValueError:
        item["details"] = {}
    item["read"] = bool(item.pop("read_at", None))
    return item


def listing(conn, limit=50, unread_only=False):
    if not table_exists(conn, "notifications"):
        return {"items": [], "unread": 0, "total": 0}
    where = "cleared_at IS NULL" + (" AND read_at IS NULL" if unread_only else "")
    items = [_row(r) for r in conn.execute(
        f"SELECT * FROM notifications WHERE {where} ORDER BY id DESC LIMIT ?", (limit,)
    )]
    unread = conn.execute("SELECT COUNT(*) FROM notifications WHERE cleared_at IS NULL AND read_at IS NULL").fetchone()[0]
    total = conn.execute("SELECT COUNT(*) FROM notifications WHERE cleared_at IS NULL").fetchone()[0]
    return {"items": items, "unread": unread, "total": total}


def since(conn, last_id, limit=100):
    """Visible notifications with id > last_id, oldest first (used by the live stream)."""
    if not table_exists(conn, "notifications"):
        return []
    return [_row(r) for r in conn.execute(
        "SELECT * FROM notifications WHERE id > ? AND cleared_at IS NULL ORDER BY id LIMIT ?", (last_id, limit)
    )]


def max_id(conn):
    if not table_exists(conn, "notifications"):
        return 0
    return conn.execute("SELECT COALESCE(MAX(id), 0) FROM notifications").fetchone()[0]


def mark_read(conn, ids=None):
    """Mark the given notification IDs (or all, when ids is None) as read. Returns rows changed."""
    stamp = _now()
    if ids is None:
        return conn.execute("UPDATE notifications SET read_at = ? WHERE read_at IS NULL AND cleared_at IS NULL",
                            (stamp,)).rowcount
    ids = [int(i) for i in ids][:500]
    if not ids:
        return 0
    marks = ",".join("?" for _ in ids)
    return conn.execute(f"UPDATE notifications SET read_at = ? WHERE read_at IS NULL AND id IN ({marks})",
                        (stamp, *ids)).rowcount


def clear(conn):
    """Hide the current notification history. Events and alerts are not touched."""
    stamp = _now()
    return conn.execute("UPDATE notifications SET cleared_at = ?, read_at = COALESCE(read_at, ?) WHERE cleared_at IS NULL",
                        (stamp, stamp)).rowcount


def run(verbose=True):
    from backend.migrations import migrate

    migrate(verbose=False)
    conn = get_connection()
    try:
        with conn:
            created = build(conn)
    finally:
        conn.close()
    if verbose:
        print(f"[OK] Notifications created: {created}")
    return created


if __name__ == "__main__":
    run()
