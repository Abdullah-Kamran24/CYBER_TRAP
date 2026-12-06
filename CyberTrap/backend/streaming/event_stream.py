"""
Live event stream (Server-Sent Events) for the dashboard.

The stream never reads log files and never runs analysis. It polls the
SQLite database (read-only) that the collector and pipeline fill, and sends:

    ssh.connection, ssh.login.failed, ssh.login.success, ssh.command,
    ssh.client, ssh.session.closed, ssh.event
    http.request, http.probe, http.decoy, http.honeytoken, http.admin_login, http.event
    risk.updated, chain.updated, ml.updated, attacker.linked
    notification   (administrator notification, created only for stored events)

Each message has an SSE id "<ssh_event_id>:<http_rowid>:<notification_id>" so
a reconnecting browser (Last-Event-ID) receives the events it missed. A cursor
beyond the stored maximum (for example after a demo reset) is clamped, so new
events are never skipped. Risk, chain, ML and
attacker messages are sent only when stored values change, and an ML message
is sent only when an ML result row exists for that session, so nothing is
shown as ML-processed before the result exists.

Each connection lives at most MAX_SECONDS, then the browser reconnects; at
most MAX_CLIENTS streams are open at once. A short keep-alive comment every
HEARTBEAT_SECONDS lets the server notice closed browser tabs quickly and free
their slot.
"""

import json
import threading
import time
from contextlib import closing

from backend import notifications as notes
from backend.api import queries as q
from backend.deception.catalog import redact_secrets

POLL_SECONDS = 1.5
HEARTBEAT_SECONDS = 5
MAX_SECONDS = 600
MAX_BATCH = 200
MAX_CLIENTS = 20

_clients = threading.BoundedSemaphore(MAX_CLIENTS)

SSH_KINDS = {
    "cowrie.session.connect": ("ssh.connection", "New SSH connection"),
    "cowrie.login.failed": ("ssh.login.failed", "Failed login"),
    "cowrie.login.success": ("ssh.login.success", "Successful login"),
    "cowrie.command.input": ("ssh.command", "Shell command"),
    "cowrie.command.failed": ("ssh.command", "Shell command (not recognised)"),
    "cowrie.client.version": ("ssh.client", "Client version"),
    "cowrie.client.kex": ("ssh.client", "Client key exchange"),
    "cowrie.session.closed": ("ssh.session.closed", "Session closed"),
    "cowrie.session.file_download": ("ssh.command", "Download attempt"),
}

HTTP_KINDS = {
    "http.session.connect": ("http.request", "New HTTP session"),
    "http.portal.visited": ("http.request", "Portal visited"),
    "http.robots.requested": ("http.probe", "robots.txt requested"),
    "http.probe.suspicious": ("http.probe", "Suspicious path probed"),
    "http.request.unknown": ("http.request", "Unknown path requested"),
    "http.deception.changed": ("http.event", "Deception level raised"),
    "http.admin.login_attempt": ("http.admin_login", "Fake admin login attempt"),
    "http.decoy.accessed": ("http.decoy", "Decoy file accessed"),
    "http.decoy.denied": ("http.decoy", "Locked decoy requested"),
    "http.decoy.missing": ("http.decoy", "Unknown decoy requested"),
    "http.honeytoken.triggered": ("http.honeytoken", "Honeytoken triggered"),
    "http.token.premature": ("http.honeytoken", "Token submitted before reveal"),
    "http.token.invalid": ("http.honeytoken", "Invalid token submitted"),
    "http.token.missing": ("http.request", "API request without a key"),
    "http.login.failed": ("http.admin_login", "Portal login failed"),
    "http.login.accepted": ("http.admin_login", "Portal login accepted (demo account)"),
    "http.portal.page": ("http.request", "Portal page viewed"),
    "http.password_reset.viewed": ("http.request", "Password reset page viewed"),
    "decoy.accessed": ("http.decoy", "Decoy file viewed"),
    "decoy.downloaded": ("http.decoy", "Decoy file downloaded"),
    "honeytoken.triggered": ("http.honeytoken", "Honeytoken triggered"),
}


def classify(service, event_type):
    table = SSH_KINDS if service == "SSH" else HTTP_KINDS
    default = ("ssh.event", "SSH event") if service == "SSH" else ("http.event", "HTTP event")
    return table.get(event_type, default)


def parse_cursor(value):
    """'12:34' or '12:34:5' -> (12, 34, 5 or None); anything invalid -> None."""
    try:
        parts = [int(p) for p in str(value).split(":")]
    except (ValueError, AttributeError):
        return None
    if len(parts) not in (2, 3) or any(p < 0 for p in parts):
        return None
    return parts[0], parts[1], parts[2] if len(parts) == 3 else None


def format_cursor(cursor):
    return f"{cursor[0]}:{cursor[1]}:{cursor[2]}"


def clamp_cursor(conn, cursor):
    """Fill a missing notification position and clamp positions above the stored maximum."""
    top = current_cursor(conn)
    notif = top[2] if cursor[2] is None else cursor[2]
    return min(cursor[0], top[0]), min(cursor[1], top[1]), min(notif, top[2])


def _has(conn, table):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() is not None


def current_cursor(conn):
    ssh = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0] if _has(conn, "events") else 0
    http = (
        conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM deception_events").fetchone()[0]
        if _has(conn, "deception_events") else 0
    )
    return ssh, http, notes.max_id(conn)


def new_events(conn, cursor):
    """Events stored after cursor, oldest first. Returns (messages, new_cursor)."""
    ssh_id, http_id = cursor[0], cursor[1]
    notif_id = cursor[2] if len(cursor) > 2 and cursor[2] is not None else 0
    messages = []
    if _has(conn, "events"):
        for row in conn.execute(
            """
            SELECT e.id, e.session_id, e.source_ip, e.event_type, e.username, e.command,
                   e.client_version, e.timestamp
            FROM events e WHERE e.id > ? ORDER BY e.id LIMIT ?
            """,
            (ssh_id, MAX_BATCH),
        ):
            kind, label = classify("SSH", row["event_type"])
            ssh_id = row["id"]
            messages.append({
                "kind": kind, "label": label, "service": "SSH",
                "session_id": row["session_id"], "source_ip": row["source_ip"],
                "event_type": row["event_type"], "event_time": row["timestamp"],
                "username": row["username"], "command": redact_secrets(row["command"]),
                "client_version": row["client_version"], "event_key": str(row["id"]),
            })
    if _has(conn, "deception_events"):
        join = "LEFT JOIN http_sessions h USING(session_id)" if _has(conn, "http_sessions") else ""
        source = "h.source_ip" if join else "NULL"
        for row in conn.execute(
            f"""
            SELECT e.rowid AS rid, e.event_key, e.session_id, e.event_type, e.event_time, e.details,
                   {source} AS source_ip
            FROM deception_events e {join}
            WHERE e.rowid > ? ORDER BY e.rowid LIMIT ?
            """,
            (http_id, MAX_BATCH),
        ):
            kind, label = classify("HTTP", row["event_type"])
            http_id = row["rid"]
            try:
                details = json.loads(row["details"] or "{}")
            except ValueError:
                details = {}
            messages.append({
                "kind": kind, "label": label, "service": "HTTP",
                "session_id": row["session_id"], "source_ip": row["source_ip"],
                "event_type": row["event_type"], "event_time": row["event_time"],
                "path": details.get("path") if isinstance(details, dict) else None,
                "filename": details.get("filename") if isinstance(details, dict) else None,
                "event_key": row["event_key"],
            })
    messages.sort(key=lambda m: (m["event_time"] or "", m["event_key"]))
    for note in notes.since(conn, notif_id, MAX_BATCH):
        notif_id = note["id"]
        messages.append({
            "kind": "notification", "label": note["title"], "service": note["protocol"] or "SSH",
            "session_id": note["session_id"], "source_ip": note["source_ip"], "event_type": note["event_type"],
            "event_time": note["event_time"], "event_key": f"n{note['id']}", "notification": note,
        })
    return messages, (ssh_id, http_id, notif_id)


def state_snapshot(conn):
    """Values whose changes are announced: risk, chain, ML result and attacker link per session."""
    snapshot = {"risk": {}, "chain": {}, "ml": {}, "attacker": {}}
    try:
        for row in conn.execute(f"SELECT session_id, service, risk_score, risk_level FROM ({q.get_risks_query(conn)})"):
            if row["risk_score"] is not None:
                snapshot["risk"][row["session_id"]] = (row["risk_score"], row["risk_level"], row["service"])
    except Exception:  # tables missing before the first pipeline run
        pass
    if _has(conn, "attack_chains"):
        for row in conn.execute("SELECT session_id, total_events, stage_count FROM attack_chains"):
            snapshot["chain"][row["session_id"]] = (row["total_events"], row["stage_count"])
    if _has(conn, "ml_results"):
        for row in conn.execute("SELECT session_id, is_anomaly, decision_score, model_version, updated_at FROM ml_results"):
            snapshot["ml"][row["session_id"]] = (row["is_anomaly"], row["decision_score"], row["model_version"], row["updated_at"])
    for table in ("sessions", "http_sessions"):
        if _has(conn, table) and "lab_attacker_id" in {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}:
            for row in conn.execute(f"SELECT session_id, lab_attacker_id FROM {table} WHERE lab_attacker_id IS NOT NULL"):
                snapshot["attacker"][row["session_id"]] = row["lab_attacker_id"]
    return snapshot


def state_changes(old, new):
    """Messages describing what changed between two snapshots."""
    messages = []
    for sid, (score, level, service) in new["risk"].items():
        before = old["risk"].get(sid)
        if before is None or before[:2] != (score, level):
            messages.append({
                "kind": "risk.updated", "label": "Risk assessment updated", "service": service,
                "session_id": sid, "risk_score": score, "risk_level": level,
                "previous_score": before[0] if before else None,
            })
    for sid, (events, stages) in new["chain"].items():
        if old["chain"].get(sid) != (events, stages):
            messages.append({
                "kind": "chain.updated", "label": "Attack chain updated", "service": "SSH",
                "session_id": sid, "total_events": events, "stage_count": stages,
            })
    for sid, (anomaly, score, version, updated) in new["ml"].items():
        if old["ml"].get(sid) != (anomaly, score, version, updated):
            messages.append({
                "kind": "ml.updated", "label": "ML result stored", "service": "SSH", "session_id": sid,
                "is_anomaly": bool(anomaly), "decision_score": score, "model_version": version,
                "predicted_at": updated,
            })
    for sid, attacker in new["attacker"].items():
        if old["attacker"].get(sid) != attacker:
            messages.append({
                "kind": "attacker.linked", "label": "Session linked to lab attacker",
                "service": "HTTP" if sid.startswith("HTTP_") else "SSH",
                "session_id": sid, "lab_attacker_id": attacker,
            })
    return messages


def sse(data, event_id=None, event="cybertrap"):
    lines = []
    if event_id:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event}")
    lines.append("data: " + json.dumps(data, separators=(",", ":"), default=str))
    return "\n".join(lines) + "\n\n"


def try_acquire():
    return _clients.acquire(blocking=False)


def stream(db_path, last_event_id=None, poll=None, max_seconds=None, sleep=time.sleep):
    """Generator of SSE text. The caller must have acquired a client slot."""
    poll = POLL_SECONDS if poll is None else poll
    max_seconds = MAX_SECONDS if max_seconds is None else max_seconds
    started = time.monotonic()
    last_beat = started
    try:
        with closing(q.connect(db_path)) as conn:
            parsed = parse_cursor(last_event_id)
            cursor = clamp_cursor(conn, parsed) if parsed else current_cursor(conn)
            snapshot = state_snapshot(conn)
            yield "retry: 3000\n\n"
            yield sse({"kind": "stream.hello", "label": "Live stream connected", "cursor": format_cursor(cursor)},
                      format_cursor(cursor), event="hello")
        while time.monotonic() - started < max_seconds:
            sleep(poll)
            with closing(q.connect(db_path)) as conn:
                events, cursor = new_events(conn, cursor)
                fresh = state_snapshot(conn)
            event_id = format_cursor(cursor)
            for message in events:
                yield sse(message, event_id)
            for message in state_changes(snapshot, fresh):
                yield sse(message, event_id)
            snapshot = fresh
            if time.monotonic() - last_beat >= HEARTBEAT_SECONDS:
                last_beat = time.monotonic()
                yield ": keep-alive\n\n"
        yield sse({"kind": "stream.reconnect", "label": "Stream rotated; reconnecting"}, event="bye")
    finally:
        _clients.release()
