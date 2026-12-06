"""
Phase 1 - SSH event collection.

Reads Cowrie JSON logs exported from the honeypot container and stores
sessions and events in SQLite.

* Safe to run repeatedly: every event gets a deterministic event_key, and
  duplicates are ignored (INSERT OR IGNORE), so re-importing the same log
  never creates duplicate records.
* Rotated Cowrie logs (cowrie.json.YYYY-MM-DD) in the log directory are
  imported too, oldest first.
* Passwords from login events are never stored.
* Live mode: the read position of each log file is remembered
  (ingest_state), so repeated runs only read newly appended lines. Rotation
  or truncation is detected and the file is read again (still no
  duplicates). Use --full to ignore saved positions.
* Sessions that arrived through the LAN ingress gateway get their real
  client address (see backend/collectors/ingress.py).

Environment overrides:
    CYBERTRAP_LOG_DIR   Directory containing cowrie.json (default: logs/)
"""

import hashlib
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from backend.collectors import ingress
from backend.collectors.log_reader import read_new_lines, save_position
from backend.database import ensure_column, get_connection, initialize_database

ROOT = Path(__file__).resolve().parents[2]
LOG_DIR = Path(os.environ.get("CYBERTRAP_LOG_DIR", ROOT / "logs")).resolve()
LOG_PATH = LOG_DIR / "cowrie.json"

COMMAND_EVENTS = {"cowrie.command.input"}

# Extra fields kept per event type (never passwords).
DETAIL_FIELDS = {
    "cowrie.client.kex": (
        "hasshAlgorithms", "kexAlgs", "keyAlgs", "encCS", "macCS", "compCS", "langCS",
    ),
    "cowrie.client.size": ("width", "height"),
    "cowrie.session.params": ("arch",),
    "cowrie.session.connect": ("src_port", "dst_ip", "dst_port", "protocol"),
    "cowrie.command.failed": ("input",),
    "cowrie.session.file_download": ("url", "outfile", "shasum", "destfile"),
    "cowrie.session.file_upload": ("filename", "outfile", "shasum"),
    "cowrie.session.closed": ("duration",),
    "cowrie.direct-tcpip.request": ("dst_ip", "dst_port"),
}

MAX_TEXT = 2048


def log_files():
    """Current log plus rotated copies, oldest first."""
    if not LOG_DIR.exists():
        return []
    rotated = sorted(p for p in LOG_DIR.glob("cowrie.json.*") if p.is_file())
    files = [p for p in rotated if not p.name.endswith((".gz", ".tmp", ".bak"))]
    if LOG_PATH.exists():
        files.append(LOG_PATH)
    return files


def normalize_timestamp(value):
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def clip(value):
    if value is None:
        return None
    text = str(value)
    return text[:MAX_TEXT]


def build_record(event):
    """Convert one Cowrie JSON event into a database record, or None if invalid."""
    if not isinstance(event, dict):
        return None

    session = event.get("session")
    timestamp = event.get("timestamp")
    event_type = event.get("eventid")

    if not session or not timestamp or not event_type:
        return None

    timestamp = normalize_timestamp(timestamp)

    data = {
        "session_id": str(session),
        "source_ip": event.get("src_ip"),
        "event_type": str(event_type),
        "username": clip(event.get("username")),
        "command": clip(event.get("input")) if event_type in COMMAND_EVENTS else None,
        "client_version": clip(event.get("version")),
        "timestamp": timestamp,
    }

    # The key excludes hassh/details so keys stay identical to records
    # imported by earlier versions of this collector (no duplicates).
    event_key = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()

    details = {
        field: event[field]
        for field in DETAIL_FIELDS.get(event_type, ())
        if field in event and event[field] not in (None, "")
    }

    return {
        **data,
        "event_key": event_key,
        "hassh": event.get("hassh"),
        "details": json.dumps(details, sort_keys=True) if details else None,
    }


def store_record(conn, record):
    """Insert session + event. Returns True if the event is new."""
    conn.execute(
        """
        INSERT INTO sessions (session_id, source_ip, service, first_seen, last_seen)
        VALUES (?, ?, 'SSH', ?, ?)
        ON CONFLICT(session_id) DO UPDATE SET
            -- Keep the real client address once the ingress gateway was resolved.
            source_ip = CASE WHEN sessions.gateway_ip IS NOT NULL THEN sessions.source_ip
                             ELSE COALESCE(excluded.source_ip, sessions.source_ip) END,
            first_seen = MIN(sessions.first_seen, excluded.first_seen),
            last_seen = MAX(sessions.last_seen, excluded.last_seen)
        """,
        (record["session_id"], record["source_ip"], record["timestamp"], record["timestamp"]),
    )

    cursor = conn.execute(
        """
        INSERT OR IGNORE INTO events (
            event_key, session_id, source_ip, event_type, username,
            command, client_version, timestamp, hassh, details
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record["event_key"],
            record["session_id"],
            record["source_ip"],
            record["event_type"],
            record["username"],
            record["command"],
            record["client_version"],
            record["timestamp"],
            record["hassh"],
            record["details"],
        ),
    )

    if cursor.rowcount == 0 and (record["hassh"] or record["details"]):
        # Enrich events imported by older collector versions.
        conn.execute(
            """
            UPDATE events
            SET hassh = COALESCE(hassh, ?), details = COALESCE(details, ?)
            WHERE event_key = ?
            """,
            (record["hassh"], record["details"], record["event_key"]),
        )

    return cursor.rowcount == 1


def collect_events(verbose=True, full=False):
    from backend.migrations import migrate

    files = log_files()

    if not files:
        print(f"[WARN] No Cowrie log found at {LOG_PATH}.")
        print("       Export logs first: ./scripts/export_logs.sh")
        return {"imported": 0, "duplicates": 0, "invalid": 0, "files": 0}

    initialize_database()
    migrate(verbose=False)
    conn = get_connection()
    ensure_column(conn, "events", "hassh", "TEXT")
    ensure_column(conn, "events", "details", "TEXT")

    imported = duplicates = invalid = 0
    new_types = Counter()
    gateway = {}

    try:
        with conn:
            for path in files:
                lines, position = read_new_lines(conn, path, full=full)
                for line in lines:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = build_record(json.loads(line))
                    except (ValueError, TypeError):
                        record = None

                    if record is None:
                        invalid += 1
                        continue

                    if store_record(conn, record):
                        imported += 1
                        new_types[record["event_type"]] += 1
                    else:
                        duplicates += 1
                save_position(conn, position)

            gateway = ingress.import_log(conn)
            gateway["resolved_ssh_sessions"] = ingress.resolve_ssh(conn)
    finally:
        conn.close()

    print("\nSSH collection completed.")
    print("Log files read:", len(files))
    print("New events imported:", imported)
    print("Already stored (duplicates ignored):", duplicates)
    print("Invalid lines skipped:", invalid)
    if gateway.get("connections") or gateway.get("resolved_ssh_sessions"):
        print(f"Ingress gateway: {gateway['connections']} new connections, "
              f"{gateway['resolved_ssh_sessions']} SSH sessions resolved to the real client address")
    if verbose:
        for event_type, count in sorted(new_types.items()):
            print(f"  [CAPTURED] {event_type}: {count}")

    return {"imported": imported, "duplicates": duplicates, "invalid": invalid, "files": len(files)}


if __name__ == "__main__":
    collect_events(full="--full" in sys.argv)
