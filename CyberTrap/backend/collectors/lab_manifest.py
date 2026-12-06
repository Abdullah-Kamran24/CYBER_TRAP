"""
Lab run manifest: simulation identities and their link to captured sessions.

scripts/simulate_attackers.sh and scripts/remote_access.sh append JSON lines
to logs/lab_manifest.jsonl:

    {"type": "run", "run_id": ..., "name": ..., "scenario": ..., "status": ...,
     "started_at": ..., "ended_at": ..., "description": ...}
    {"type": "attacker", "run_id": ..., "attacker_id": ..., "attacker_name": ...,
     "attacker_type": ..., "profile": ..., "source_ip": ..., "container": ...,
     "client_fingerprint": ..., "first_seen": ..., "last_seen": ..., "metadata": {...}}

Later lines for the same run or attacker update earlier ones (for example the
end time). This module stores them in lab_runs / lab_attackers and links SSH
and HTTP sessions to an attacker when the session's source IP equals the
address the attacker reported AND the session started inside the attacker's
active window (plus a small clock tolerance). A session is linked only when
exactly one attacker matches; otherwise it stays unlinked.

A lab attacker is a SIMULATION identity (or the approved remote demo laptop),
never a verified real-world person.

Run:  python3 -m backend.collectors.lab_manifest
"""

import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from backend.database import get_connection, table_exists

ROOT = Path(__file__).resolve().parents[2]
LOG_DIR = Path(os.environ.get("CYBERTRAP_LOG_DIR", ROOT / "logs")).resolve()
MANIFEST = LOG_DIR / "lab_manifest.jsonl"

ID_PATTERN = re.compile(r"^[A-Za-z0-9_.:\-]{1,80}$")
RUN_STATUS = {"running", "completed", "failed", "unknown"}
TOLERANCE_SECONDS = 10
MAX_TEXT = 300


def _time(value):
    if value in (None, ""):
        return None
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def _text(value, limit=MAX_TEXT):
    if value in (None, ""):
        return None
    return str(value)[:limit]


def _identifier(value):
    value = str(value or "")
    if not ID_PATTERN.match(value):
        raise ValueError(f"invalid identifier {value!r}")
    return value


def _ip(value):
    if value in (None, ""):
        return None
    return str(ipaddress.ip_address(str(value).strip()))


def parse_line(line):
    """Validate one manifest line. Returns (kind, record) or raises ValueError."""
    data = json.loads(line)
    if not isinstance(data, dict):
        raise ValueError("not an object")
    kind = data.get("type")
    if kind == "run":
        status = data.get("status") or "unknown"
        if status not in RUN_STATUS:
            raise ValueError(f"invalid status {status!r}")
        return "run", {
            "id": _identifier(data.get("run_id")),
            "name": _text(data.get("name")),
            "scenario": _text(data.get("scenario"), 80),
            "started_at": _time(data.get("started_at")),
            "ended_at": _time(data.get("ended_at")),
            "status": status,
            "description": _text(data.get("description")),
        }
    if kind == "attacker":
        metadata = data.get("metadata") or {}
        if not isinstance(metadata, dict):
            raise ValueError("metadata must be an object")
        return "attacker", {
            "id": _identifier(data.get("attacker_id")),
            "lab_run_id": _identifier(data.get("run_id")),
            "attacker_name": _text(data.get("attacker_name"), 80) or _identifier(data.get("attacker_id")),
            "attacker_type": _text(data.get("attacker_type"), 80),
            "source_ip": _ip(data.get("source_ip")),
            "source_identifier": _text(data.get("container") or data.get("source_identifier"), 120),
            "simulation_profile": _text(data.get("profile"), 60),
            "client_fingerprint": _text(data.get("client_fingerprint"), 200),
            "first_seen": _time(data.get("first_seen")),
            "last_seen": _time(data.get("last_seen")),
            "metadata_json": json.dumps(metadata, sort_keys=True)[:4000] if metadata else None,
        }
    raise ValueError(f"unknown record type {kind!r}")


def store_run(conn, run):
    conn.execute(
        """
        INSERT INTO lab_runs (id, name, scenario, started_at, ended_at, status, description, created_at)
        VALUES (:id, :name, :scenario, :started_at, :ended_at, :status, :description, :created_at)
        ON CONFLICT(id) DO UPDATE SET
            name = COALESCE(excluded.name, lab_runs.name),
            scenario = COALESCE(excluded.scenario, lab_runs.scenario),
            started_at = COALESCE(lab_runs.started_at, excluded.started_at),
            ended_at = COALESCE(excluded.ended_at, lab_runs.ended_at),
            status = CASE WHEN excluded.status = 'unknown' THEN lab_runs.status ELSE excluded.status END,
            description = COALESCE(excluded.description, lab_runs.description)
        """,
        {**run, "created_at": datetime.now(timezone.utc).isoformat()},
    )


def store_attacker(conn, attacker):
    # An attacker line may arrive before its run line; create a placeholder run.
    conn.execute(
        "INSERT OR IGNORE INTO lab_runs (id, status, created_at) VALUES (?, 'unknown', ?)",
        (attacker["lab_run_id"], datetime.now(timezone.utc).isoformat()),
    )
    conn.execute(
        """
        INSERT INTO lab_attackers (id, lab_run_id, attacker_name, attacker_type, source_ip,
            source_identifier, simulation_profile, client_fingerprint, first_seen, last_seen, metadata_json)
        VALUES (:id, :lab_run_id, :attacker_name, :attacker_type, :source_ip, :source_identifier,
            :simulation_profile, :client_fingerprint, :first_seen, :last_seen, :metadata_json)
        ON CONFLICT(id) DO UPDATE SET
            attacker_type = COALESCE(excluded.attacker_type, lab_attackers.attacker_type),
            source_ip = COALESCE(excluded.source_ip, lab_attackers.source_ip),
            source_identifier = COALESCE(excluded.source_identifier, lab_attackers.source_identifier),
            simulation_profile = COALESCE(excluded.simulation_profile, lab_attackers.simulation_profile),
            client_fingerprint = COALESCE(excluded.client_fingerprint, lab_attackers.client_fingerprint),
            first_seen = COALESCE(lab_attackers.first_seen, excluded.first_seen),
            last_seen = COALESCE(excluded.last_seen, lab_attackers.last_seen),
            metadata_json = COALESCE(excluded.metadata_json, lab_attackers.metadata_json)
        """,
        attacker,
    )


def import_manifest(conn, path=None):
    path = Path(path or MANIFEST)
    stats = {"runs": 0, "attackers": 0, "invalid": 0}
    if not path.exists():
        return stats
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                kind, record = parse_line(line)
            except (ValueError, TypeError, KeyError):
                stats["invalid"] += 1
                continue
            if kind == "run":
                store_run(conn, record)
                stats["runs"] += 1
            else:
                store_attacker(conn, record)
                stats["attackers"] += 1
    return stats


# Session start within [first_seen - tolerance, (last_seen or now) + tolerance].
_LINK_SQL = """
    SELECT a.id
    FROM lab_attackers a
    WHERE a.source_ip = ?
      AND a.first_seen IS NOT NULL
      AND julianday(?) >= julianday(a.first_seen) - ?
      AND julianday(?) <= julianday(COALESCE(a.last_seen, ?)) + ?
"""


def link_sessions(conn):
    """Link unlinked SSH and HTTP sessions to exactly one matching lab attacker."""
    tolerance = TOLERANCE_SECONDS / 86400.0
    now = datetime.now(timezone.utc).isoformat()
    linked = ambiguous = 0
    for table in ("sessions", "http_sessions"):
        if not table_exists(conn, table):
            continue
        candidates = conn.execute(
            f"SELECT session_id, source_ip, first_seen FROM {table} "
            "WHERE lab_attacker_id IS NULL AND source_ip IS NOT NULL AND first_seen IS NOT NULL"
        ).fetchall()
        for session_id, source_ip, first_seen in candidates:
            matches = conn.execute(
                _LINK_SQL, (source_ip, first_seen, tolerance, first_seen, now, tolerance)
            ).fetchall()
            if len(matches) == 1:
                conn.execute(
                    f"UPDATE {table} SET lab_attacker_id = ? WHERE session_id = ?", (matches[0][0], session_id)
                )
                linked += 1
            elif len(matches) > 1:
                ambiguous += 1
    return {"linked": linked, "ambiguous": ambiguous}


def run(verbose=True):
    from backend.migrations import migrate

    migrate(verbose=False)
    conn = get_connection()
    try:
        with conn:
            stats = import_manifest(conn)
            links = link_sessions(conn)
    finally:
        conn.close()
    if verbose:
        print(
            f"Lab manifest: {stats['runs']} run records, {stats['attackers']} attacker records, "
            f"{stats['invalid']} invalid lines skipped."
        )
        print(f"Sessions linked to lab attackers: {links['linked']} new"
              + (f"; {links['ambiguous']} left unlinked (more than one attacker matched)" if links["ambiguous"] else ""))
    return {**stats, **links}


if __name__ == "__main__":
    run()
