"""
Source-IP preservation for traffic that enters through the LAN ingress gateway.

The honeypots stay on the internal Docker network. A small TCP gateway
(honeypot/ingress/gateway.py) is the only component reachable from the
approved demonstration laptop. Because it forwards TCP, Cowrie and the HTTP
decoy see the GATEWAY's address as the source. The gateway therefore logs,
for every accepted connection:

    client_ip:client_port  ->  upstream_ip:upstream_port (its own lab-side socket)

Cowrie logs src_ip/src_port for each session (cowrie.session.connect) and the
HTTP decoy logs src_port in each event, so the pair (upstream_ip,
upstream_port) identifies the original client. This module imports the
gateway log (logs/ingress_connections.json) and rewrites the session's
source_ip to the real client address, keeping the gateway address in
gateway_ip. Stored event keys never change, so re-imports do not duplicate.

Only addresses written by the gateway itself are trusted; HTTP headers such
as X-Forwarded-For are never used.
"""

import ipaddress
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from backend.database import table_exists

ROOT = Path(__file__).resolve().parents[2]
LOG_DIR = Path(os.environ.get("CYBERTRAP_LOG_DIR", ROOT / "logs")).resolve()
INGRESS_LOG = LOG_DIR / "ingress_connections.json"

# A port can be reused later; the gateway connection must open within this many
# seconds of the session's first event.
MATCH_SECONDS = 120


def _time(value):
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def _ip(value):
    return str(ipaddress.ip_address(str(value).strip()))


def _port(value):
    port = int(value)
    if not 0 < port < 65536:
        raise ValueError("port out of range")
    return port


def import_log(conn, path=None):
    path = Path(path or INGRESS_LOG)
    stats = {"connections": 0, "closed": 0, "rejected": 0, "invalid": 0}
    if not path.exists() or not table_exists(conn, "ingress_connections"):
        return stats
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
                kind = event["event"]
                key = str(event["conn_key"])[:64]
                if kind == "open":
                    service = str(event["service"]).upper()
                    if service not in ("SSH", "HTTP"):
                        raise ValueError("service")
                    cursor = conn.execute(
                        """
                        INSERT OR IGNORE INTO ingress_connections
                            (conn_key, service, client_ip, client_port, upstream_ip, upstream_port, opened_at, status)
                        VALUES (?, ?, ?, ?, ?, ?, ?, 'open')
                        """,
                        (key, service, _ip(event["client_ip"]), _port(event["client_port"]),
                         _ip(event["upstream_ip"]), _port(event["upstream_port"]), _time(event["timestamp"])),
                    )
                    stats["connections"] += cursor.rowcount
                elif kind == "close":
                    conn.execute(
                        """
                        UPDATE ingress_connections
                        SET closed_at = ?, status = 'closed', bytes_in = ?, bytes_out = ?
                        WHERE conn_key = ?
                        """,
                        (_time(event["timestamp"]), int(event.get("bytes_in") or 0),
                         int(event.get("bytes_out") or 0), key),
                    )
                    stats["closed"] += 1
                elif kind == "rejected":
                    stats["rejected"] += 1  # counted only; rejected clients never reach a honeypot
                else:
                    raise ValueError("event")
            except (ValueError, KeyError, TypeError):
                stats["invalid"] += 1
    return stats


_MATCH_SQL = """
    SELECT client_ip FROM ingress_connections
    WHERE service = ? AND upstream_ip = ? AND upstream_port = ?
      AND ABS(julianday(opened_at) - julianday(?)) * 86400 <= ?
    ORDER BY ABS(julianday(opened_at) - julianday(?))
    LIMIT 1
"""


def _resolve(conn, table, service, port_sql):
    resolved = 0
    sessions = conn.execute(
        f"SELECT session_id, source_ip, first_seen FROM {table} "
        "WHERE gateway_ip IS NULL AND source_ip IS NOT NULL AND first_seen IS NOT NULL"
    ).fetchall()
    for session_id, source_ip, first_seen in sessions:
        port_row = conn.execute(port_sql, (session_id,)).fetchone()
        if not port_row or port_row[0] is None:
            continue
        try:
            port = int(port_row[0])
        except (TypeError, ValueError):
            continue
        match = conn.execute(
            _MATCH_SQL, (service, source_ip, port, first_seen, MATCH_SECONDS, first_seen)
        ).fetchone()
        if not match:
            continue
        conn.execute(
            f"UPDATE {table} SET gateway_ip = source_ip, source_ip = ? WHERE session_id = ?",
            (match[0], session_id),
        )
        if table == "sessions":
            conn.execute("UPDATE events SET source_ip = ? WHERE session_id = ?", (match[0], session_id))
        resolved += 1
    return resolved


def resolve_ssh(conn):
    if not table_exists(conn, "ingress_connections"):
        return 0
    return _resolve(
        conn, "sessions", "SSH",
        "SELECT json_extract(details, '$.src_port') FROM events "
        "WHERE session_id = ? AND event_type = 'cowrie.session.connect' ORDER BY timestamp LIMIT 1",
    )


def resolve_http(conn):
    if not table_exists(conn, "ingress_connections") or not table_exists(conn, "http_sessions"):
        return 0
    return _resolve(
        conn, "http_sessions", "HTTP",
        "SELECT json_extract(details, '$.src_port') FROM deception_events "
        "WHERE session_id = ? AND json_extract(details, '$.src_port') IS NOT NULL "
        "ORDER BY event_time, event_key LIMIT 1",
    )
