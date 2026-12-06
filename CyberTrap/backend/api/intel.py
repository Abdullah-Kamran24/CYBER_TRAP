"""
Additional read-only queries for the CyberTrap API (Phase 6).

Everything here reads stored records only. Nothing invents activity,
coordinates or identities:

* lab attackers are simulation identities from logs/lab_manifest.jsonl (or the
  approved remote demo laptop), never verified real-world people;
* "source IP groups" group unlinked sessions by address for investigation
  convenience only; a shared IP (NAT, proxy, lab client) is not one person;
* similarity and fingerprint matches are reported with their components and
  never as proof of identity.
"""

import csv
import io
import ipaddress
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from backend.api.queries import (
    EVENTS, ROOT, SESSIONS, correlation_info, get_risks_query, get_table_columns, investigate,
    one, related_http, related_ssh, rows,
)
from backend.deception.catalog import redact_secrets
from backend.detection.ml_detector import ML_POINTS

LOG_DIR = Path(os.environ.get("CYBERTRAP_LOG_DIR", ROOT / "logs")).resolve()
MODEL_FILE = ROOT / "ml" / "saved_model" / "isolation_forest.joblib"
EVALUATION_FILE = ROOT / "ml" / "saved_model" / "evaluation.json"

RELATION_NOTE = (
    "Potentially related activity is shown with its supporting evidence. Shared IP addresses, "
    "similar behaviour or matching client software are leads for investigation, not proof that "
    "the same person was involved."
)
LAB_ATTACKER_NOTE = "Lab attacker IDs are simulation identities (or the approved demo laptop), not real people."

NON_PUBLIC_TYPES = {
    "Private or reserved", "Loopback", "Link local", "Multicast",
    "Shared address space (CGNAT)", "Documentation (reserved)", "Non public",
}

HTTP_CATEGORY = {
    "http.session.connect": "HTTP connection",
    "http.portal.visited": "Portal visit",
    "http.robots.requested": "robots.txt requested",
    "http.probe.suspicious": "Suspicious path probed",
    "http.admin.login_attempt": "Fake admin login attempted",
    "http.decoy.accessed": "Decoy file accessed",
    "http.decoy.denied": "Locked decoy requested",
    "http.decoy.missing": "Unknown decoy requested",
    "http.honeytoken.triggered": "Honeytoken triggered",
    "http.token.premature": "Token submitted before it was revealed",
    "http.token.invalid": "Invalid token submitted",
    "http.deception.changed": "Deception level raised",
    "http.request.unknown": "Unknown path requested",
    "http.login.failed": "Failed portal login",
    "http.login.accepted": "Accepted-looking portal login",
    "http.portal.page": "Portal page viewed",
    "http.password_reset.viewed": "Password reset page viewed",
    "http.token.missing": "API request without a key",
    "decoy.accessed": "Decoy file viewed",
    "decoy.downloaded": "Decoy file downloaded",
    "honeytoken.triggered": "Honeytoken triggered",
}


def now():
    return datetime.now(timezone.utc).isoformat()


def has_table(conn, name):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def has_column(conn, table, column):
    return has_table(conn, table) and column in get_table_columns(conn, table)


def read_json_file(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def ip_type(value):
    """Explicit address category (same categories as the GeoIP module)."""
    try:
        address = ipaddress.ip_address(str(value).strip())
    except (ValueError, TypeError):
        return "Invalid or unavailable"
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_loopback:
        return "Loopback"
    if address.is_link_local:
        return "Link local"
    if address.is_multicast:
        return "Multicast"
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"):
        network = ipaddress.ip_network(net)
        if network.version == address.version and address in network:
            return "Documentation (reserved)"
    if address.version == 4 and address in ipaddress.ip_network("100.64.0.0/10"):
        return "Shared address space (CGNAT)"
    if address.is_global:
        return "Public"
    if address.is_private:
        return "Private or reserved"
    return "Non public"


# ------------------------------------------------------------------ sessions


def sessions_query(conn):
    """SESSIONS plus lab attacker, ML result and event count (columns only if present)."""
    ssh_attacker = "s.lab_attacker_id" if has_column(conn, "sessions", "lab_attacker_id") else "NULL"
    http_attacker = "h.lab_attacker_id" if has_column(conn, "http_sessions", "lab_attacker_id") else "NULL"
    ssh_gateway = "s.gateway_ip" if has_column(conn, "sessions", "gateway_ip") else "NULL"
    http_gateway = "h.gateway_ip" if has_column(conn, "http_sessions", "gateway_ip") else "NULL"
    ml_join = "LEFT JOIN ml_results m ON m.session_id = s.session_id" if has_table(conn, "ml_results") else ""
    ml_cols = "m.is_anomaly AS ml_is_anomaly, m.decision_score AS ml_score" if ml_join else "NULL AS ml_is_anomaly, NULL AS ml_score"
    chain_join = "LEFT JOIN attack_chains ch ON ch.session_id = s.session_id" if has_table(conn, "attack_chains") else ""
    stage_count = "ch.stage_count" if chain_join else "NULL"
    chain_duration = "ch.duration_seconds" if chain_join else "NULL"
    attackers = has_table(conn, "lab_attackers")
    ssh_name = "(SELECT attacker_name FROM lab_attackers WHERE id = s.lab_attacker_id)" if attackers and ssh_attacker != "NULL" else "NULL"
    http_name = "(SELECT attacker_name FROM lab_attackers WHERE id = h.lab_attacker_id)" if attackers and http_attacker != "NULL" else "NULL"
    http_union = ""
    if has_table(conn, "http_sessions"):
        risk_join = "LEFT JOIN deception_assessments d USING(session_id)" if has_table(conn, "deception_assessments") else ""
        risk_cols = "d.risk_score, d.risk_level" if risk_join else "NULL, NULL"
        events_count = (
            "(SELECT COUNT(*) FROM deception_events e WHERE e.session_id = h.session_id)"
            if has_table(conn, "deception_events") else "0"
        )
        http_union = f"""
        UNION ALL
        SELECT h.session_id, h.source_ip, 'HTTP', h.first_seen, h.last_seen, {risk_cols},
               {http_attacker}, {http_name}, {http_gateway}, NULL, NULL, NULL,
               CAST((julianday(h.last_seen) - julianday(h.first_seen)) * 86400 AS REAL),
               {events_count}, h.user_agent
        FROM http_sessions h {risk_join}
        """
    risk_joins = []
    if has_table(conn, "combined_risk"):
        risk_joins.append("LEFT JOIN combined_risk c ON c.session_id = s.session_id")
    if has_table(conn, "risk_assessments"):
        risk_joins.append("LEFT JOIN risk_assessments r ON r.session_id = s.session_id")
    score = "COALESCE(" + ", ".join(
        [x for x, ok in (("c.risk_score", has_table(conn, "combined_risk")), ("r.risk_score", has_table(conn, "risk_assessments"))) if ok] or ["NULL"]
    ) + ", NULL)"
    level = score.replace("risk_score", "risk_level")
    return f"""
        SELECT s.session_id, s.source_ip, s.service, s.first_seen, s.last_seen,
               {score} AS risk_score, {level} AS risk_level,
               {ssh_attacker} AS lab_attacker_id, {ssh_name} AS attacker_name, {ssh_gateway} AS gateway_ip,
               {ml_cols}, {stage_count} AS stage_count,
               COALESCE({chain_duration},
                        CAST((julianday(s.last_seen) - julianday(s.first_seen)) * 86400 AS REAL)) AS duration_seconds,
               (SELECT COUNT(*) FROM events e WHERE e.session_id = s.session_id) AS event_count,
               (SELECT client_version FROM events e WHERE e.session_id = s.session_id
                  AND client_version IS NOT NULL LIMIT 1) AS client
        FROM sessions s {' '.join(risk_joins)} {ml_join} {chain_join}
        {http_union}
    """


def session_events(conn, sid, limit, offset):
    base = f"SELECT * FROM ({EVENTS}) WHERE session_id = ?"
    total = one(conn, f"SELECT COUNT(*) AS n FROM ({base})", (sid,))["n"]
    items = rows(conn, base + " ORDER BY event_time, event_key LIMIT ? OFFSET ?", (sid, limit, offset))
    for item in items:
        item["command"] = redact_secrets(item.get("command"))
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def session_related(conn, sid):
    session = one(conn, f"SELECT * FROM ({SESSIONS}) WHERE session_id = ?", (sid,))
    if not session:
        return None
    result = {
        "session_id": sid,
        "note": RELATION_NOTE,
        "correlation": correlation_info(),
        "same_ip_ssh_sessions": related_ssh(conn, session) if session["service"] == "HTTP" else [],
        "same_ip_http_events": related_http(conn, session) if session["service"] == "SSH" else [],
        "similar_sessions": [],
        "same_fingerprint": [],
        "same_lab_attacker": [],
    }
    if has_table(conn, "session_similarities"):
        result["similar_sessions"] = rows(
            conn,
            """
            SELECT CASE WHEN session_a = ? THEN session_b ELSE session_a END AS session_id,
                   similarity_score, similarity_level, technical_match,
                   numerical_similarity, command_similarity, activity_similarity, username_similarity
            FROM session_similarities
            WHERE (session_a = ? OR session_b = ?) AND similarity_score IS NOT NULL
            ORDER BY similarity_score DESC LIMIT 10
            """,
            (sid, sid, sid),
        )
    if has_table(conn, "device_fingerprints"):
        result["same_fingerprint"] = rows(
            conn,
            """
            SELECT d2.session_id, d2.source_ip, d2.client_version, d2.hassh
            FROM device_fingerprints d1
            JOIN device_fingerprints d2 ON d2.fingerprint_id = d1.fingerprint_id AND d2.session_id != d1.session_id
            WHERE d1.session_id = ? AND d1.fingerprint_id IS NOT NULL
            ORDER BY d2.session_id LIMIT 20
            """,
            (sid,),
        )
    table = "http_sessions" if session["service"] == "HTTP" else "sessions"
    if has_column(conn, table, "lab_attacker_id"):
        link = one(conn, f"SELECT lab_attacker_id FROM {table} WHERE session_id = ?", (sid,))
        if link and link["lab_attacker_id"]:
            result["same_lab_attacker"] = rows(
                conn,
                f"SELECT session_id, service, source_ip, first_seen, risk_score, risk_level "
                f"FROM ({sessions_query(conn)}) WHERE lab_attacker_id = ? AND session_id != ? ORDER BY first_seen",
                (link["lab_attacker_id"], sid),
            )
    return result


# ------------------------------------------------------------------ HTTP chain


def http_step(event):
    details = event.get("details") if isinstance(event.get("details"), dict) else {}
    kind = event["event_type"]
    stage = HTTP_CATEGORY.get(kind, kind)
    path = details.get("path") or ""
    if kind == "http.probe.suspicious":
        if path.lower().startswith("/admin"):
            stage = "Admin endpoint probed"
        elif path.lower().startswith("/.env"):
            stage = ".env endpoint probed"
    description = {
        "http.decoy.accessed": f"Decoy file {details.get('filename') or path} downloaded",
        "http.deception.changed": f"Level {details.get('previous_level')} -> {details.get('new_level')} ({details.get('trigger') or 'activity'})",
        "http.admin.login_attempt": f"Username {details.get('username') or '?'} submitted (password never stored)",
        "http.login.failed": f"Portal login failed for {details.get('username') or '(blank)'} (password never stored)",
        "http.login.accepted": f"Accepted-looking login as {details.get('username') or '?'} (password never stored)",
        "decoy.accessed": f"Decoy {details.get('decoy_id') or ''} {details.get('filename') or path} viewed".replace("  ", " "),
        "decoy.downloaded": f"Decoy {details.get('decoy_id') or ''} {details.get('filename') or path} downloaded".replace("  ", " "),
        "honeytoken.triggered": f"Honeytoken {details.get('token_id') or '?'} presented to {details.get('endpoint') or path}",
        "http.portal.page": f"Portal page {details.get('page') or path} viewed",
    }.get(kind, f"{details.get('method') or 'GET'} {path}".strip())
    return stage, description


def http_chain(conn, sid):
    if not has_table(conn, "deception_events"):
        return None
    events = rows(
        conn,
        "SELECT event_key, event_time, event_type, details FROM deception_events WHERE session_id = ? "
        "ORDER BY event_time, event_key LIMIT 1000",
        (sid,),
    )
    if not events:
        return None
    steps, stages = [], []
    for number, event in enumerate(events, start=1):
        stage, description = http_step(event)
        if stage not in stages:
            stages.append(stage)
        steps.append({"sequence_number": number, "event_time": event["event_time"], "event_type": event["event_type"],
                      "stage": stage, "description": description, "event_key": event["event_key"]})
    assessment = one(conn, "SELECT risk_score, risk_level, updated_at FROM deception_assessments WHERE session_id = ?", (sid,)) \
        if has_table(conn, "deception_assessments") else None
    if assessment and assessment["updated_at"]:
        steps.append({"sequence_number": len(steps) + 1, "event_time": assessment["updated_at"],
                      "event_type": "cybertrap.risk.assessed", "stage": "Risk assessment updated",
                      "description": f"Deception risk {assessment['risk_score']}/100 ({assessment['risk_level']})",
                      "event_key": None})
    return {
        "session_id": sid, "service": "HTTP", "start_time": events[0]["event_time"], "end_time": events[-1]["event_time"],
        "total_events": len(events), "stages": stages, "stage_count": len(stages), "steps": steps,
        "summary": f"{len(events)} HTTP events in {len(stages)} categories: {' -> '.join(stages)}.",
    }


HTTP_CHAINS = """
    SELECT session_id, 'HTTP' AS service, MIN(event_time) AS start_time, MAX(event_time) AS end_time,
           COUNT(*) AS total_events,
           SUM(event_type = 'http.probe.suspicious') AS probes,
           SUM(event_type IN ('http.decoy.accessed', 'decoy.accessed', 'decoy.downloaded')) AS decoy_accesses,
           SUM(event_type IN ('http.honeytoken.triggered', 'honeytoken.triggered')) AS honeytoken_triggers,
           SUM(event_type IN ('http.admin.login_attempt', 'http.login.failed', 'http.login.accepted')) AS admin_logins
    FROM deception_events GROUP BY session_id
"""


# ------------------------------------------------------------------ attackers


def _attacker_sessions_sql(conn):
    return f"SELECT * FROM ({sessions_query(conn)})"


def attackers(conn):
    from backend.detection.attacker_risk import failed_logins, gateway_periods, pending_attribution

    items = []
    all_sessions = rows(conn, _attacker_sessions_sql(conn))
    failures = failed_logins(conn)
    gateways = gateway_periods(conn)
    by_attacker = {}
    unlinked = {}
    for session in all_sessions:
        if session.get("lab_attacker_id"):
            by_attacker.setdefault(session["lab_attacker_id"], []).append(session)
        elif pending_attribution(session, gateways):
            # Gateway traffic not matched to its real client yet: never shown as an attacker address.
            unlinked.setdefault(("pending", session["source_ip"]), []).append(session)
        else:
            unlinked.setdefault(session["source_ip"] or "unknown", []).append(session)

    def summarize(sessions):
        risks = [s["risk_score"] for s in sessions if s["risk_score"] is not None]
        top = max(sessions, key=lambda s: s["risk_score"] if s["risk_score"] is not None else -1) if sessions else None
        return {
            "session_count": len(sessions),
            "ssh_sessions": sum(1 for s in sessions if s["service"] == "SSH"),
            "http_sessions": sum(1 for s in sessions if s["service"] == "HTTP"),
            "event_count": sum(s["event_count"] or 0 for s in sessions),
            "highest_risk": max(risks) if risks else None,
            "highest_risk_level": top["risk_level"] if top and top["risk_score"] is not None else None,
            "first_seen": min((s["first_seen"] for s in sessions if s["first_seen"]), default=None),
            "last_seen": max((s["last_seen"] for s in sessions if s["last_seen"]), default=None),
            "session_ids": [s["session_id"] for s in sessions][:20],
            "ml_anomalies": sum(1 for s in sessions if s.get("ml_is_anomaly") == 1),
            "clients": sorted({s["client"] for s in sessions if s.get("client")})[:5],
            "failed_logins": sum(len(failures.get(s["session_id"], [])) for s in sessions),
        }

    if has_table(conn, "lab_attackers"):
        for attacker in rows(
            conn,
            """
            SELECT a.*, r.name AS run_name, r.status AS run_status
            FROM lab_attackers a LEFT JOIN lab_runs r ON r.id = a.lab_run_id
            ORDER BY COALESCE(a.first_seen, r.started_at) DESC, a.attacker_name
            """,
        ):
            meta = {}
            try:
                meta = json.loads(attacker.pop("metadata_json") or "{}")
            except ValueError:
                pass
            sessions = by_attacker.get(attacker["id"], [])
            summary = summarize(sessions)
            items.append({
                "id": attacker["id"], "kind": "lab_attacker", "name": attacker["attacker_name"],
                "attacker_type": attacker["attacker_type"], "profile": attacker["simulation_profile"],
                "category": meta.get("category"), "source_ip": attacker["source_ip"],
                "source_identifier": attacker["source_identifier"],
                "client_fingerprint": attacker["client_fingerprint"],
                "lab_run_id": attacker["lab_run_id"], "run_name": attacker["run_name"],
                "active_from": attacker["first_seen"], "active_until": attacker["last_seen"],
                "error": meta.get("error"), **summary,
                "first_seen": summary["first_seen"] or attacker["first_seen"],
                "last_seen": summary["last_seen"] or attacker["last_seen"],
            })
    for key, sessions in unlinked.items():
        pending = isinstance(key, tuple)
        ip = key[1] if pending else key
        summary = summarize(sessions)
        items.append({
            "id": f"pending:{ip}" if pending else f"ip:{ip}", "kind": "pending_attribution" if pending else "source_ip_group",
            "name": f"Pending attribution (gateway {ip})" if pending else f"Source {ip}",
            "attacker_type": ("Traffic from the ingress gateway whose real client IP is not matched yet "
                              "(not an attacker address; waits for the gateway connection log)")
            if pending else "Unlinked sessions grouped by source IP", "profile": None, "category": None,
            "source_ip": ip, "source_identifier": None, "client_fingerprint": None,
            "lab_run_id": None, "run_name": None, "active_from": None, "active_until": None, "error": None,
            **summary,
        })
    for item in items:
        risk = attacker_risk_for(conn, item["source_ip"])
        item["attacker_risk_score"] = risk["risk_score"] if risk else None
        item["attacker_risk_level"] = risk["risk_level"] if risk else None
        item["protocols"] = sorted(({"SSH"} if item["ssh_sessions"] else set()) | ({"HTTP"} if item["http_sessions"] else set()))
    items.sort(key=lambda a: a["last_seen"] or "", reverse=True)
    return {"items": items, "total": len(items), "note": LAB_ATTACKER_NOTE + " " + RELATION_NOTE}


def attacker_detail(conn, attacker_id):
    listing = attackers(conn)["items"]
    attacker = next((a for a in listing if a["id"] == attacker_id), None)
    if not attacker:
        return None
    sessions_sql = _attacker_sessions_sql(conn)
    if attacker["kind"] == "lab_attacker":
        sessions = rows(conn, sessions_sql + " WHERE lab_attacker_id = ? ORDER BY first_seen", (attacker_id,))
    else:
        from backend.detection.attacker_risk import gateway_periods, pending_attribution

        periods = gateway_periods(conn)
        want_pending = attacker["kind"] == "pending_attribution"
        sessions = [s for s in rows(conn, sessions_sql + " WHERE lab_attacker_id IS NULL AND source_ip IS ? ORDER BY first_seen",
                                    (attacker["source_ip"] if attacker["source_ip"] != "unknown" else None,))
                    if pending_attribution(s, periods) == want_pending]
    ids = [s["session_id"] for s in sessions]
    marks = ",".join("?" for _ in ids) or "NULL"
    fingerprints = rows(conn, f"SELECT * FROM device_fingerprints WHERE session_id IN ({marks})", ids) \
        if ids and has_table(conn, "device_fingerprints") else []
    stages = rows(
        conn,
        f"SELECT stage, COUNT(*) AS count FROM attack_chain_events WHERE session_id IN ({marks}) GROUP BY stage ORDER BY count DESC",
        ids,
    ) if ids and has_table(conn, "attack_chain_events") else []
    http_categories = rows(
        conn,
        f"SELECT event_type, COUNT(*) AS count FROM deception_events WHERE session_id IN ({marks}) GROUP BY event_type ORDER BY count DESC",
        ids,
    ) if ids and has_table(conn, "deception_events") else []
    commands = rows(
        conn,
        f"SELECT session_id, timestamp AS event_time, command FROM events WHERE session_id IN ({marks}) "
        "AND command IS NOT NULL ORDER BY timestamp LIMIT 200",
        ids,
    ) if ids else []
    logins = rows(
        conn,
        f"SELECT event_type, username, COUNT(*) AS count FROM events WHERE session_id IN ({marks}) "
        "AND event_type IN ('cowrie.login.failed', 'cowrie.login.success') GROUP BY event_type, username",
        ids,
    ) if ids else []
    timeline = rows(
        conn, f"SELECT * FROM ({EVENTS}) WHERE session_id IN ({marks}) ORDER BY event_time, event_key LIMIT 500", ids,
    ) if ids else []
    alerts = rows(conn, f"SELECT * FROM deception_alerts WHERE session_id IN ({marks}) ORDER BY first_seen", ids) \
        if ids and has_table(conn, "deception_alerts") else []
    return {**attacker, "sessions": sessions, "fingerprints": fingerprints, "stages": stages,
            "http_activity": http_categories, "commands": commands, "logins": logins,
            "source_profile": attacker_profile(conn, attacker, sessions),
            "attacker_risk": attacker_risk_for(conn, attacker["source_ip"], history=True),
            "deception_alerts": [_json_field(a, "details", {}) for a in alerts],
            "timeline": timeline,
            "note": LAB_ATTACKER_NOTE + " " + RELATION_NOTE}


def lab_runs(conn):
    if not has_table(conn, "lab_runs"):
        return {"items": [], "total": 0}
    items = rows(
        conn,
        """
        SELECT r.*, (SELECT COUNT(*) FROM lab_attackers a WHERE a.lab_run_id = r.id) AS attacker_count
        FROM lab_runs r ORDER BY COALESCE(r.started_at, r.created_at) DESC LIMIT 50
        """,
    )
    return {"items": items, "total": len(items)}


# ------------------------------------------------------------------ fingerprints


def fingerprint_match(a, b):
    """Exact / partial / insufficient evidence between two SSH fingerprint rows."""
    if not a or not b:
        return {"level": "Insufficient evidence", "matched": [], "different": [],
                "explanation": "At least one session has no stored client fingerprint."}
    fields = [("client_version", "Client version"), ("hassh", "HASSH"), ("kex_algorithms", "Key-exchange algorithms"),
              ("encryption_algorithms", "Ciphers"), ("mac_algorithms", "MAC algorithms"),
              ("host_key_algorithms", "Host-key algorithms")]
    matched, different = [], []
    for key, label in fields:
        va, vb = a.get(key), b.get(key)
        if va and vb:
            (matched if va == vb else different).append(label)
    if a.get("fingerprint_id") and a.get("fingerprint_id") == b.get("fingerprint_id") and "HASSH" in matched:
        level = "Exact fingerprint match"
    elif matched:
        level = "Partial fingerprint match"
    elif different:
        level = "Different fingerprints"
    else:
        level = "Insufficient evidence"
    return {"level": level, "matched": matched, "different": different,
            "explanation": "Fingerprints describe client software, not a person or physical device."}


def fingerprints(conn):
    ssh = []
    if has_table(conn, "device_fingerprints"):
        ssh = rows(
            conn,
            """
            SELECT fingerprint_id, client_family, client_version, hassh, fingerprint_basis,
                   COUNT(*) AS session_count, COUNT(DISTINCT source_ip) AS source_count,
                   GROUP_CONCAT(session_id) AS sessions, GROUP_CONCAT(DISTINCT source_ip) AS sources
            FROM device_fingerprints
            GROUP BY COALESCE(fingerprint_id, session_id)
            ORDER BY session_count DESC, client_version
            """,
        )
        for item in ssh:
            item["sessions"] = (item["sessions"] or "").split(",")[:50]
            item["sources"] = (item["sources"] or "").split(",")[:20]
            item["match_confidence"] = (
                "Exact match across sessions (same version and HASSH)" if item["session_count"] > 1 and item["hassh"]
                else "Version-only match across sessions" if item["session_count"] > 1
                else "Unique in stored data"
            )
    http = []
    if has_table(conn, "http_sessions"):
        http = rows(
            conn,
            """
            SELECT user_agent, COUNT(*) AS session_count, COUNT(DISTINCT source_ip) AS source_count,
                   GROUP_CONCAT(session_id) AS sessions, GROUP_CONCAT(DISTINCT source_ip) AS sources
            FROM http_sessions GROUP BY user_agent ORDER BY session_count DESC
            """,
        )
        for item in http:
            item["sessions"] = (item["sessions"] or "").split(",")[:50]
            item["sources"] = (item["sources"] or "").split(",")[:20]
            item["match_confidence"] = (
                "Same User-Agent string (easily changed; weak evidence)" if item["session_count"] > 1 else "Unique in stored data"
            )
    return {"ssh": ssh, "http": http,
            "note": "A fingerprint describes client software and its settings. It never identifies a person or device."}


# ------------------------------------------------------------------ comparison


def _set_similarity(a, b):
    a, b = set(a or []), set(b or [])
    if not a and not b:
        return None
    return round(len(a & b) / len(a | b) * 100, 1)


def compare(conn, sid_a, sid_b):
    a = investigate(conn, sid_a)
    b = investigate(conn, sid_b)
    if not a or not b:
        return None
    sa, sb = a["session"], b["session"]
    evidence = []

    def commands(data):
        return [e["command"] for e in data.get("timeline") or [] if e.get("command")]

    def usernames(data):
        return [e["username"] for e in data.get("timeline") or [] if e.get("username")]

    def paths(data):
        found = []
        for e in data.get("timeline") or []:
            details = e.get("details")
            if isinstance(details, dict) and details.get("path"):
                found.append(details["path"])
        return found

    cmd_a, cmd_b = commands(a), commands(b)
    command_overlap = sorted(set(cmd_a) & set(cmd_b))
    command_score = _set_similarity(cmd_a, cmd_b)
    if command_overlap:
        evidence.append(f"{len(command_overlap)} identical commands: " + ", ".join(command_overlap[:8]))

    auth = {
        "usernames_a": sorted(set(usernames(a))), "usernames_b": sorted(set(usernames(b))),
        "failed_a": sum(1 for e in a.get("timeline") or [] if e.get("event_type") == "cowrie.login.failed"),
        "failed_b": sum(1 for e in b.get("timeline") or [] if e.get("event_type") == "cowrie.login.failed"),
    }
    auth["similarity"] = _set_similarity(auth["usernames_a"], auth["usernames_b"])

    path_overlap = sorted(set(paths(a)) & set(paths(b)))
    if path_overlap:
        evidence.append(f"{len(path_overlap)} identical HTTP paths: " + ", ".join(path_overlap[:8]))

    fingerprint = fingerprint_match(a.get("device") if sa["service"] == "SSH" else None,
                                    b.get("device") if sb["service"] == "SSH" else None)
    if sa["service"] == "HTTP" and sb["service"] == "HTTP":
        ua_a, ua_b = (a.get("device") or {}).get("user_agent"), (b.get("device") or {}).get("user_agent")
        fingerprint = {
            "level": "Same User-Agent (weak evidence)" if ua_a and ua_a == ua_b else
                     ("Different User-Agents" if ua_a and ua_b else "Insufficient evidence"),
            "matched": ["User-Agent"] if ua_a and ua_a == ua_b else [],
            "different": ["User-Agent"] if ua_a and ua_b and ua_a != ua_b else [],
            "explanation": "A User-Agent is a client-supplied string and is easily changed.",
        }
    if fingerprint["matched"]:
        evidence.append(f"{fingerprint['level']}: " + ", ".join(fingerprint["matched"]))

    behaviour = None
    if sa["service"] == "SSH" and sb["service"] == "SSH" and has_table(conn, "session_similarities"):
        first, second = sorted([sid_a, sid_b])
        behaviour = one(conn, "SELECT * FROM session_similarities WHERE session_a = ? AND session_b = ?", (first, second))
        if behaviour is None and has_table(conn, "behavior_profiles"):
            from backend.intelligence.similarity_engine import compare_profiles

            pa = one(conn, "SELECT * FROM behavior_profiles WHERE session_id = ?", (sid_a,))
            pb = one(conn, "SELECT * FROM behavior_profiles WHERE session_id = ?", (sid_b,))
            if pa and pb and isinstance(pa.get("feature_vector"), dict) and isinstance(pb.get("feature_vector"), dict):
                behaviour = {**compare_profiles(pa, pb), "computed_on_request": True}
        if behaviour and behaviour.get("similarity_score") is not None:
            evidence.append(f"Behavioural similarity {behaviour['similarity_score']}% ({behaviour.get('similarity_level')})")

    def interval(data):
        vector = (data.get("behavior") or {}).get("feature_vector") or {}
        return vector.get("average_command_interval") if isinstance(vector, dict) else None

    ia, ib = interval(a), interval(b)
    timing = {"average_command_interval_a": ia, "average_command_interval_b": ib, "similarity": None}
    if ia is not None and ib is not None and max(ia, ib) > 0:
        timing["similarity"] = round(min(ia, ib) / max(ia, ib) * 100, 1)

    same_ip = sa["source_ip"] is not None and sa["source_ip"] == sb["source_ip"]
    ip_relation = "Same source IP" if same_ip else "Different source IPs"
    try:
        if not same_ip and ipaddress.ip_network(f"{sa['source_ip']}/24", strict=False) == ipaddress.ip_network(f"{sb['source_ip']}/24", strict=False):
            ip_relation = "Same /24 network (for example the same lab network)"
    except (ValueError, TypeError):
        pass
    if same_ip:
        evidence.append("Same source IP (could be NAT, a proxy or the shared lab client)")

    attacker_a, attacker_b = a.get("lab_attacker"), b.get("lab_attacker")
    if attacker_a and attacker_b and attacker_a.get("id") == attacker_b.get("id"):
        evidence.append(f"Both sessions belong to lab attacker {attacker_a.get('attacker_name')}")

    strong = sum([
        bool(behaviour and (behaviour.get("similarity_score") or 0) >= 70),
        fingerprint["level"] == "Exact fingerprint match",
        bool(command_score and command_score >= 50),
        bool(path_overlap and len(path_overlap) >= 3),
    ])
    if strong >= 2 or (strong and same_ip):
        verdict = "Potentially related activity — supporting evidence available."
    elif evidence:
        verdict = "Some shared characteristics — weak evidence of a relationship."
    else:
        verdict = "No supporting evidence of a relationship in the stored data."

    return {
        "session_a": {**sa, "lab_attacker": attacker_a}, "session_b": {**sb, "lab_attacker": attacker_b},
        "verdict": verdict, "evidence": evidence,
        "fingerprint": fingerprint,
        "commands": {"overlap": command_overlap, "similarity": command_score, "count_a": len(cmd_a), "count_b": len(cmd_b)},
        "http_paths": {"overlap": path_overlap},
        "authentication": auth, "timing": timing, "behaviour": behaviour,
        "services": {"a": sa["service"], "b": sb["service"], "same_service": sa["service"] == sb["service"]},
        "ip_relationship": {"relation": ip_relation, "a": sa["source_ip"], "b": sb["source_ip"]},
        "note": RELATION_NOTE,
    }


# ------------------------------------------------------------------ topology


def lab_status(conn=None):
    status = read_json_file(LOG_DIR / "lab_status.json")
    live = read_json_file(LOG_DIR / "live_pipeline.status")
    database = None
    if conn is not None:
        try:
            database = {
                "status": "ok",
                "migration_version": one(conn, "SELECT MAX(version) AS v FROM schema_migrations")["v"]
                if has_table(conn, "schema_migrations") else None,
                "last_event": one(conn, f"SELECT MAX(event_time) AS t FROM ({EVENTS})")["t"],
                "size_bytes": (ROOT / "database" / "cybertrap.db").stat().st_size
                if (ROOT / "database" / "cybertrap.db").exists() else None,
            }
        except Exception as error:  # schema incomplete
            database = {"status": "error", "error": type(error).__name__}
    if live:
        live = dict(live)
        live["stale"] = _pipeline_stale(live)
    pending = None
    if conn is not None:
        try:
            from backend.detection.attacker_risk import _sessions, gateway_periods, pending_attribution

            periods = gateway_periods(conn)
            pending = sum(1 for s in _sessions(conn) if pending_attribution(s, periods)) if periods else 0
        except Exception:
            pending = None
    return {"lab": status, "live_pipeline": live, "database": database,
            "backend": {"status": "ok", "checked_at": now()},
            "last_collection": (live or {}).get("last_run_at"),
            "remote_access": remote_access_status(),
            "public_ip": read_json_file(LOG_DIR / "public_ip.json"),
            "pending_attribution": pending,
            "note": "Container status is written by ./scripts/lab_setup.sh --status and ./scripts/live_pipeline.sh; "
                    "the public IP by ./scripts/public_ip_check.sh. The API never runs Docker or network commands."}


def _pipeline_stale(live):
    """True when a 'running'/'idle' status has not been refreshed for 3 intervals (loop not running)."""
    if live.get("state") == "stopped":
        return False
    try:
        checked = datetime.fromisoformat(str(live.get("checked_at")).replace("Z", "+00:00"))
        interval = int(live.get("interval_seconds") or 5)
    except (TypeError, ValueError):
        return True
    return (datetime.now(timezone.utc) - checked).total_seconds() > max(30, interval * 3 + 30)


def remote_access_status():
    """Mode of the ingress gateway from logs/remote_access.env (written by scripts/remote_access.sh)."""
    path = LOG_DIR / "remote_access.env"
    values = {}
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            if key in ("MODE", "LAN_IP", "CLIENT_IP", "ENABLED_AT"):
                values[key.lower()] = value.strip()[:64]
    except OSError:
        return {"enabled": False, "mode": "disabled"}
    mode = values.get("mode") or "lan"
    return {"enabled": True, "mode": mode, "lan_ip": values.get("lan_ip"),
            "client_ip": values.get("client_ip") or None, "enabled_at": values.get("enabled_at"),
            "public_ports": [8080, 2222] if mode == "public" else []}


def topology(conn, since=None):
    status = (read_json_file(LOG_DIR / "lab_status.json") or {})
    containers = {c.get("name"): c for c in status.get("containers") or [] if isinstance(c, dict)}
    where = " WHERE last_seen >= ?" if since else ""
    params = (since,) if since else ()
    sessions = rows(conn, f"SELECT * FROM ({sessions_query(conn)}){where} ORDER BY last_seen DESC LIMIT 400", params)

    def node_status(name):
        container = containers.get(name)
        if not container:
            return "unknown"
        return "running" if container.get("running") else "stopped"

    ssh_events = sum(s["event_count"] or 0 for s in sessions if s["service"] == "SSH")
    http_events = sum(s["event_count"] or 0 for s in sessions if s["service"] == "HTTP")
    last = lambda service: max((s["last_seen"] for s in sessions if s["service"] == service and s["last_seen"]), default=None)  # noqa: E731
    nodes = [
        {"id": "cowrie", "type": "honeypot", "label": "Cowrie SSH honeypot", "service": "SSH",
         "container": "cybertrap_cowrie", "ip": (containers.get("cybertrap_cowrie") or {}).get("lab_ip"),
         "port": 2222, "status": node_status("cybertrap_cowrie"), "events": ssh_events,
         "sessions": sum(1 for s in sessions if s["service"] == "SSH"), "last_event": last("SSH")},
        {"id": "http", "type": "honeypot", "label": "HTTP decoy", "service": "HTTP",
         "container": "cybertrap_http", "ip": (containers.get("cybertrap_http") or {}).get("lab_ip"),
         "port": 8080, "status": node_status("cybertrap_http"), "events": http_events,
         "sessions": sum(1 for s in sessions if s["service"] == "HTTP"), "last_event": last("HTTP")},
        {"id": "collector", "type": "pipeline", "label": "Event collector", "status": "data"},
        {"id": "database", "type": "pipeline", "label": "SQLite database", "status": "data"},
        {"id": "analysis", "type": "pipeline", "label": "Analysis engine (rules, ML, behaviour)", "status": "data"},
        {"id": "dashboard", "type": "pipeline", "label": "Dashboard", "status": "data"},
    ]
    edges = [
        {"source": "cowrie", "target": "collector", "kind": "data", "label": "Cowrie JSON log"},
        {"source": "http", "target": "collector", "kind": "data", "label": "HTTP event log"},
        {"source": "collector", "target": "database", "kind": "data", "label": "normalised events"},
        {"source": "database", "target": "analysis", "kind": "data", "label": "pipeline"},
        {"source": "analysis", "target": "dashboard", "kind": "data", "label": "REST + live stream"},
    ]
    gateway_used = any(s.get("gateway_ip") for s in sessions)
    if gateway_used or "cybertrap_ingress" in containers:
        nodes.append({"id": "gateway", "type": "gateway", "label": "LAN ingress gateway",
                      "container": "cybertrap_ingress", "status": node_status("cybertrap_ingress"),
                      "ip": (containers.get("cybertrap_ingress") or {}).get("lab_ip")})

    groups = {}
    for session in sessions:
        key = session["lab_attacker_id"] or f"ip:{session['source_ip']}"
        group = groups.setdefault(key, {"id": key, "sessions": []})
        group["sessions"].append(session)
    attacker_names = {}
    if has_table(conn, "lab_attackers"):
        for row in conn.execute("SELECT id, attacker_name, simulation_profile, attacker_type FROM lab_attackers"):
            attacker_names[row["id"]] = row
    for key, group in list(groups.items())[:30]:
        items = group["sessions"]
        info = attacker_names.get(key)
        risks = [s["risk_score"] for s in items if s["risk_score"] is not None]
        top = max(items, key=lambda s: s["risk_score"] if s["risk_score"] is not None else -1)
        via_gateway = any(s.get("gateway_ip") for s in items)
        nodes.append({
            "id": key, "type": "attacker",
            "label": info["attacker_name"] if info else f"Source {items[0]['source_ip']}",
            "kind": "lab_attacker" if info else "source_ip_group",
            "profile": info["simulation_profile"] if info else None,
            "ip": items[0]["source_ip"], "sessions": len(items),
            "events": sum(s["event_count"] or 0 for s in items),
            "risk_score": max(risks) if risks else None,
            "risk_level": top["risk_level"] if risks else None,
            "last_event": max((s["last_seen"] for s in items if s["last_seen"]), default=None),
            "via_gateway": via_gateway,
        })
        for service, target in (("SSH", "cowrie"), ("HTTP", "http")):
            linked = [s for s in items if s["service"] == service]
            if not linked:
                continue
            risks = [s["risk_score"] for s in linked if s["risk_score"] is not None]
            top = max(linked, key=lambda s: s["risk_score"] if s["risk_score"] is not None else -1)
            edge = {
                "source": key, "target": target, "kind": "attack", "service": service,
                "sessions": len(linked), "events": sum(s["event_count"] or 0 for s in linked),
                "risk_score": max(risks) if risks else None, "risk_level": top["risk_level"] if risks else None,
                "session_ids": [s["session_id"] for s in linked][:10],
                "last_event": max((s["last_seen"] for s in linked if s["last_seen"]), default=None),
                "via_gateway": any(s.get("gateway_ip") for s in linked),
            }
            edges.append(edge)
    return {"nodes": nodes, "edges": edges, "generated_at": now(), "lab_status_checked_at": status.get("checked_at"),
            "note": "Built from stored sessions and the last lab status file. " + LAB_ATTACKER_NOTE}


def topology_events(conn, session_id=None, attacker_id=None, since=None, until=None, limit=500):
    filters, params = [], []
    base = f"SELECT e.*, s.lab_attacker_id, s.risk_level FROM ({EVENTS}) e LEFT JOIN ({sessions_query(conn)}) s USING(session_id)"
    if session_id:
        filters.append("e.session_id = ?")
        params.append(session_id)
    if attacker_id:
        if attacker_id.startswith("ip:"):
            filters.append("s.lab_attacker_id IS NULL AND e.source_ip = ?")
            params.append(attacker_id[3:])
        else:
            filters.append("s.lab_attacker_id = ?")
            params.append(attacker_id)
    if since:
        filters.append("e.event_time >= ?")
        params.append(since)
    if until:
        filters.append("e.event_time <= ?")
        params.append(until)
    where = (" WHERE " + " AND ".join(filters)) if filters else ""
    items = rows(conn, base + where + " ORDER BY e.event_time, e.event_key LIMIT ?", (*params, limit))
    for item in items:
        item["target"] = "cowrie" if item["service"] == "SSH" else "http"
        item["actor"] = item.get("lab_attacker_id") or f"ip:{item.get('source_ip')}"
        item["category"] = (HTTP_CATEGORY.get(item["event_type"]) if item["service"] == "HTTP"
                            else item["event_type"].replace("cowrie.", "").replace(".", " "))
    return {"items": items, "total": len(items), "limit": limit,
            "note": "Recorded events in stored order; playback never animates activity that was not captured."}


# ------------------------------------------------------------------ overview


def overview(conn, dashboard_data):
    stats = dashboard_data["stats"]
    levels = {r["risk_level"]: r["count"] for r in dashboard_data["by_risk"]}
    stats["critical_sessions"] = levels.get("Critical", 0)
    stats["high_sessions"] = levels.get("High", 0)
    stats["successful_logins"] = one(conn, "SELECT COUNT(*) AS n FROM events WHERE event_type = 'cowrie.login.success'")["n"]
    # decoy_accesses / decoy_downloads come from queries.dashboard (deduplicated alerts, SSH + HTTP).
    # Active: SSH sessions without a close event seen in the last 10 minutes,
    # HTTP sessions with a request in the last 2 minutes.
    stats["active_connections"] = one(
        conn,
        """
        SELECT COUNT(*) AS n FROM sessions s
        WHERE julianday('now') - julianday(s.last_seen) <= 10.0 / 1440
          AND NOT EXISTS (SELECT 1 FROM events e WHERE e.session_id = s.session_id AND e.event_type = 'cowrie.session.closed')
        """,
    )["n"] + (one(conn, "SELECT COUNT(*) AS n FROM http_sessions WHERE julianday('now') - julianday(last_seen) <= 2.0 / 1440")["n"]
              if has_table(conn, "http_sessions") else 0)
    stats["lab_attackers"] = one(conn, "SELECT COUNT(*) AS n FROM lab_attackers")["n"] if has_table(conn, "lab_attackers") else 0

    categories = []
    if has_table(conn, "attack_chain_events"):
        categories += [{"category": r["stage"], "service": "SSH", "count": r["count"]} for r in rows(
            conn, "SELECT stage, COUNT(*) AS count FROM attack_chain_events GROUP BY stage ORDER BY count DESC")]
    if has_table(conn, "deception_events"):
        for r in rows(conn, "SELECT event_type, COUNT(*) AS count FROM deception_events GROUP BY event_type"):
            label = HTTP_CATEGORY.get(r["event_type"])
            if label and r["event_type"] not in ("http.session.connect", "http.portal.visited"):
                categories.append({"category": label, "service": "HTTP", "count": r["count"]})
    categories.sort(key=lambda c: c["count"], reverse=True)

    # Hourly activity for the 24 hours up to the latest stored event (lab data may be older than today).
    activity = rows(
        conn,
        f"""
        WITH latest AS (SELECT MAX(event_time) AS t FROM ({EVENTS}))
        SELECT strftime('%Y-%m-%dT%H:00:00Z', e.event_time) AS bucket,
               SUM(e.service = 'SSH') AS ssh, SUM(e.service = 'HTTP') AS http
        FROM ({EVENTS}) e, latest
        WHERE julianday(e.event_time) >= julianday(latest.t) - 1
        GROUP BY bucket ORDER BY bucket
        """,
    )
    latest = rows(conn, f"SELECT * FROM ({EVENTS}) ORDER BY event_time DESC, event_key DESC LIMIT 12")
    stats["decoy_alerts"] = one(conn, "SELECT COUNT(*) AS n FROM deception_alerts WHERE alert_type != 'honeytoken.triggered'")["n"] \
        if has_table(conn, "deception_alerts") else stats.get("decoy_accesses", 0)
    recent_attackers = rows(
        conn, "SELECT source_ip, risk_score, risk_level, session_count, first_seen, last_seen FROM attacker_risk "
              "ORDER BY last_seen DESC LIMIT 6") if has_table(conn, "attacker_risk") else []
    recent_alerts = rows(
        conn, "SELECT id, title, severity, protocol, event_type, source_ip, session_id, event_time, details "
              "FROM notifications WHERE severity IN ('medium', 'high', 'critical') ORDER BY id DESC LIMIT 8") \
        if has_table(conn, "notifications") else []
    for alert in recent_alerts:
        _json_field(alert, "details", {})
    by_protocol = {"SSH": 0, "HTTP": 0}
    for row in rows(conn, f"SELECT service, COUNT(*) AS n FROM ({EVENTS}) GROUP BY service"):
        by_protocol[row["service"]] = row["n"]
    return {**dashboard_data, "stats": stats, "categories": categories[:12], "activity": activity,
            "latest_events": latest, "lab": lab_status(), "recent_attackers": recent_attackers,
            "recent_alerts": recent_alerts, "events_by_protocol": by_protocol}


# ------------------------------------------------------------------ map and ML status


def map_summary(conn):
    summary = {
        "total_records": 0, "unique_ips": 0, "public_ips": 0, "non_public_ips": 0,
        "public_with_coordinates": 0, "country_only": 0, "public_without_match": 0,
        "invalid_or_unavailable": 0, "database_problems": 0,
        "by_status": [], "by_type": [], "http_sources": [],
        "note": ("Only SSH sources are looked up in GeoLite2. Private, loopback, CGNAT and documentation "
                 "addresses (for example Docker lab IPs like 172.20.0.x) have no public geography and are "
                 "never given coordinates."),
    }
    if has_table(conn, "geolocations"):
        records = rows(conn, "SELECT source_ip, ip_type, geo_status, latitude, longitude FROM geolocations")
        summary["total_records"] = len(records)
        summary["unique_ips"] = len({r["source_ip"] for r in records})
        by_ip = {}
        for r in records:
            by_ip[r["source_ip"]] = r
        for r in by_ip.values():
            kind = r["ip_type"]
            status = r["geo_status"] or ""
            if kind == "Public":
                summary["public_ips"] += 1
                if status == "Estimated" and r["latitude"] is not None and r["longitude"] is not None:
                    summary["public_with_coordinates"] += 1
                elif status == "Country only":
                    summary["country_only"] += 1
                elif status == "Not found":
                    summary["public_without_match"] += 1
                elif "database" in status.lower():
                    summary["database_problems"] += 1
                else:
                    summary["invalid_or_unavailable"] += 1
            elif kind in NON_PUBLIC_TYPES:
                summary["non_public_ips"] += 1
            else:
                summary["invalid_or_unavailable"] += 1
        summary["by_status"] = rows(conn, "SELECT COALESCE(geo_status, 'Unknown') AS status, COUNT(*) AS count FROM geolocations GROUP BY 1 ORDER BY count DESC")
        summary["by_type"] = rows(conn, "SELECT COALESCE(ip_type, 'Unknown') AS ip_type, COUNT(*) AS count FROM geolocations GROUP BY 1 ORDER BY count DESC")
    if has_table(conn, "http_sessions"):
        counts = {}
        for r in conn.execute("SELECT DISTINCT source_ip FROM http_sessions"):
            kind = ip_type(r[0])
            counts[kind] = counts.get(kind, 0) + 1
        summary["http_sources"] = [{"ip_type": k, "count": v} for k, v in sorted(counts.items())]
    return summary


def ml_status(conn):
    evaluation = read_json_file(EVALUATION_FILE) or {}
    try:
        stat = MODEL_FILE.stat()
        model = {"exists": True, "size_bytes": stat.st_size,
                 "modified_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()}
    except OSError:
        model = {"exists": False, "size_bytes": None, "modified_at": None}
    results = {"scored_sessions": 0, "anomalies": 0, "latest_prediction": None, "model_versions": [], "unscored_sessions": 0}
    if has_table(conn, "ml_results"):
        row = one(conn, "SELECT COUNT(*) AS n, COALESCE(SUM(is_anomaly), 0) AS a, MAX(updated_at) AS t FROM ml_results")
        results.update(scored_sessions=row["n"], anomalies=row["a"], latest_prediction=row["t"])
        results["model_versions"] = [r["model_version"] for r in rows(conn, "SELECT DISTINCT model_version FROM ml_results")]
        results["unscored_sessions"] = one(
            conn, "SELECT COUNT(*) AS n FROM sessions WHERE session_id NOT IN (SELECT session_id FROM ml_results)")["n"]
    metrics = evaluation.get("metrics") if isinstance(evaluation.get("metrics"), dict) else {}
    return {
        "model_name": "Isolation Forest (scikit-learn)",
        "model_version": evaluation.get("model_version"),
        "sklearn_version": evaluation.get("sklearn_version"),
        "training_origin": evaluation.get("origin"),
        "disclaimer": evaluation.get("disclaimer"),
        "metrics": metrics,
        "model_file": model,
        "results": results,
        "status": ("ready" if model["exists"] and results["scored_sessions"] else
                   "model present, no sessions scored yet" if model["exists"] else "model missing"),
        "limitations": [
            "Trained and evaluated on synthetic sessions only; metrics are not real-world accuracy.",
            "Only SSH sessions with a complete behaviour profile are scored; others keep the rule score.",
            f"An anomaly flag adds at most {ML_POINTS} points and can never by itself raise a session to Critical.",
            "Isolation Forest is unsupervised: it ranks unusual behaviour; it is not an attack classifier.",
            "Results are rebuilt on every pipeline run, so a stored result always belongs to the current model run.",
        ],
    }


# ------------------------------------------------------------------ exports

EXPORTS = {
    "sessions": ("Sessions (SSH and HTTP) with risk, ML flag and lab attacker", None),
    "events": ("All captured events (SSH and HTTP)", None),
    "risks": ("Risk assessments with reasons", None),
    "attackers": ("Lab attackers and source-IP groups", None),
    "deception": ("HTTP decoy and honeytoken events", None),
    "ml": ("ML anomaly results", None),
}
MAX_EXPORT_ROWS = 50000


def export_rows(conn, kind):
    if kind == "sessions":
        return rows(conn, f"SELECT * FROM ({sessions_query(conn)}) ORDER BY first_seen LIMIT ?", (MAX_EXPORT_ROWS,))
    if kind == "events":
        return rows(conn, f"SELECT * FROM ({EVENTS}) ORDER BY event_time, event_key LIMIT ?", (MAX_EXPORT_ROWS,))
    if kind == "risks":
        return rows(conn, f"SELECT * FROM ({get_risks_query(conn)}) ORDER BY risk_score DESC LIMIT ?", (MAX_EXPORT_ROWS,))
    if kind == "attackers":
        items = attackers(conn)["items"]
        for item in items:
            item["session_ids"] = " ".join(item["session_ids"])
            item["clients"] = " | ".join(item["clients"])
        return items
    if kind == "deception":
        return rows(conn, "SELECT * FROM deception_events ORDER BY event_time LIMIT ?", (MAX_EXPORT_ROWS,)) \
            if has_table(conn, "deception_events") else []
    if kind == "ml":
        return rows(conn, "SELECT * FROM ml_results ORDER BY decision_score LIMIT ?", (MAX_EXPORT_ROWS,)) \
            if has_table(conn, "ml_results") else []
    raise KeyError(kind)


def _cell(value):
    if isinstance(value, (dict, list)):
        value = json.dumps(value, sort_keys=True)
    if value is None:
        return ""
    text = str(value)
    # Spreadsheet formula injection guard: attacker-supplied strings never start a formula.
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    return text


def to_csv(items):
    buffer = io.StringIO()
    columns = []
    for item in items:
        for key in item:
            if key not in columns:
                columns.append(key)
    writer = csv.writer(buffer)
    writer.writerow(columns)
    for item in items:
        writer.writerow([_cell(item.get(column)) for column in columns])
    return buffer.getvalue()


# ------------------------------------------------------------------ deception alerts and risk history


def _json_field(item, key, default):
    if isinstance(item.get(key), (dict, list)):
        return item
    try:
        item[key] = json.loads(item.get(key) or "null") or default
    except (TypeError, ValueError):
        item[key] = default
    return item


def session_alerts(conn, sid):
    if not has_table(conn, "deception_alerts"):
        return []
    return [_json_field(r, "details", {}) for r in rows(
        conn, "SELECT * FROM deception_alerts WHERE session_id = ? OR details LIKE ? ORDER BY first_seen",
        (sid, f'%"{sid}"%'),
    )]


def session_risk_history(conn, sid):
    if not has_table(conn, "session_risk_history"):
        return []
    extra = ", previous_score, previous_level, score_change, trigger_rule, trigger_event_type, trigger_session_id, trigger_event_time, rules_added, rules_removed, explanation" if has_column(conn, "session_risk_history", "previous_score") else ""
    return [_history_row(h) for h in rows(conn, f"SELECT id, risk_score, risk_level, assessed_at{extra} FROM session_risk_history "
                                              "WHERE session_id = ? ORDER BY id DESC LIMIT 50", (sid,))]


def _history_row(item):
    """Decode JSON columns and add a reason for each rule (before-and-after history)."""
    from backend.detection.risk_config import rule_reason

    for key in ("rules_added", "rules_removed"):
        if key in item:
            _json_field(item, key, [])
            for rule in item.get(key) or []:
                if isinstance(rule, dict):
                    rule["reason"] = rule_reason(rule.get("rule"))
    if item.get("trigger_rule"):
        item["trigger_reason"] = rule_reason(item["trigger_rule"])
    return item


def recent_risk_changes(conn, limit=20):
    """Before-and-after attacker risk changes, newest first (only rows with Update 5 details)."""
    if not has_table(conn, "attacker_risk_history") or not has_column(conn, "attacker_risk_history", "previous_score"):
        return []
    return [_history_row(h) for h in rows(
        conn, "SELECT id, source_ip, risk_score, risk_level, assessed_at, previous_score, previous_level, score_change, "
              "trigger_rule, trigger_event_type, trigger_session_id, trigger_event_time, rules_added, rules_removed, "
              "explanation FROM attacker_risk_history WHERE explanation IS NOT NULL ORDER BY id DESC LIMIT ?", (limit,))]


ALERT_FILTERS = {"decoy.accessed", "decoy.downloaded", "honeytoken.triggered"}


def deception_overview(conn):
    from backend.deception.catalog import DECOYS, HONEYTOKENS

    alerts = rows(conn, "SELECT * FROM deception_alerts") if has_table(conn, "deception_alerts") else []
    decoys = []
    for decoy in DECOYS:
        hits = [a for a in alerts if a["decoy_id"] == decoy["decoy_id"]]
        decoys.append({
            **decoy,
            "accesses": sum(1 for a in hits if a["alert_type"] == "decoy.accessed"),
            "downloads": sum(1 for a in hits if a["alert_type"] == "decoy.downloaded"),
            "last_seen": max((a["last_seen"] for a in hits), default=None),
        })
    tokens = []
    for token in HONEYTOKENS:
        hits = [a for a in alerts if a["alert_type"] == "honeytoken.triggered" and a["token_id"] == token["token_id"]]
        tokens.append({**token, "triggers": len(hits), "presentations": sum(a["repeat_count"] for a in hits),
                       "last_triggered": max((a["last_seen"] for a in hits), default=None)})
    return {
        "decoys": decoys, "honeytokens": tokens,
        "totals": {
            "decoy_accesses": sum(1 for a in alerts if a["alert_type"] == "decoy.accessed"),
            "decoy_downloads": sum(1 for a in alerts if a["alert_type"] == "decoy.downloaded"),
            "honeytoken_triggers": sum(1 for a in alerts if a["alert_type"] == "honeytoken.triggered"),
            "sources": len({a["source_ip"] for a in alerts if a["source_ip"]}),
        },
        "note": "A decoy access means a fake file was opened or downloaded. A honeytoken trigger means the "
                "fake API key was actually presented to the monitored endpoint; opening the file never triggers it. "
                "Repeated use from the same source within 10 minutes is one alert with a repeat count.",
    }


def deception_alerts(conn, alert_type=None, protocol=None, source_ip=None, limit=50, offset=0):
    if not has_table(conn, "deception_alerts"):
        return {"items": [], "total": 0, "limit": limit, "offset": offset}
    where, params = [], []
    if alert_type:
        where.append("alert_type = ?"); params.append(alert_type)
    if protocol:
        where.append("protocol = ?"); params.append(protocol)
    if source_ip:
        where.append("source_ip = ?"); params.append(source_ip)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = one(conn, f"SELECT COUNT(*) AS n FROM deception_alerts{clause}", params)["n"]
    items = [_json_field(r, "details", {}) for r in rows(
        conn, f"SELECT * FROM deception_alerts{clause} ORDER BY first_seen DESC LIMIT ? OFFSET ?", (*params, limit, offset))]
    from backend.detection.risk_config import weight

    # Risk contribution of the alert's rule and the session's stored risk (for the Deception page).
    points = {("decoy.accessed", "HTTP"): weight("decoy_access"), ("decoy.downloaded", "HTTP"): weight("decoy_access"),
              ("decoy.accessed", "SSH"): weight("ssh_decoy_access"), ("honeytoken.triggered", "HTTP"): weight("honeytoken")}
    for item in items:
        risk = one(conn, f"SELECT risk_score, risk_level FROM ({SESSIONS}) WHERE session_id = ?", (item["session_id"],)) or {}
        item["session_risk_score"] = risk.get("risk_score")
        item["session_risk_level"] = risk.get("risk_level")
        item["risk_points"] = points.get((item["alert_type"], item["protocol"]))
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def attacker_risk_for(conn, ip, history=False):
    if not ip or not has_table(conn, "attacker_risk"):
        return None
    row = one(conn, "SELECT * FROM attacker_risk WHERE source_ip = ?", (ip,))
    if not row:
        return None
    _json_field(row, "factors", {})
    if history and has_table(conn, "attacker_risk_history"):
        extra = ", previous_score, previous_level, score_change, trigger_rule, trigger_event_type, trigger_session_id, trigger_event_time, rules_added, rules_removed, explanation" if has_column(conn, "attacker_risk_history", "previous_score") else ""
        row["history"] = [_history_row(_json_field(h, "factors", [])) for h in rows(
            conn, f"SELECT id, risk_score, risk_level, factors, assessed_at{extra} FROM attacker_risk_history "
                  "WHERE source_ip = ? ORDER BY id DESC LIMIT 50", (ip,))]
    return row


def attacker_profile(conn, attacker, sessions):
    """Observed facts, inferred characteristics and unavailable information for one observed source."""
    ids = [s["session_id"] for s in sessions]
    marks = ",".join("?" for _ in ids) or "NULL"
    ssh_ids = [s["session_id"] for s in sessions if s["service"] == "SSH"]
    http_ids = [s["session_id"] for s in sessions if s["service"] == "HTTP"]
    smarks = ",".join("?" for _ in ssh_ids) or "NULL"
    hmarks = ",".join("?" for _ in http_ids) or "NULL"
    clients = rows(conn, f"SELECT DISTINCT client_version FROM events WHERE session_id IN ({smarks}) AND client_version IS NOT NULL", ssh_ids) if ssh_ids else []
    hassh = rows(conn, f"SELECT DISTINCT hassh FROM events WHERE session_id IN ({smarks}) AND hassh IS NOT NULL", ssh_ids) if ssh_ids else []
    agents = rows(conn, f"SELECT DISTINCT user_agent FROM http_sessions WHERE session_id IN ({hmarks}) AND user_agent IS NOT NULL", http_ids) \
        if http_ids and has_table(conn, "http_sessions") else []
    paths = rows(conn, f"SELECT json_extract(details, '$.path') AS path, COUNT(*) AS count FROM deception_events "
                       f"WHERE session_id IN ({hmarks}) GROUP BY 1 ORDER BY count DESC LIMIT 30", http_ids) \
        if http_ids and has_table(conn, "deception_events") else []
    failed = (one(conn, f"SELECT COUNT(*) AS n FROM events WHERE session_id IN ({smarks}) AND event_type = 'cowrie.login.failed'", ssh_ids)["n"] if ssh_ids else 0) \
        + (one(conn, f"SELECT COUNT(*) AS n FROM deception_events WHERE session_id IN ({hmarks}) "
                     "AND event_type IN ('http.login.failed', 'http.admin.login_attempt')", http_ids)["n"]
           if http_ids and has_table(conn, "deception_events") else 0)
    geo = None
    if ids and has_table(conn, "geolocations"):
        geo = one(conn, f"SELECT ip_type, geo_status, country, region, city, organization FROM geolocations WHERE session_id IN ({marks}) "
                        "AND geo_status = 'Estimated' AND ip_type = 'Public' LIMIT 1", ids)
    ip = attacker.get("source_ip")
    kind = ip_type(ip) if ip and ip != "unknown" else "Unknown"
    observed = {
        "source_ip": ip, "ip_type": kind,
        "protocols": sorted({s["service"] for s in sessions}),
        "first_seen": attacker.get("first_seen"), "last_seen": attacker.get("last_seen"),
        "total_sessions": len(sessions), "total_events": sum(s.get("event_count") or 0 for s in sessions),
        "failed_logins": failed,
        "ssh_client_versions": [r["client_version"] for r in clients],
        "ssh_hassh": [r["hassh"] for r in hassh],
        "user_agents": [r["user_agent"] for r in agents],
        "http_paths": paths,
    }
    inferred = []
    if any(s.get("ml_is_anomaly") == 1 for s in sessions):
        inferred.append("Isolation Forest flagged at least one session as unusual (anomaly, not a confirmed attack).")
    if failed >= 3:
        inferred.append("Repeated failed logins suggest password guessing.")
    for agent in observed["user_agents"]:
        lowered = (agent or "").lower()
        if any(t in lowered for t in ("curl", "wget", "python-requests", "nikto", "sqlmap", "nmap", "go-http-client")):
            inferred.append(f"User-Agent '{agent[:60]}' indicates a command-line tool or scanner (easily changed).")
            break
    for version in observed["ssh_client_versions"]:
        if "openssh" in (version or "").lower():
            inferred.append("SSH client banner suggests OpenSSH (the banner can be changed by the client).")
            break
    unavailable = ["Real identity of the person (not observable by a honeypot)",
                   "Physical device and MAC address (not visible across routed networks)"]
    if geo:
        observed["geolocation"] = {**geo, "note": "Approximate GeoIP estimate for a public IP address."}
    else:
        unavailable.append("Geolocation (private or lab address, or no GeoIP estimate)" if kind != "Public"
                           else "Geolocation (no GeoIP estimate stored)")
    if not observed["ssh_client_versions"] and "SSH" in observed["protocols"]:
        unavailable.append("SSH client version (not sent before the connection ended)")
    if not observed["ssh_hassh"] and "SSH" in observed["protocols"]:
        unavailable.append("SSH key-exchange fingerprint (HASSH)")
    return {"observed": observed, "inferred": inferred, "unavailable": unavailable,
            "note": "An IP address can be shared by several people or devices (NAT, VPN, lab gateway)."}


# ------------------------------------------------------------------ reports


def report_summary(conn, start=None, end=None):
    """Summary report for [start, end] using stored records only."""
    def window(column):
        clause, params = [], []
        if start:
            clause.append(f"{column} >= ?"); params.append(start)
        if end:
            clause.append(f"{column} <= ?"); params.append(end)
        return (" WHERE " + " AND ".join(clause)) if clause else "", params

    ev_where, ev_params = window("event_time")
    events = one(conn, f"SELECT COUNT(*) AS total, SUM(service = 'SSH') AS ssh, SUM(service = 'HTTP') AS http, "
                       f"COUNT(DISTINCT source_ip) AS sources, MIN(event_time) AS first, MAX(event_time) AS last "
                       f"FROM ({EVENTS}){ev_where}", ev_params)
    se_where, se_params = window("last_seen")
    sessions = one(conn, f"SELECT COUNT(*) AS total, SUM(risk_level = 'High') AS high, SUM(risk_level = 'Critical') AS critical "
                         f"FROM ({SESSIONS}){se_where}", se_params)
    failed = one(conn, f"SELECT COUNT(*) AS n FROM ({EVENTS}){ev_where}{' AND' if ev_where else ' WHERE'} "
                       "event_type IN ('cowrie.login.failed', 'http.login.failed', 'http.admin.login_attempt')", ev_params)["n"]
    anomalies = 0
    if has_table(conn, "ml_results"):
        anomalies = one(conn, f"SELECT COUNT(*) AS n FROM ml_results m JOIN sessions s USING(session_id)"
                              f"{window('s.last_seen')[0]}{' AND' if start or end else ' WHERE'} m.is_anomaly = 1",
                        window("s.last_seen")[1])["n"]
    al_where, al_params = window("first_seen")
    alerts = rows(conn, f"SELECT alert_type, protocol, COUNT(*) AS count FROM deception_alerts{al_where} "
                        "GROUP BY alert_type, protocol", al_params) if has_table(conn, "deception_alerts") else []
    top_sources = rows(conn, f"SELECT source_ip, COUNT(*) AS events FROM ({EVENTS}){ev_where} "
                             "GROUP BY source_ip ORDER BY events DESC LIMIT 10", ev_params)
    for item in top_sources:
        risk = attacker_risk_for(conn, item["source_ip"])
        item["risk_score"] = risk["risk_score"] if risk else None
        item["risk_level"] = risk["risk_level"] if risk else None
    top_sessions = rows(conn, f"SELECT session_id, service, source_ip, risk_score, risk_level, first_seen, last_seen "
                              f"FROM ({SESSIONS}){se_where} ORDER BY risk_score DESC, last_seen DESC LIMIT 10", se_params)
    for item in top_sessions:
        risk = one(conn, f"SELECT reasons, evidence FROM ({get_risks_query(conn)}) WHERE session_id = ?", (item["session_id"],))
        try:
            item["reasons"] = [redact_secrets(r) for r in json.loads((risk or {}).get("reasons") or "[]") if "+0" not in r][:6]
        except (TypeError, ValueError):
            item["reasons"] = []
        try:
            item["rules"] = [{"rule": e.get("rule"), "title": e.get("title"), "points": e.get("points")}
                             for e in json.loads((risk or {}).get("evidence") or "[]")
                             if isinstance(e, dict) and int(e.get("points") or 0) > 0]
        except (TypeError, ValueError):
            item["rules"] = []
        item["timeline"] = rows(conn, f"SELECT event_time, event_type, command, details FROM ({EVENTS}) "
                                      "WHERE session_id = ? ORDER BY event_time LIMIT 15", (item["session_id"],))
        for step in item["timeline"]:
            step["command"] = redact_secrets(step.get("command"))
    deception = []
    if has_table(conn, "deception_alerts"):
        risks = {r["session_id"]: r for r in rows(conn, f"SELECT session_id, risk_score, risk_level FROM ({SESSIONS})")}
        for alert in rows(conn, f"SELECT alert_type, protocol, session_id, source_ip, decoy_id, filename, token_id, "
                                f"first_seen, last_seen, repeat_count FROM deception_alerts{al_where} "
                                "ORDER BY first_seen DESC LIMIT 100", al_params):
            risk = risks.get(alert["session_id"]) or {}
            deception.append({**alert, "session_risk_score": risk.get("risk_score"),
                              "session_risk_level": risk.get("risk_level")})
    risk_changes = []
    if has_table(conn, "attacker_risk_history") and has_column(conn, "attacker_risk_history", "previous_score"):
        rc_where, rc_params = window("assessed_at")
        risk_changes = rows(conn, f"SELECT source_ip, assessed_at, previous_score, previous_level, risk_score, risk_level, "
                                  f"score_change, trigger_rule, trigger_event_type, trigger_session_id, explanation "
                                  f"FROM attacker_risk_history{rc_where}{' AND' if rc_where else ' WHERE'} "
                                  "(previous_score IS NOT NULL OR trigger_rule IS NOT NULL) "
                                  "ORDER BY id DESC LIMIT 50", rc_params)
    deception_count = sum(a["count"] for a in alerts if a["alert_type"] != "honeytoken.triggered")
    honeytokens = sum(a["count"] for a in alerts if a["alert_type"] == "honeytoken.triggered")
    return {
        "generated_at": now(), "range": {"from": start, "to": end,
                                         "first_event": events["first"], "last_event": events["last"]},
        "totals": {
            "events": events["total"] or 0, "ssh_events": events["ssh"] or 0, "http_events": events["http"] or 0,
            "unique_sources": events["sources"] or 0, "sessions": sessions["total"] or 0,
            "failed_logins": failed, "high_risk_sessions": sessions["high"] or 0,
            "critical_sessions": sessions["critical"] or 0, "ml_anomalies": anomalies,
            "deception_events": deception_count, "honeytoken_triggers": honeytokens,
        },
        "alerts": alerts, "top_sources": top_sources, "top_sessions": top_sessions,
        "deception": deception, "risk_changes": risk_changes,
        "note": "All figures are counted from stored CyberTrap records for the selected range.",
    }


def report_pdf(summary):
    from backend.reports.pdf import PdfDocument

    rng = summary["range"]
    doc = PdfDocument("CyberTrap security report",
                      f"Range: {rng['from'] or 'all records'} to {rng['to'] or 'latest'} | "
                      f"Generated {summary['generated_at'][:19]}Z")
    doc.heading("Summary")
    labels = [("events", "Total events"), ("ssh_events", "SSH events"), ("http_events", "HTTP events"),
              ("unique_sources", "Unique observed source IPs"), ("sessions", "Sessions"),
              ("failed_logins", "Failed login attempts"), ("high_risk_sessions", "High-risk sessions"),
              ("critical_sessions", "Critical sessions"), ("ml_anomalies", "ML anomalies (not confirmed attacks)"),
              ("deception_events", "Decoy alerts"), ("honeytoken_triggers", "Honeytoken triggers")]
    doc.table([(label, summary["totals"][key]) for key, label in labels], col=260)
    doc.heading("Top observed source IPs")
    doc.table([(s["source_ip"] or "unknown", s["events"], f"{s['risk_level'] or '-'} {s['risk_score'] if s['risk_score'] is not None else ''}")
               for s in summary["top_sources"]], col=200, header=("Source IP", "Events", "Observed-attacker risk"))
    doc.heading("Deception alerts")
    doc.table([(a["alert_type"], a["protocol"], a["count"]) for a in summary["alerts"]], col=200,
              header=("Alert", "Protocol", "Count"))
    doc.heading("Decoy and honeytoken events")
    if summary.get("deception"):
        doc.table([(str(d["first_seen"])[:19], d["alert_type"], d["protocol"], d["source_ip"] or "-",
                    d.get("token_id") or d.get("decoy_id") or "-",
                    f"{d.get('session_risk_level') or '-'} {d.get('session_risk_score') if d.get('session_risk_score') is not None else ''}")
                   for d in summary["deception"][:40]], col=95,
                  header=("Time (UTC)", "Alert", "Protocol", "Source IP", "Decoy/token", "Session risk"))
    else:
        doc.paragraph("No decoy access or honeytoken use recorded in this range.", "small")
    doc.heading("Risk changes (before and after)")
    if summary.get("risk_changes"):
        for change in summary["risk_changes"][:20]:
            doc.paragraph(f"{str(change['assessed_at'])[:19]}  {change['source_ip']}: "
                          f"{change['previous_score'] if change['previous_score'] is not None else 'none'} "
                          f"({change['previous_level'] or '-'}) -> {change['risk_score']} ({change['risk_level']}) "
                          f"rule {change['trigger_rule'] or '-'} session {change['trigger_session_id'] or '-'}"[:160], "small")
    else:
        doc.paragraph("No recorded risk changes in this range.", "small")
    doc.heading("Highest-risk sessions")
    for item in summary["top_sessions"]:
        doc.paragraph(f"{item['session_id']} ({item['service']}, {item['source_ip']}): "
                      f"{item['risk_level'] or 'Unassessed'} {item['risk_score'] if item['risk_score'] is not None else ''}")
        if item.get("rules"):
            doc.paragraph("Triggered rules: " + ", ".join(f"{r['title']} +{r['points']}" for r in item["rules"])[:400], "small")
        doc.bullets(item["reasons"][:6])
        for step in item["timeline"][:8]:
            detail = step.get("command") or ""
            if not detail and step.get("details"):
                try:
                    data = json.loads(step["details"])
                    detail = data.get("filename") or data.get("path") or ""
                except (TypeError, ValueError):
                    detail = ""
            doc.paragraph(f"   {str(step['event_time'])[:19]}  {step['event_type']}  {detail}"[:150], "small")
        doc.spacer(4)
    doc.spacer(6)
    doc.paragraph(summary["note"] + " Risk scores are explainable investigation priorities, not probabilities.", "small")
    return doc.render()
