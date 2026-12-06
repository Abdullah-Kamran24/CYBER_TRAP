
import os
import sqlite3
from pathlib import Path
import json

from backend.correlation import CORRELATION_WINDOW_HOURS, correlation_info

ROOT = Path(__file__).resolve().parents[2]
DB = Path(os.environ.get("CYBERTRAP_DB", ROOT / "database" / "cybertrap.db"))
EVALUATION = ROOT / "ml" / "saved_model" / "evaluation.json"

REQUIRED = {
    "sessions",
    "events",
    "risk_assessments",
    "device_fingerprints",
    "geolocations",
    "attack_chains",
    "attack_chain_events",
    "behavior_profiles",
    "session_similarities",
    "ml_results",
    "combined_risk",
    "http_sessions",
    "deception_events",
    "deception_assessments",
}

JSON_FIELDS = {
    "reasons",
    "stages",
    "details",
    "feature_vector",
    "command_sequence",
    "username_set",
    "activity_sequence",
    "evidence",
    "behavior_patterns",
    "top_features",
}


def connect(path=DB):
    path = Path(path).resolve()

    if not path.exists():
        raise FileNotFoundError(f"Database not found: {path}")

    conn = sqlite3.connect(
        path.as_uri() + "?mode=ro",
        uri=True,
        timeout=5
    )

    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")

    return conn


def rows(conn, sql, params=()):
    result = []

    for row in conn.execute(sql, params):
        item = dict(row)

        for key in JSON_FIELDS & item.keys():
            if item[key] is not None:
                try:
                    item[key] = json.loads(item[key])
                except (ValueError, TypeError):
                    # Preserve ordinary text if it is not valid JSON.
                    pass

        result.append(item)

    return result


def one(conn, sql, params=()):
    result = rows(conn, sql, params)
    return result[0] if result else None


def get_table_columns(conn, table_name):
    """
    Return the column names for a SQLite table.

    The table names passed here are fixed internal names,
    not values supplied by an API user.
    """
    return {
        row[1]
        for row in conn.execute(
            f"PRAGMA table_info({table_name})"
        )
    }


def get_risks_query(conn):
    """
    Build a unified SSH + HTTP risk query that supports
    both the production database schema and the Phase 8
    test-fixture schema.

    Production risk_assessments:
        explanation, assessed_at

    Test-fixture risk_assessments:
        reasons, updated_at
    """

    risk_columns = get_table_columns(conn, "risk_assessments")
    combined_columns = get_table_columns(conn, "combined_risk")
    deception_columns = get_table_columns(conn, "deception_assessments")

    # risk_assessments: explanation/reasons
    if "explanation" in risk_columns:
        risk_reason_expr = "r.explanation"
    elif "reasons" in risk_columns:
        risk_reason_expr = "r.reasons"
    else:
        risk_reason_expr = "NULL"

    # risk_assessments: assessed_at/updated_at
    if "assessed_at" in risk_columns:
        risk_time_expr = "r.assessed_at"
    elif "updated_at" in risk_columns:
        risk_time_expr = "r.updated_at"
    else:
        risk_time_expr = "NULL"

    # combined_risk: tolerate optional columns.
    combined_rule_expr = (
        "c.rule_score" if "rule_score" in combined_columns else "NULL"
    )
    combined_ml_expr = (
        "c.ml_points" if "ml_points" in combined_columns else "NULL"
    )
    combined_score_expr = (
        "c.risk_score" if "risk_score" in combined_columns else "NULL"
    )
    combined_level_expr = (
        "c.risk_level" if "risk_level" in combined_columns else "NULL"
    )
    combined_reason_expr = (
        "c.reasons" if "reasons" in combined_columns else "NULL"
    )
    combined_time_expr = (
        "c.updated_at" if "updated_at" in combined_columns else "NULL"
    )

    # HTTP deception_assessments fields.
    http_score_expr = (
        "d.risk_score" if "risk_score" in deception_columns else "NULL"
    )
    http_level_expr = (
        "d.risk_level" if "risk_level" in deception_columns else "NULL"
    )
    http_reason_expr = (
        "d.reasons" if "reasons" in deception_columns else "NULL"
    )
    http_time_expr = (
        "d.updated_at" if "updated_at" in deception_columns else "NULL"
    )

    # Per-rule evidence (added in the explainable-risk phase).
    combined_evidence_expr = (
        "c.evidence" if "evidence" in combined_columns else "NULL"
    )
    risk_evidence_expr = (
        "r.evidence" if "evidence" in risk_columns else "NULL"
    )
    http_evidence_expr = (
        "d.evidence" if "evidence" in deception_columns else "NULL"
    )

    return f"""
        SELECT
            s.session_id,
            'SSH' AS service,
            COALESCE({combined_rule_expr}, r.risk_score) AS rule_score,
            {combined_ml_expr} AS ml_points,
            COALESCE({combined_score_expr}, r.risk_score) AS risk_score,
            COALESCE({combined_level_expr}, r.risk_level) AS risk_level,
            COALESCE({combined_reason_expr}, {risk_reason_expr}) AS reasons,
            COALESCE({combined_time_expr}, {risk_time_expr}) AS updated_at,
            COALESCE({combined_evidence_expr}, {risk_evidence_expr}) AS evidence
        FROM sessions AS s
        LEFT JOIN combined_risk AS c
            ON c.session_id = s.session_id
        LEFT JOIN risk_assessments AS r
            ON r.session_id = s.session_id

        UNION ALL

        SELECT
            d.session_id,
            'HTTP' AS service,
            {http_score_expr} AS rule_score,
            NULL AS ml_points,
            {http_score_expr} AS risk_score,
            {http_level_expr} AS risk_level,
            {http_reason_expr} AS reasons,
            {http_time_expr} AS updated_at,
            {http_evidence_expr} AS evidence
        FROM deception_assessments AS d
    """

# --------------------------------------------------
# UNIFIED SESSION QUERY
# Combines SSH and HTTP sessions.
# --------------------------------------------------

SESSIONS = """
SELECT
    s.session_id,
    s.source_ip,
    s.service,
    s.first_seen,
    s.last_seen,
    COALESCE(c.risk_score, r.risk_score) AS risk_score,
    COALESCE(c.risk_level, r.risk_level) AS risk_level
FROM sessions s
LEFT JOIN combined_risk c USING(session_id)
LEFT JOIN risk_assessments r USING(session_id)

UNION ALL

SELECT
    h.session_id,
    h.source_ip,
    'HTTP' AS service,
    h.first_seen,
    h.last_seen,
    d.risk_score,
    d.risk_level
FROM http_sessions h
LEFT JOIN deception_assessments d USING(session_id)
"""


# --------------------------------------------------
# UNIFIED EVENT QUERY
# Combines SSH and HTTP events.
# --------------------------------------------------

EVENTS = """
SELECT
    session_id,
    event_type,
    timestamp AS event_time,
    'SSH' AS service,
    source_ip,
    username,
    command,
    client_version,
    NULL AS details,
    CAST(id AS TEXT) AS event_key
FROM events

UNION ALL

SELECT
    e.session_id,
    e.event_type,
    e.event_time,
    'HTTP' AS service,
    h.source_ip,
    NULL AS username,
    NULL AS command,
    NULL AS client_version,
    e.details,
    e.event_key
FROM deception_events e
JOIN http_sessions h USING(session_id)
"""


# --------------------------------------------------
# UNIFIED RISK QUERY
# IMPORTANT:
# risk_assessments uses explanation and assessed_at.
# combined_risk uses reasons and updated_at.
# --------------------------------------------------

RISKS = """
SELECT
    s.session_id,
    'SSH' AS service,
    COALESCE(c.rule_score, r.risk_score) AS rule_score,
    c.ml_points,
    COALESCE(c.risk_score, r.risk_score) AS risk_score,
    COALESCE(c.risk_level, r.risk_level) AS risk_level,
    COALESCE(c.reasons, r.explanation) AS reasons,
    COALESCE(c.updated_at, r.assessed_at) AS updated_at
FROM sessions s
LEFT JOIN combined_risk c USING(session_id)
LEFT JOIN risk_assessments r USING(session_id)

UNION ALL

SELECT
    session_id,
    'HTTP' AS service,
    risk_score AS rule_score,
    NULL AS ml_points,
    risk_score,
    risk_level,
    reasons,
    updated_at
FROM deception_assessments
"""


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

def dashboard(conn):

    stats = one(
        conn,
        f"""
        SELECT
            COUNT(*) AS total_sessions,
            COUNT(DISTINCT source_ip) AS unique_sources,
            COUNT(CASE WHEN risk_level IN ('High', 'Critical') THEN 1 END)
                AS high_risk_sessions,
            COUNT(CASE WHEN risk_score IS NULL THEN 1 END)
                AS unassessed_sessions
        FROM ({SESSIONS})
        """
    )

    stats["total_events"] = one(
        conn,
        f"SELECT COUNT(*) AS n FROM ({EVENTS})"
    )["n"]

    stats["failed_logins_ssh"] = one(
        conn,
        """
        SELECT COUNT(*) AS n
        FROM events
        WHERE event_type = 'cowrie.login.failed'
        """
    )["n"]
    stats["failed_logins_http"] = one(
        conn,
        """
        SELECT COUNT(*) AS n
        FROM deception_events
        WHERE event_type IN ('http.login.failed', 'http.admin.login_attempt')
        """
    )["n"]
    stats["failed_logins"] = stats["failed_logins_ssh"] + stats["failed_logins_http"]

    stats["anomalies"] = one(
        conn,
        """
        SELECT COUNT(*) AS n
        FROM ml_results
        WHERE is_anomaly = 1
        """
    )["n"]

    # De-duplicated alerts when available (one alert per source and token use window).
    alerts_table = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='deception_alerts'"
    ).fetchone()
    stats["honeytoken_triggers"] = one(
        conn,
        "SELECT COUNT(*) AS n FROM deception_alerts WHERE alert_type = 'honeytoken.triggered'"
        if alerts_table else
        "SELECT COUNT(*) AS n FROM deception_events WHERE event_type = 'http.honeytoken.triggered'"
    )["n"]

    # Update 5 overview counters (deduplicated alerts, both protocols).
    for name, alert_type in (("decoy_accesses", "decoy.accessed"), ("decoy_downloads", "decoy.downloaded")):
        stats[name] = one(
            conn, "SELECT COUNT(*) AS n FROM deception_alerts WHERE alert_type = ?", (alert_type,)
        )["n"] if alerts_table else 0
    levels = one(
        conn,
        f"""
        SELECT COUNT(CASE WHEN risk_level = 'High' THEN 1 END) AS high_only,
               COUNT(CASE WHEN risk_level = 'Critical' THEN 1 END) AS critical
        FROM ({SESSIONS})
        """,
    )
    stats["high_only_sessions"] = levels["high_only"]
    stats["critical_risk_sessions"] = levels["critical"]
    stats["ssh_sessions"] = one(conn, "SELECT COUNT(*) AS n FROM sessions")["n"]

    # Suspicious events: failed logins, risky shell activity and decoy interaction.
    stats["suspicious_events"] = (
        stats["failed_logins_ssh"]
        + one(
            conn,
            """
            SELECT COUNT(*) AS n
            FROM attack_chain_events
            WHERE stage IN (
                'Credential access', 'Tool download', 'Execution preparation',
                'Persistence', 'Defense evasion', 'Privilege escalation'
            )
            """
        )["n"]
        + one(
            conn,
            """
            SELECT COUNT(*) AS n
            FROM deception_events
            WHERE event_type IN (
                'http.decoy.accessed', 'http.decoy.denied', 'http.decoy.missing',
                'http.probe.suspicious', 'http.admin.login_attempt',
                'http.honeytoken.triggered', 'http.token.premature',
                'decoy.accessed', 'decoy.downloaded', 'honeytoken.triggered',
                'http.login.failed', 'http.token.invalid'
            )
            """
        )["n"]
    )

    return {
        "stats": stats,

        "by_service": rows(
            conn,
            f"""
            SELECT service, COUNT(*) AS count
            FROM ({SESSIONS})
            GROUP BY service
            """
        ),

        "by_risk": rows(
            conn,
            f"""
            SELECT
                COALESCE(risk_level, 'Unassessed') AS risk_level,
                COUNT(*) AS count
            FROM ({SESSIONS})
            GROUP BY 1
            """
        ),

        "recent_sessions": rows(
            conn,
            f"""
            SELECT *
            FROM ({SESSIONS})
            ORDER BY last_seen DESC, session_id
            LIMIT 10
            """
        )
    }


# --------------------------------------------------
# GLOBAL MAP (real records only, with session risk)
# Private / non-public IPs never have geo_status 'Estimated',
# so they can never appear on the map.
# --------------------------------------------------

MAP = """
SELECT
    g.*,
    COALESCE(c.risk_score, r.risk_score) AS risk_score,
    COALESCE(c.risk_level, r.risk_level) AS risk_level
FROM geolocations g
LEFT JOIN combined_risk c USING(session_id)
LEFT JOIN risk_assessments r USING(session_id)
WHERE g.geo_status = 'Estimated'
  AND g.ip_type = 'Public'
  AND g.latitude BETWEEN -90 AND 90
  AND g.longitude BETWEEN -180 AND 180
"""


# --------------------------------------------------
# HTTP DECOY EVENTS (all types)
# --------------------------------------------------

DECEPTION_EVENTS = """
SELECT
    e.event_key,
    e.session_id,
    e.event_type,
    e.event_time,
    e.details,
    h.source_ip
FROM deception_events e
LEFT JOIN http_sessions h USING(session_id)
"""


def _window_days():
    # julianday() works in days; the window is defined in hours.
    return CORRELATION_WINDOW_HOURS / 24.0


def related_http(conn, session):
    """
    Possible correlation: decoy activity from HTTP sessions that share the SSH
    session's source IP AND were active within the correlation window of it.
    Matching IPs are not proof of the same attacker.
    """
    if not session or not session["source_ip"]:
        return []
    return rows(
        conn,
        """
        SELECT
            e.session_id,
            e.event_key,
            e.event_type,
            e.event_time,
            e.details
        FROM deception_events e
        JOIN http_sessions h USING(session_id)
        WHERE h.source_ip = ?
          AND e.event_type IN (
              'http.decoy.accessed', 'decoy.accessed', 'decoy.downloaded',
              'http.honeytoken.triggered', 'honeytoken.triggered',
              'http.admin.login_attempt', 'http.login.failed', 'http.login.accepted',
              'http.probe.suspicious'
          )
          AND julianday(h.first_seen) <= julianday(?) + ?
          AND julianday(COALESCE(h.last_seen, h.first_seen)) >= julianday(?) - ?
        ORDER BY e.event_time
        LIMIT 200
        """,
        (
            session["source_ip"],
            session["last_seen"] or session["first_seen"],
            _window_days(),
            session["first_seen"] or session["last_seen"],
            _window_days(),
        ),
    )


def related_ssh(conn, session):
    """
    Possible correlation: SSH sessions that share the HTTP session's source IP
    AND were active within the correlation window of it.
    Matching IPs are not proof of the same attacker.
    """
    if not session or not session["source_ip"]:
        return []
    return rows(
        conn,
        f"""
        SELECT session_id, source_ip, first_seen, last_seen, risk_score, risk_level
        FROM ({SESSIONS})
        WHERE service = 'SSH'
          AND source_ip = ?
          AND julianday(first_seen) <= julianday(?) + ?
          AND julianday(COALESCE(last_seen, first_seen)) >= julianday(?) - ?
        ORDER BY last_seen DESC
        LIMIT 50
        """,
        (
            session["source_ip"],
            session["last_seen"] or session["first_seen"],
            _window_days(),
            session["first_seen"] or session["last_seen"],
            _window_days(),
        ),
    )


# --------------------------------------------------
# SESSION INVESTIGATION
# Supports both SSH and HTTP sessions.
# --------------------------------------------------

def lab_attacker_for(conn, sid, service):
    """Lab attacker linked to a session (simulation identity), or None."""
    table = "http_sessions" if service == "HTTP" else "sessions"
    if "lab_attacker_id" not in get_table_columns(conn, table) or not conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='lab_attackers'"
    ).fetchone():
        return None
    return one(
        conn,
        f"""
        SELECT a.id, a.attacker_name, a.attacker_type, a.simulation_profile, a.source_ip,
               a.client_fingerprint, a.lab_run_id, r.name AS run_name, t.gateway_ip
        FROM {table} t
        JOIN lab_attackers a ON a.id = t.lab_attacker_id
        LEFT JOIN lab_runs r ON r.id = a.lab_run_id
        WHERE t.session_id = ?
        """,
        (sid,),
    )


def investigate(conn, sid):
    data = _investigate(conn, sid)
    if not data:
        return None
    # Additive fields (older clients ignore them).
    data["lab_attacker"] = lab_attacker_for(conn, sid, data["session"]["service"])
    if data["session"]["service"] == "HTTP":
        from backend.api.intel import http_chain

        data["http_chain"] = http_chain(conn, sid)
    else:
        data["http_chain"] = None
    from backend.api.intel import session_alerts, session_risk_history

    data["deception_alerts"] = session_alerts(conn, sid)
    data["risk_history"] = session_risk_history(conn, sid)
    return data


def _investigate(conn, sid):

    session = one(
        conn,
        f"""
        SELECT *
        FROM ({SESSIONS})
        WHERE session_id = ?
        """,
        (sid,)
    )

    if not session:
        return None

    risk_query = get_risks_query(conn)

    risk = one(
        conn,
        f"""
        SELECT *
        FROM ({risk_query}) AS unified_risks
        WHERE session_id = ?
        """,
        (sid,)
    )

    # ----------------------------------------------
    # HTTP INVESTIGATION
    # ----------------------------------------------

    if session["service"] == "HTTP":

        return {
            "session": session,

            "risk": risk,

            "device": one(
                conn,
                """
                SELECT user_agent
                FROM http_sessions
                WHERE session_id = ?
                """,
                (sid,)
            ),

            "geolocation": None,
            "chain": None,
            "behavior": None,
            "ml": None,

            "deception": one(
                conn,
                """
                SELECT *
                FROM deception_assessments
                WHERE session_id = ?
                """,
                (sid,)
            ),

            "timeline": rows(
                conn,
                """
                SELECT
                    event_key,
                    event_time,
                    event_type,
                    details
                FROM deception_events
                WHERE session_id = ?
                ORDER BY event_time, event_key
                LIMIT 1000
                """,
                (sid,)
            ),

            "related": {
                "ssh_sessions": related_ssh(conn, session),
                "http_events": [],
                "correlation": correlation_info(),
            },
        }

    # ----------------------------------------------
    # SSH INVESTIGATION
    # ----------------------------------------------

    return {
        "session": session,

        "risk": risk,

        "device": one(
            conn,
            """
            SELECT *
            FROM device_fingerprints
            WHERE session_id = ?
            """,
            (sid,)
        ),

        "geolocation": one(
            conn,
            """
            SELECT *
            FROM geolocations
            WHERE session_id = ?
            """,
            (sid,)
        ),

        "chain": one(
            conn,
            """
            SELECT *
            FROM attack_chains
            WHERE session_id = ?
            """,
            (sid,)
        ),

        "behavior": one(
            conn,
            """
            SELECT *
            FROM behavior_profiles
            WHERE session_id = ?
            """,
            (sid,)
        ),

        "ml": one(
            conn,
            """
            SELECT *
            FROM ml_results
            WHERE session_id = ?
            """,
            (sid,)
        ),

        "deception": None,

        "related": {
            "ssh_sessions": [],
            "http_events": related_http(conn, session),
            "correlation": correlation_info(),
        },

        "timeline": rows(
            conn,
            """
            SELECT
                e.id AS event_id,
                e.timestamp AS event_time,
                a.sequence_number,
                a.stage,
                a.description,
                e.event_type,
                e.username,
                e.command
            FROM events e
            LEFT JOIN attack_chain_events a
                ON a.event_id = e.id
                AND a.session_id = e.session_id
            WHERE e.session_id = ?
            ORDER BY
                COALESCE(a.sequence_number, e.id),
                e.timestamp
            LIMIT 1000
            """,
            (sid,)
        )
    }
