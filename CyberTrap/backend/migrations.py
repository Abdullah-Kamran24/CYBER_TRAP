"""
Versioned, non-destructive schema migrations.

Every migration only ADDS tables, columns or indexes. Nothing is dropped,
renamed or rewritten, so existing sessions, events, risk assessments,
fingerprints, GeoIP records and attack chains are preserved.

Applied versions are recorded in schema_migrations. Running this module
again is safe: applied migrations are skipped, and every statement is
idempotent (CREATE ... IF NOT EXISTS, ensure_column) so a database that was
partly migrated by hand is completed rather than broken.

Run:  python3 -m backend.migrations          (also part of ./run_pipeline.sh)
      python3 -m backend.migrations --status
"""

import sys
from datetime import datetime, timezone

from backend.database import ensure_column, get_connection, initialize_database, table_exists


def _now():
    return datetime.now(timezone.utc).isoformat()


def _m1_lab_identity(conn):
    """Lab runs and lab attacker identities (simulation identities, not people)."""
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS lab_runs (
            id TEXT PRIMARY KEY,
            name TEXT,
            scenario TEXT,
            started_at TEXT,
            ended_at TEXT,
            status TEXT NOT NULL DEFAULT 'unknown'
                CHECK (status IN ('running', 'completed', 'failed', 'unknown')),
            description TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS lab_attackers (
            id TEXT PRIMARY KEY,
            lab_run_id TEXT NOT NULL REFERENCES lab_runs(id),
            attacker_name TEXT NOT NULL,
            attacker_type TEXT,
            source_ip TEXT,
            source_identifier TEXT,
            simulation_profile TEXT,
            client_fingerprint TEXT,
            first_seen TEXT,
            last_seen TEXT,
            metadata_json TEXT,
            UNIQUE (lab_run_id, attacker_name)
        );

        CREATE INDEX IF NOT EXISTS idx_lab_attackers_run ON lab_attackers(lab_run_id);
        CREATE INDEX IF NOT EXISTS idx_lab_attackers_ip ON lab_attackers(source_ip, first_seen);
    """)


def _m2_session_links(conn):
    """Nullable links from SSH/HTTP sessions to a lab attacker and the ingress gateway."""
    if not table_exists(conn, "http_sessions"):
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS http_sessions (
                session_id TEXT PRIMARY KEY,
                source_ip TEXT,
                user_agent TEXT,
                first_seen TEXT,
                last_seen TEXT
            );
        """)
    for table in ("sessions", "http_sessions"):
        ensure_column(conn, table, "lab_attacker_id", "TEXT REFERENCES lab_attackers(id)")
        # When traffic arrives through the LAN ingress gateway, source_ip holds the
        # real client address and gateway_ip the gateway's address on the lab network.
        ensure_column(conn, table, "gateway_ip", "TEXT")
    conn.executescript("""
        CREATE INDEX IF NOT EXISTS idx_sessions_attacker ON sessions(lab_attacker_id);
        CREATE INDEX IF NOT EXISTS idx_http_sessions_attacker ON http_sessions(lab_attacker_id);
    """)


def _m3_ingress(conn):
    """Connection log of the controlled LAN ingress gateway (source IP preservation)."""
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS ingress_connections (
            conn_key TEXT PRIMARY KEY,
            service TEXT NOT NULL CHECK (service IN ('SSH', 'HTTP')),
            client_ip TEXT NOT NULL,
            client_port INTEGER,
            upstream_ip TEXT,
            upstream_port INTEGER,
            opened_at TEXT NOT NULL,
            closed_at TEXT,
            status TEXT,
            bytes_in INTEGER,
            bytes_out INTEGER
        );

        CREATE INDEX IF NOT EXISTS idx_ingress_upstream
            ON ingress_connections(upstream_ip, upstream_port, opened_at);
        CREATE INDEX IF NOT EXISTS idx_ingress_client ON ingress_connections(client_ip);
    """)


def _m4_ingest_state(conn):
    """Read position per log file so live collection only reads appended lines."""
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS ingest_state (
            path TEXT PRIMARY KEY,
            inode INTEGER,
            size INTEGER,
            offset INTEGER NOT NULL DEFAULT 0,
            checksum TEXT,
            updated_at TEXT
        );
    """)


def _m5_indexes(conn):
    """Indexes for time-ordered dashboards and the live stream."""
    conn.executescript("""
        CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);
        CREATE INDEX IF NOT EXISTS idx_sessions_last_seen ON sessions(last_seen);
    """)
    if table_exists(conn, "http_sessions"):
        conn.execute("CREATE INDEX IF NOT EXISTS idx_http_sessions_last_seen ON http_sessions(last_seen)")
    if table_exists(conn, "deception_events"):
        conn.execute("CREATE INDEX IF NOT EXISTS idx_deception_events_time ON deception_events(event_time)")


def _m6_deception_alerts(conn):
    """Normalised decoy and honeytoken alerts (HTTP and SSH), one row per de-duplicated detection."""
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS deception_alerts (
            alert_key TEXT PRIMARY KEY,
            alert_type TEXT NOT NULL
                CHECK (alert_type IN ('decoy.accessed', 'decoy.downloaded', 'honeytoken.triggered')),
            protocol TEXT NOT NULL CHECK (protocol IN ('SSH', 'HTTP')),
            session_id TEXT NOT NULL,
            source_ip TEXT,
            decoy_id TEXT,
            filename TEXT,
            token_id TEXT,
            token_type TEXT,
            request_path TEXT,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            repeat_count INTEGER NOT NULL DEFAULT 1,
            details TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_alerts_time ON deception_alerts(first_seen);
        CREATE INDEX IF NOT EXISTS idx_alerts_ip ON deception_alerts(source_ip);
        CREATE INDEX IF NOT EXISTS idx_alerts_session ON deception_alerts(session_id);
        CREATE INDEX IF NOT EXISTS idx_alerts_type ON deception_alerts(alert_type);
    """)


def _m7_risk_history(conn):
    """Observed-attacker risk (by source IP) and assessment history for sessions and attackers."""
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS attacker_risk (
            source_ip TEXT PRIMARY KEY,
            risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
            risk_level TEXT NOT NULL,
            factors TEXT,
            session_count INTEGER,
            first_seen TEXT,
            last_seen TEXT,
            assessed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS attacker_risk_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_ip TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            factors TEXT,
            assessed_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_attacker_history_ip ON attacker_risk_history(source_ip, assessed_at);
        CREATE TABLE IF NOT EXISTS session_risk_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            service TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            assessed_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_session_history ON session_risk_history(session_id, assessed_at);
    """)


def _m8_notifications(conn):
    """Administrator notifications derived from stored events (clearing never deletes events)."""
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_key TEXT NOT NULL UNIQUE,
            kind TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            protocol TEXT,
            event_type TEXT,
            source_ip TEXT,
            session_id TEXT,
            event_time TEXT,
            details TEXT,
            created_at TEXT NOT NULL,
            read_at TEXT,
            cleared_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_notifications_open ON notifications(cleared_at, read_at);
        CREATE TABLE IF NOT EXISTS notification_state (
            source TEXT PRIMARY KEY,
            last_rowid INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT
        );
    """)
    # Records that existed before this upgrade are history, not new alerts:
    # start the read positions at the current end. Alerts are built later from
    # older raw events, so -1 means "start at the end on the first build".
    ssh = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0] if table_exists(conn, "events") else 0
    http = conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM deception_events").fetchone()[0] \
        if table_exists(conn, "deception_events") else 0
    for source, value in (("ssh", ssh), ("http", http), ("alerts", -1 if (ssh or http) else 0)):
        conn.execute("INSERT OR IGNORE INTO notification_state (source, last_rowid, updated_at) VALUES (?, ?, ?)",
                     (source, value, _now()))


def _m9_admin(conn):
    """Administrator accounts (password hashes only) and the administrator audit log."""
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS admin_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_login_at TEXT,
            disabled INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS admin_audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            occurred_at TEXT NOT NULL,
            username TEXT,
            action TEXT NOT NULL,
            outcome TEXT NOT NULL,
            client_ip TEXT,
            details TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_audit_time ON admin_audit_log(occurred_at);
    """)


_HISTORY_COLUMNS = (
    ("previous_score", "INTEGER"),     # NULL on the first assessment
    ("previous_level", "TEXT"),
    ("score_change", "INTEGER"),       # new score - previous score
    ("trigger_rule", "TEXT"),          # rule that added/removed the most points
    ("rules_added", "TEXT"),           # JSON list of {rule, points}
    ("rules_removed", "TEXT"),
    ("trigger_event_type", "TEXT"),
    ("trigger_session_id", "TEXT"),
    ("trigger_event_time", "TEXT"),
    ("explanation", "TEXT"),
)


def _m10_risk_change_details(conn):
    """Before-and-after details on the EXISTING risk history tables (columns only; no data changed).

    Existing history rows keep their values; the new columns stay NULL for them.
    Rollback is not needed for Update 4 code: it ignores extra columns.
    """
    for table, extra in (("attacker_risk_history", ()),
                         ("session_risk_history", (("source_ip", "TEXT"), ("factors", "TEXT")))):
        if not table_exists(conn, table):
            continue
        existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        for name, kind in _HISTORY_COLUMNS + tuple(extra):
            if name not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")
    if table_exists(conn, "notification_state"):
        # Risk notifications start at the current end of the history (no flood of old changes).
        for source, table in (("risk", "attacker_risk_history"), ("srisk", "session_risk_history")):
            current = conn.execute(f"SELECT COALESCE(MAX(id), 0) FROM {table}").fetchone()[0] if table_exists(conn, table) else 0
            conn.execute("INSERT OR IGNORE INTO notification_state (source, last_rowid, updated_at) VALUES (?, ?, ?)",
                         (source, current, _now()))
    conn.commit()


MIGRATIONS = [
    (1, "lab_runs and lab_attackers", _m1_lab_identity),
    (2, "session links to lab attackers and ingress gateway", _m2_session_links),
    (3, "ingress_connections", _m3_ingress),
    (4, "ingest_state", _m4_ingest_state),
    (5, "time indexes", _m5_indexes),
    (6, "deception_alerts", _m6_deception_alerts),
    (7, "attacker risk and risk history", _m7_risk_history),
    (8, "notifications", _m8_notifications),
    (9, "admin users and audit log", _m9_admin),
    (10, "before-and-after details in risk history", _m10_risk_change_details),
]
LATEST = MIGRATIONS[-1][0]


def applied_versions(conn):
    if not table_exists(conn, "schema_migrations"):
        return set()
    return {row[0] for row in conn.execute("SELECT version FROM schema_migrations")}


def migrate(verbose=True):
    """Apply missing migrations. Returns the list of versions applied now."""
    initialize_database() if verbose else _quiet_initialize()
    conn = get_connection()
    applied_now = []
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )
        """)
        conn.commit()
        done = applied_versions(conn)
        for version, name, apply in MIGRATIONS:
            if version in done:
                continue
            # executescript() commits on its own; each migration is idempotent,
            # so a failure part-way can simply be re-run.
            apply(conn)
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                (version, name, _now()),
            )
            conn.commit()
            applied_now.append(version)
    finally:
        conn.close()
    if verbose:
        if applied_now:
            print(f"[OK] Schema migrations applied: {', '.join(map(str, applied_now))} (latest {LATEST})")
        else:
            print(f"[OK] Schema up to date (version {LATEST})")
    return applied_now


def _quiet_initialize():
    import contextlib
    import io

    with contextlib.redirect_stdout(io.StringIO()):
        initialize_database()


def status():
    conn = get_connection()
    try:
        done = applied_versions(conn)
    finally:
        conn.close()
    for version, name, _ in MIGRATIONS:
        print(f"{'[x]' if version in done else '[ ]'} {version}: {name}")
    return 0 if done >= {v for v, _, _ in MIGRATIONS} else 1


if __name__ == "__main__":
    if "--status" in sys.argv:
        sys.exit(status())
    migrate()
