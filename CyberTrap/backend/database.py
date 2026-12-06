"""
CyberTrap SQLite access and core schema.

Environment overrides (optional, used by tests and custom layouts):
    CYBERTRAP_DB        Path to the SQLite database file
"""

import os
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

DB_PATH = Path(
    os.environ.get("CYBERTRAP_DB", ROOT / "database" / "cybertrap.db")
).resolve()

# Tables reported by db_status and the pipeline summary.
KNOWN_TABLES = (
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
    "deception_alerts",
    "attacker_risk",
    "notifications",
)


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")

    return conn


def table_exists(conn, table):
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table,),
    ).fetchone()
    return row is not None


def get_columns(conn, table):
    # Table names passed here are fixed internal names, never user input.
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def ensure_column(conn, table, column, definition):
    """Add a column to an existing table if it is missing (simple migration)."""
    if table_exists(conn, table) and column not in get_columns(conn, table):
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def table_counts(conn=None):
    """Return {table: row count} for every known table that exists."""
    own = conn is None
    conn = conn or get_connection()
    try:
        return {
            table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in KNOWN_TABLES
            if table_exists(conn, table)
        }
    finally:
        if own:
            conn.close()


def initialize_database():
    conn = get_connection()

    conn.executescript("""
        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            source_ip TEXT,
            service TEXT,
            first_seen TEXT,
            last_seen TEXT
        );

        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_key TEXT UNIQUE NOT NULL,
            session_id TEXT NOT NULL,
            source_ip TEXT,
            event_type TEXT NOT NULL,
            username TEXT,
            command TEXT,
            client_version TEXT,
            timestamp TEXT,
            hassh TEXT,
            details TEXT,
            FOREIGN KEY (session_id)
                REFERENCES sessions(session_id)
        );

        CREATE TABLE IF NOT EXISTS risk_assessments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL UNIQUE,
            risk_score INTEGER DEFAULT 0,
            risk_level TEXT,
            explanation TEXT,
            assessed_at TEXT,
            evidence TEXT,
            FOREIGN KEY (session_id)
                REFERENCES sessions(session_id)
        );

        CREATE INDEX IF NOT EXISTS idx_events_session
        ON events(session_id);

        CREATE INDEX IF NOT EXISTS idx_events_type
        ON events(event_type);

        CREATE INDEX IF NOT EXISTS idx_sessions_ip
        ON sessions(source_ip);
    """)

    # Migrations for databases created by earlier phases.
    ensure_column(conn, "events", "hassh", "TEXT")
    ensure_column(conn, "events", "details", "TEXT")
    ensure_column(conn, "risk_assessments", "evidence", "TEXT")

    conn.commit()
    conn.close()

    print("[OK] CyberTrap database initialized.")
    print(f"Database: {DB_PATH}")


if __name__ == "__main__":
    initialize_database()
