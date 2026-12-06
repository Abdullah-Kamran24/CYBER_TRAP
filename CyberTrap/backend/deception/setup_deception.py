
from backend.database import (
    ensure_column,
    get_connection,
    initialize_database
)


def setup_deception():

    initialize_database()

    conn = get_connection()

    conn.executescript("""

        CREATE TABLE IF NOT EXISTS http_sessions (

            session_id TEXT PRIMARY KEY,

            source_ip TEXT,

            user_agent TEXT,

            first_seen TEXT,

            last_seen TEXT
        );


        CREATE TABLE IF NOT EXISTS deception_events (

            event_key TEXT PRIMARY KEY,

            session_id TEXT NOT NULL,

            event_type TEXT NOT NULL,

            event_time TEXT NOT NULL,

            details TEXT,

            FOREIGN KEY (session_id)
                REFERENCES http_sessions(session_id)
        );


        CREATE TABLE IF NOT EXISTS deception_assessments (

            session_id TEXT PRIMARY KEY,

            total_events INTEGER,

            decoy_accesses INTEGER,

            unique_decoys INTEGER,

            honeytoken_triggers INTEGER,

            max_deception_level INTEGER,

            risk_score INTEGER,

            risk_level TEXT,

            reasons TEXT,

            updated_at TEXT,

            FOREIGN KEY (session_id)
                REFERENCES http_sessions(session_id)
        );


        CREATE INDEX IF NOT EXISTS idx_deception_session

        ON deception_events(session_id);


        CREATE INDEX IF NOT EXISTS idx_deception_type

        ON deception_events(event_type);

        CREATE INDEX IF NOT EXISTS idx_http_sessions_ip

        ON http_sessions(source_ip);

    """)

    # Migration: per-rule evidence for explainable deception risk.
    ensure_column(conn, "deception_assessments", "evidence", "TEXT")

    conn.commit()
    conn.close()

    print("[OK] Deception tables created.")


if __name__ == "__main__":

    setup_deception()
