
from backend.database import (
    get_connection,
    initialize_database
)


def setup_attack_chain():

    initialize_database()

    conn = get_connection()

    conn.executescript("""

        CREATE TABLE IF NOT EXISTS attack_chains (

            session_id TEXT PRIMARY KEY,

            start_time TEXT,
            end_time TEXT,

            duration_seconds REAL,

            total_events INTEGER,
            failed_logins INTEGER,
            successful_logins INTEGER,
            command_count INTEGER,
            unique_usernames INTEGER,

            stage_count INTEGER,
            stages TEXT,
            summary TEXT,
            session_status TEXT,
            updated_at TEXT,

            FOREIGN KEY (session_id)
                REFERENCES sessions(session_id)
        );


        CREATE TABLE IF NOT EXISTS attack_chain_events (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            session_id TEXT NOT NULL,
            event_id INTEGER NOT NULL,

            sequence_number INTEGER,
            event_time TEXT,
            stage TEXT,
            description TEXT,

            UNIQUE(session_id, event_id),

            FOREIGN KEY (session_id)
                REFERENCES attack_chains(session_id),

            FOREIGN KEY (event_id)
                REFERENCES events(id)
        );


        CREATE INDEX IF NOT EXISTS idx_chain_session
        ON attack_chain_events(session_id);


        CREATE INDEX IF NOT EXISTS idx_chain_stage
        ON attack_chain_events(stage);

    """)

    conn.commit()
    conn.close()

    print("[OK] Attack chain tables created.")


if __name__ == "__main__":

    setup_attack_chain()
