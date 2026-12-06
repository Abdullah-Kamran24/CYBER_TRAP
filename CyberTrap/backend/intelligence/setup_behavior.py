
from backend.database import ensure_column, get_connection

from backend.intelligence.setup_attack_chain import (
    setup_attack_chain
)


def setup_behavior():

    setup_attack_chain()

    conn = get_connection()

    conn.executescript("""

        CREATE TABLE IF NOT EXISTS behavior_profiles (

            session_id TEXT PRIMARY KEY,

            feature_vector TEXT NOT NULL,

            command_sequence TEXT,

            username_set TEXT,

            activity_sequence TEXT,

            behavior_signature TEXT,

            updated_at TEXT,

            FOREIGN KEY (session_id)
                REFERENCES sessions(session_id)
        );


        CREATE TABLE IF NOT EXISTS session_similarities (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            session_a TEXT NOT NULL,

            session_b TEXT NOT NULL,

            similarity_score REAL,

            numerical_similarity REAL,

            command_similarity REAL,

            username_similarity REAL,

            activity_similarity REAL,

            technical_match INTEGER,

            similarity_level TEXT,

            compared_at TEXT,

            UNIQUE(session_a, session_b),

            CHECK(session_a < session_b),

            FOREIGN KEY (session_a)
                REFERENCES behavior_profiles(session_id),

            FOREIGN KEY (session_b)
                REFERENCES behavior_profiles(session_id)
        );


        CREATE INDEX IF NOT EXISTS idx_behavior_signature
        ON behavior_profiles(behavior_signature);


        CREATE INDEX IF NOT EXISTS idx_similarity_score
        ON session_similarities(similarity_score);

    """)

    # Migration: human-readable behaviour patterns (Phase 2).
    ensure_column(conn, "behavior_profiles", "behavior_patterns", "TEXT")

    conn.commit()
    conn.close()

    print("[OK] Behavioral analysis tables created.")


if __name__ == "__main__":

    setup_behavior()

