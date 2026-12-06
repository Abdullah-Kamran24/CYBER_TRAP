
from backend.database import (
    ensure_column,
    get_connection,
    initialize_database
)

# Columns added in later phases (migrated automatically on existing databases).
DEVICE_EXTRA_COLUMNS = (
    "kex_algorithms",
    "host_key_algorithms",
    "encryption_algorithms",
    "mac_algorithms",
    "compression_algorithms",
    "terminal_size",
    "characteristics",
)


def setup_intelligence():

    initialize_database()

    conn = get_connection()

    columns = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(events)")
    }

    if "hassh" not in columns:
        conn.execute(
            "ALTER TABLE events ADD COLUMN hassh TEXT"
        )

    conn.executescript("""

        CREATE TABLE IF NOT EXISTS device_fingerprints (
            session_id TEXT PRIMARY KEY,
            source_ip TEXT,
            protocol TEXT,
            client_family TEXT,
            client_version TEXT,
            hassh TEXT,
            fingerprint_id TEXT,
            operating_system TEXT,
            physical_device TEXT,
            mac_address TEXT,
            fingerprint_basis TEXT,

            FOREIGN KEY (session_id)
                REFERENCES sessions(session_id)
        );

        CREATE TABLE IF NOT EXISTS geolocations (
            session_id TEXT PRIMARY KEY,
            source_ip TEXT,
            ip_type TEXT,
            country TEXT,
            country_code TEXT,
            region TEXT,
            city TEXT,
            latitude REAL,
            longitude REAL,
            accuracy_radius INTEGER,
            asn INTEGER,
            organization TEXT,
            geo_status TEXT,
            asn_status TEXT,
            provider TEXT,
            lookup_time TEXT,

            FOREIGN KEY (session_id)
                REFERENCES sessions(session_id)
        );

        CREATE INDEX IF NOT EXISTS idx_fingerprint
        ON device_fingerprints(fingerprint_id);

        CREATE INDEX IF NOT EXISTS idx_geo_country
        ON geolocations(country_code);

    """)

    for column in DEVICE_EXTRA_COLUMNS:
        ensure_column(conn, "device_fingerprints", column, "TEXT")

    conn.commit()
    conn.close()

    print("[OK] Intelligence tables created.")


if __name__ == "__main__":
    setup_intelligence()
