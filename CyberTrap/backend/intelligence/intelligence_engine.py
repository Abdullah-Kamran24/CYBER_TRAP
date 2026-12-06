"""
Phase 2 - Device and geographical intelligence for SSH sessions.

For every SSH session this builds:
  * a technical client fingerprint (version, HASSH, negotiated algorithms,
    terminal size) - never a real-world identity;
  * an IP classification and, for public IPs only, an estimated GeoLite2
    location and ASN.
"""

import json

from backend.database import get_connection
from backend.intelligence.device_fingerprint import build_device_profile
from backend.intelligence.ip_geolocation import lookup_ip
from backend.intelligence.setup_intelligence import setup_intelligence


def save_profile(conn, table, session_id, profile):
    record = {"session_id": session_id, **profile}
    columns = list(record)
    placeholders = ", ".join("?" for _ in columns)
    updates = ", ".join(f"{column} = excluded.{column}" for column in columns if column != "session_id")
    conn.execute(
        f"""
        INSERT INTO {table} ({", ".join(columns)})
        VALUES ({placeholders})
        ON CONFLICT(session_id) DO UPDATE SET {updates}
        """,
        list(record.values()),
    )


def session_metadata(conn, session_id):
    version = hassh = None
    kex = {}
    terminal = {}
    for event in conn.execute(
        "SELECT event_type, client_version, hassh, details FROM events WHERE session_id = ? ORDER BY timestamp, id",
        (session_id,),
    ):
        version = event["client_version"] or version
        hassh = event["hassh"] or hassh
        try:
            details = json.loads(event["details"]) if event["details"] else {}
        except ValueError:
            details = {}
        if event["event_type"] == "cowrie.client.kex":
            kex = details or kex
        elif event["event_type"] == "cowrie.client.size":
            terminal = details or terminal
    return version, hassh, kex, terminal


def analyze_devices(verbose=True):
    setup_intelligence()
    conn = get_connection()
    processed = 0
    try:
        with conn:
            sessions = conn.execute("SELECT * FROM sessions WHERE service = 'SSH' ORDER BY first_seen").fetchall()
            for session in sessions:
                version, hassh, kex, terminal = session_metadata(conn, session["session_id"])
                device = build_device_profile(session["source_ip"], version, hassh, kex, terminal)
                location = lookup_ip(session["source_ip"])
                save_profile(conn, "device_fingerprints", session["session_id"], device)
                save_profile(conn, "geolocations", session["session_id"], location)
                processed += 1
                if verbose:
                    print("=" * 55)
                    print("SESSION:", session["session_id"])
                    print(f"  Client: {device['client_family']} ({device['client_version'] or 'no banner'})")
                    print(f"  Fingerprint: {device['fingerprint_id'] or 'unavailable'} [{device['fingerprint_basis']}]")
                    print(f"  Characteristics: {device['characteristics']}")
                    place = ", ".join(filter(None, [location["city"], location["country"]])) or location["geo_status"]
                    print(f"  IP {location['source_ip']} ({location['ip_type']}): {place}")
    finally:
        conn.close()

    print("\nIntelligence analysis completed. Processed SSH sessions:", processed)


if __name__ == "__main__":
    analyze_devices()
