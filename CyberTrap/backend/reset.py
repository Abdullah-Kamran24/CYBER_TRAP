"""
Demo-data reset for the SQLite database (used by scripts/reset_demo_data.sh).

Clears ONLY attack-related records so a demonstration starts from an empty
dataset. The schema, migrations, administrator accounts, the administrator
audit log, ML models and training data are kept.

Tables are cleared children-first so foreign keys stay valid. ingest_state
is cleared so the (emptied) logs are read from the start, and the
notification read positions are set to 0 so every new event is notified.

    python3 -m backend.reset --plan      counts that would be cleared (no change)
    python3 -m backend.reset --apply     clear inside one transaction
    python3 -m backend.reset --verify    exit 0 only if every attack table is empty
"""

import argparse
import json
import sys

from backend.database import DB_PATH, get_connection, table_exists

# Children first. Only tables that exist are touched.
ATTACK_TABLES = (
    "notifications",
    "deception_alerts",
    "attacker_risk_history",
    "attacker_risk",
    "session_risk_history",
    "attack_chain_events",
    "attack_chains",
    "session_similarities",
    "behavior_profiles",
    "ml_results",
    "combined_risk",
    "risk_assessments",
    "device_fingerprints",
    "geolocations",
    "events",
    "deception_assessments",
    "deception_events",
    "http_sessions",
    "sessions",
    "ingress_connections",
    "lab_attackers",
    "lab_runs",
    "ingest_state",
)
KEPT_TABLES = ("admin_users", "admin_audit_log", "schema_migrations", "notification_state")


def plan(conn):
    return {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ATTACK_TABLES if table_exists(conn, t)}


def apply(conn):
    """Delete attack records in one transaction. Returns {table: rows deleted}."""
    deleted = {}
    with conn:
        for table in ATTACK_TABLES:
            if table_exists(conn, table):
                deleted[table] = conn.execute(f"DELETE FROM {table}").rowcount
        if table_exists(conn, "notification_state"):
            conn.execute("UPDATE notification_state SET last_rowid = 0")
            for source in ("ssh", "http", "alerts", "risk", "srisk"):
                conn.execute("INSERT OR IGNORE INTO notification_state (source, last_rowid) VALUES (?, 0)", (source,))
    return deleted


def verify(conn):
    remaining = {t: n for t, n in plan(conn).items() if n}
    return not remaining, remaining


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--plan", action="store_true")
    group.add_argument("--apply", action="store_true")
    group.add_argument("--verify", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if not DB_PATH.exists():
        print(f"[INFO] No database at {DB_PATH}; nothing to clear.")
        return 0
    conn = get_connection()
    try:
        if args.plan:
            counts = plan(conn)
            if args.json:
                print(json.dumps(counts))
            else:
                print(f"Database: {DB_PATH}")
                for table, count in counts.items():
                    print(f"  {table:24} {count:>8} rows")
                print(f"  kept: {', '.join(t for t in KEPT_TABLES if table_exists(conn, t))}")
            return 0
        if args.apply:
            deleted = apply(conn)
            print("[OK] Cleared: " + ", ".join(f"{t}={n}" for t, n in deleted.items()))
            from backend.auth import audit
            with conn:
                audit(conn, "demo.reset", username="cli", client_ip="local",
                      details={"rows_deleted": sum(deleted.values())})
            return 0
        ok, remaining = verify(conn)
        if ok:
            print("[OK] Verified: no attack records remain in the database.")
            return 0
        print("[FAIL] Records remain: " + ", ".join(f"{t}={n}" for t, n in remaining.items()))
        return 1
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
