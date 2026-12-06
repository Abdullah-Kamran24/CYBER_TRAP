#!/usr/bin/env python3
"""
Show what is stored in the CyberTrap database (Phase 1 completion test).

Usage:
    python3 scripts/db_status.py                    table counts and latest sessions
    python3 scripts/db_status.py --save before.json save counts for later comparison
    python3 scripts/db_status.py --compare before.json   show what increased
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.database import DB_PATH, get_connection, table_counts, table_exists  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--save", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()

    if not DB_PATH.exists():
        sys.exit(f"Database not found: {DB_PATH}. Run ./run_pipeline.sh first.")

    conn = get_connection()
    try:
        counts = table_counts(conn)

        if args.save:
            args.save.write_text(json.dumps(counts, indent=2))
            print(f"Saved counts to {args.save}")

        print(f"\nDatabase: {DB_PATH}\n")
        before = json.loads(args.compare.read_text()) if args.compare and args.compare.exists() else None
        print(f"{'Table':<24}{'Rows':>8}" + (f"{'Before':>9}{'Change':>9}" if before else ""))
        print("-" * (32 + (18 if before else 0)))
        increased = False
        for table, count in counts.items():
            line = f"{table:<24}{count:>8}"
            if before is not None:
                old = before.get(table, 0)
                delta = count - old
                increased |= delta > 0
                line += f"{old:>9}{('+' + str(delta)) if delta > 0 else str(delta):>9}"
            print(line)

        if table_exists(conn, "events"):
            print("\nSSH events by type:")
            for row in conn.execute("SELECT event_type, COUNT(*) n FROM events GROUP BY 1 ORDER BY 2 DESC"):
                print(f"  {row['event_type']:<34}{row['n']:>6}")
        if table_exists(conn, "deception_events"):
            print("\nHTTP events by type:")
            for row in conn.execute("SELECT event_type, COUNT(*) n FROM deception_events GROUP BY 1 ORDER BY 2 DESC"):
                print(f"  {row['event_type']:<34}{row['n']:>6}")

        if table_exists(conn, "sessions"):
            print("\nLatest SSH sessions:")
            has_risk = table_exists(conn, "combined_risk")
            sql = (
                "SELECT s.session_id, s.source_ip, s.last_seen, c.risk_score, c.risk_level "
                "FROM sessions s LEFT JOIN combined_risk c USING(session_id) ORDER BY s.last_seen DESC LIMIT 10"
                if has_risk else
                "SELECT session_id, source_ip, last_seen, NULL risk_score, NULL risk_level FROM sessions ORDER BY last_seen DESC LIMIT 10"
            )
            for row in conn.execute(sql):
                print(f"  {row['session_id']:<16}{row['source_ip'] or '-':<16}{(row['risk_level'] or 'Unassessed'):<12}{row['last_seen']}")

        if before is not None:
            print("\nRESULT:", "records increased - capture pipeline works." if increased
                  else "no new records. Did you export logs after generating activity?")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
