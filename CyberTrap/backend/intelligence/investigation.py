"""
Command-line investigation report for one session (SSH or HTTP).

Uses exactly the same data as the website's investigation page
(backend.api.queries.investigate), so the terminal and the console agree.

Usage:
    python3 -m backend.intelligence.investigation SESSION_ID
    python3 -m backend.intelligence.investigation SESSION_ID --json
    python3 -m backend.intelligence.investigation --list
"""

import json
import sys

from backend.api.queries import SESSIONS, investigate, rows
from backend.database import DB_PATH, get_connection


def print_report(data):
    s = data["session"]
    risk = data.get("risk") or {}
    print("=" * 70)
    print(f"CYBERTRAP INVESTIGATION  {s['session_id']}")
    print("=" * 70)
    print(f"Service: {s['service']}   Source IP: {s['source_ip']}")
    print(f"First seen: {s['first_seen']}   Last seen: {s['last_seen']}")
    print(f"Final risk: {risk.get('risk_level') or 'Unassessed'} ({risk.get('risk_score')}/100)"
          f"   rule points: {risk.get('rule_score')}   ML points: {risk.get('ml_points')}")

    print("\nWHY (rules and evidence)")
    for item in risk.get("evidence") or []:
        print(f"  + {item.get('points'):>3}  {item.get('title')}")
        for line in item.get("evidence") or []:
            print(f"         {line}")
    if not risk.get("evidence"):
        for reason in risk.get("reasons") or []:
            print("  -", reason)

    ml = data.get("ml")
    if ml:
        print(f"\nML ({ml.get('data_origin') or 'synthetic'} training data): "
              f"{'ANOMALY' if ml.get('is_anomaly') == 1 else 'normal'}  decision {ml.get('decision_score'):+.4f}")
        print("  ", ml.get("explanation"))

    device = data.get("device")
    if device:
        print("\nCLIENT FINGERPRINT (technical, not an identity)")
        for key in ("client_family", "client_version", "hassh", "fingerprint_id", "fingerprint_basis", "terminal_size", "user_agent"):
            if device.get(key):
                print(f"  {key}: {device[key]}")

    geo = data.get("geolocation")
    if geo:
        place = ", ".join(filter(None, [geo.get("city"), geo.get("country")])) or geo.get("geo_status")
        print(f"\nNETWORK: {geo.get('ip_type')} - {place}")

    behavior = data.get("behavior")
    if behavior and behavior.get("behavior_patterns"):
        print("\nBEHAVIOUR PATTERNS")
        for pattern in behavior["behavior_patterns"]:
            print("  -", pattern)

    related = data.get("related") or {}
    if related.get("http_events"):
        print("\nRELATED HTTP DECOY ACTIVITY (same source IP)")
        for event in related["http_events"]:
            print(f"  {event['event_time']}  {event['event_type']}  {(event.get('details') or {}).get('filename') or ''}")
    if related.get("ssh_sessions"):
        print("\nRELATED SSH SESSIONS (same source IP)")
        for item in related["ssh_sessions"]:
            print(f"  {item['session_id']}  {item.get('risk_level') or 'Unassessed'}")

    print(f"\nTIMELINE ({len(data['timeline'])} events)")
    for event in data["timeline"]:
        what = event.get("command") or event.get("description") or event.get("event_type")
        stage = event.get("stage") or event.get("event_type")
        print(f"  {event['event_time']}  [{stage}] {what}")


def main(argv):
    if not argv or argv[0] in {"-h", "--help"}:
        print(__doc__)
        return 1

    if not DB_PATH.exists():
        print(f"Database not found: {DB_PATH}")
        return 1

    conn = get_connection()
    try:
        if argv[0] == "--list":
            for row in rows(conn, f"SELECT * FROM ({SESSIONS}) ORDER BY last_seen DESC LIMIT 50"):
                print(f"{row['session_id']:<40}{row['service']:<6}{row['source_ip'] or '-':<16}{row['risk_level'] or 'Unassessed'}")
            return 0

        data = investigate(conn, argv[0])
        if not data:
            print("Session not found.")
            return 1
        if "--json" in argv:
            print(json.dumps(data, indent=2, ensure_ascii=True))
        else:
            print_report(data)
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
