#!/usr/bin/env python3
"""
Writes validated records to logs/lab_manifest.jsonl (used by
simulate_attackers.sh and remote_access.sh). Never contacts a container.

    run-start   --run-id ID --name TEXT --scenario TEXT [--description TEXT]
    run-end     --run-id ID --status completed|failed
    collect     --run-id ID --expect ATTACKER_ID|NAME|PROFILE|LOGFILE [...]
    remote-start --run-id ID --client-ip IP [--name TEXT]
    remote-end  --run-id ID
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.collectors.lab_manifest import parse_line  # noqa: E402

LOG_DIR = Path(os.environ.get("CYBERTRAP_LOG_DIR", ROOT / "logs")).resolve()
MANIFEST = LOG_DIR / "lab_manifest.jsonl"
PREFIX = "CYBERTRAP_MANIFEST "


def now():
    return datetime.now(timezone.utc).isoformat()


def append(record):
    parse_line(json.dumps(record))  # raises ValueError if invalid
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    old = os.umask(0o077)
    try:
        with MANIFEST.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    finally:
        os.umask(old)


def run_start(args):
    append({"type": "run", "run_id": args.run_id, "name": args.name, "scenario": args.scenario,
            "description": args.description, "status": "running", "started_at": now()})


def run_end(args):
    append({"type": "run", "run_id": args.run_id, "status": args.status, "ended_at": now()})


def collect(args):
    rows = []
    for spec in args.expect:
        try:
            attacker_id, name, profile, logfile = spec.split("|", 3)
        except ValueError:
            sys.exit(f"[ERROR] bad --expect value {spec!r}")
        record = None
        try:
            for line in Path(logfile).read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith(PREFIX):
                    candidate = json.loads(line[len(PREFIX):])
                    # Accept only the line that belongs to this attacker and run.
                    if candidate.get("attacker_id") == attacker_id and candidate.get("run_id") == args.run_id:
                        record = candidate
        except (OSError, ValueError):
            record = None
        if record is None:
            record = {"type": "attacker", "run_id": args.run_id, "attacker_id": attacker_id,
                      "attacker_name": name, "profile": profile,
                      "metadata": {"error": "simulator printed no manifest line; see its output"}}
        try:
            append(record)
        except ValueError as error:
            print(f"[WARN] {attacker_id}: manifest record rejected ({error})")
            continue
        meta = record.get("metadata") or {}
        rows.append((attacker_id, name, profile, record.get("source_ip") or "-", meta.get("error") or "ok"))

    print(f"\n{'Attacker':12} {'Name':12} {'Profile':16} {'Source IP used':16} Result")
    for row in rows:
        print(f"{row[0][-12:]:12} {row[1]:12} {row[2]:16} {row[3]:16} {row[4]}")
    ips = [r[3] for r in rows if r[3] != "-"]
    distinct = len(set(ips))
    print(f"\nDistinct source IPs reported by the attackers: {distinct} of {len(rows)}")
    if distinct < len(ips):
        print("[NOTE] Some attackers shared a source IP (for example runs in --sequential mode); "
              "sessions are then linked by IP and time window only.")
    failed = sum(1 for r in rows if r[4] != "ok")
    return 1 if failed == len(rows) and rows else 0


def remote_start(args):
    run_start(argparse.Namespace(run_id=args.run_id, name=args.name or "Remote laptop demonstration",
                                 scenario="remote_client", description="Approved LAN demo laptop via the ingress gateway"))
    append({"type": "attacker", "run_id": args.run_id, "attacker_id": args.run_id + "-REMOTE",
            "attacker_name": "Laptop 2", "attacker_type": "Approved remote demo client",
            "profile": "manual", "source_ip": args.client_ip, "source_identifier": "LAN ingress",
            "first_seen": now(), "metadata": {"service": "SSH+HTTP", "via": "cybertrap_ingress"}})


def remote_end(args):
    append({"type": "attacker", "run_id": args.run_id, "attacker_id": args.run_id + "-REMOTE",
            "attacker_name": "Laptop 2", "last_seen": now()})
    run_end(argparse.Namespace(run_id=args.run_id, status="completed"))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("run-start")
    p.add_argument("--run-id", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--scenario", required=True)
    p.add_argument("--description")
    p = sub.add_parser("run-end")
    p.add_argument("--run-id", required=True)
    p.add_argument("--status", choices=["completed", "failed"], required=True)
    p = sub.add_parser("collect")
    p.add_argument("--run-id", required=True)
    p.add_argument("--expect", action="append", default=[])
    p = sub.add_parser("remote-start")
    p.add_argument("--run-id", required=True)
    p.add_argument("--client-ip", required=True)
    p.add_argument("--name")
    p = sub.add_parser("remote-end")
    p.add_argument("--run-id", required=True)
    args = parser.parse_args()
    handlers = {"run-start": run_start, "run-end": run_end, "collect": collect,
                "remote-start": remote_start, "remote-end": remote_end}
    try:
        return handlers[args.command](args) or 0
    except ValueError as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
