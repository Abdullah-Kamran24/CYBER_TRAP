#!/usr/bin/env python3
"""
Source-IP verification report for a lab run (Module 1).

For every lab attacker it lists the source address the attacker REPORTED
(its own socket) next to the addresses Cowrie and the HTTP decoy actually
RECORDED for the sessions linked to it, so the report shows whether distinct
attackers really produced distinct, correctly attributed sessions.

Usage:
    python3 scripts/verify_lab_run.py                 latest run
    python3 scripts/verify_lab_run.py --run RUN_ID
    python3 scripts/verify_lab_run.py --list

The report is printed and saved to reports/lab_run_<RUN_ID>.md.
Read-only: the database is opened in read-only mode.
"""

import argparse
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.api.queries import DB, connect  # noqa: E402


def table_exists(conn, name):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def build_report(conn, run_id):
    run = conn.execute("SELECT * FROM lab_runs WHERE id = ?", (run_id,)).fetchone()
    if not run:
        return None, 1
    attackers = conn.execute(
        "SELECT * FROM lab_attackers WHERE lab_run_id = ? ORDER BY attacker_name", (run_id,)
    ).fetchall()
    lines = [
        f"# Lab run {run_id}",
        "",
        f"* Name: {run['name'] or '-'}",
        f"* Scenario: {run['scenario'] or '-'} | status: {run['status']}",
        f"* Started: {run['started_at'] or '-'} | ended: {run['ended_at'] or '-'}",
        "",
        "Lab attacker IDs are simulation identities, not real people.",
        "",
        "| Attacker | Profile | Reported source IP | SSH sessions (IP seen by Cowrie) | HTTP sessions (IP seen by decoy) | Result |",
        "|---|---|---|---|---|---|",
    ]
    problems = 0
    reported_ips = []
    for attacker in attackers:
        ssh = conn.execute(
            "SELECT session_id, source_ip FROM sessions WHERE lab_attacker_id = ? ORDER BY first_seen",
            (attacker["id"],),
        ).fetchall()
        http = conn.execute(
            "SELECT session_id, source_ip FROM http_sessions WHERE lab_attacker_id = ? ORDER BY first_seen",
            (attacker["id"],),
        ).fetchall() if table_exists(conn, "http_sessions") else []
        observed = {row["source_ip"] for row in [*ssh, *http]}
        if attacker["source_ip"]:
            reported_ips.append(attacker["source_ip"])
        if not ssh and not http:
            verdict = "NO SESSION LINKED (logs not exported yet, or the attack failed)"
            problems += 1
        elif observed == {attacker["source_ip"]}:
            verdict = "OK: recorded IP matches"
        else:
            verdict = "MISMATCH"
            problems += 1

        def fmt(items):
            return "<br>".join(f"`{r['session_id']}` ({r['source_ip']})" for r in items) or "-"

        lines.append(
            f"| {attacker['attacker_name']} | {attacker['simulation_profile'] or '-'} | "
            f"{attacker['source_ip'] or '-'} | {fmt(ssh)} | {fmt(http)} | {verdict} |"
        )
    distinct = len(set(reported_ips))
    lines += [
        "",
        f"Distinct reported source IPs: **{distinct} of {len(attackers)} attackers**.",
        "",
        "Recorded addresses come from the stored Cowrie `src_ip` and HTTP decoy `remote_addr` "
        "(or the real client address resolved from the ingress gateway log). Sessions are linked to an "
        "attacker only when the recorded IP equals the reported IP and the session started inside the "
        "attacker's active window.",
    ]
    if problems:
        lines.append(f"\n**{problems} attacker(s) need attention** (see the Result column).")
    return "\n".join(lines) + "\n", (1 if problems else 0)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--db", default=str(DB))
    args = parser.parse_args()
    try:
        conn = connect(args.db)
    except FileNotFoundError as error:
        sys.exit(f"[ERROR] {error}. Run ./run_pipeline.sh first.")
    try:
        if not table_exists(conn, "lab_runs"):
            sys.exit("[ERROR] No lab runs stored yet. Run ./run_pipeline.sh after simulate_attackers.sh.")
        if args.list:
            for row in conn.execute("SELECT id, name, scenario, status, started_at FROM lab_runs ORDER BY started_at DESC"):
                print(f"{row['id']:34} {row['status']:10} {row['scenario'] or '-':16} {row['name'] or ''}")
            return 0
        run_id = args.run or (conn.execute(
            "SELECT id FROM lab_runs ORDER BY COALESCE(started_at, created_at) DESC LIMIT 1"
        ).fetchone() or [None])[0]
        if not run_id:
            sys.exit("[ERROR] No lab runs stored yet.")
        report, code = build_report(conn, run_id)
        if report is None:
            sys.exit(f"[ERROR] Run {run_id} not found. Did ./run_pipeline.sh run after the simulation?")
    except sqlite3.Error as error:
        sys.exit(f"[ERROR] Database query failed: {error}")
    finally:
        conn.close()
    print(report)
    out = ROOT / "reports" / f"lab_run_{run_id}.md"
    out.parent.mkdir(exist_ok=True)
    out.write_text(report, encoding="utf-8")
    print(f"Saved: {out.relative_to(ROOT)}")
    return code


if __name__ == "__main__":
    sys.exit(main())
