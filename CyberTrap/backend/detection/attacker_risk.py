"""
Observed-attacker risk and before-and-after risk history.

Session risk measures the evidence in ONE session (rule_engine, ml_detector,
deception_engine). Observed-attacker risk aggregates the evidence of all
sessions from the same source IP within the attacker window:

* every evidence type (rule) counts ONCE, at its configured weight, no matter
  how many sessions or events showed it, so new events never inflate the score
  by simply adding session scores together;
* failed-login tiers are alternatives (risk_config.FAMILIES): only ONE tier per
  protocol applies. The tier is decided from the failed logins of ALL sessions
  of the source IP with the same thresholds as session risk (3 or more:
  repeated; SSH 5 or more within 60 s: brute force), so an attacker who opens
  a new connection for every guess is still recognised;
* a cross-protocol factor is added when the source produced scored evidence on
  both the SSH and the HTTP honeypot;
* ML anomaly flags are listed as context but add no points here;
* the score is recalculated from the evidence on every run and capped at 100.

A source IP is an observed network address, not a verified person or device:
several people can share one address (NAT, VPN, lab gateway). Sessions whose
source is still the ingress GATEWAY's own lab address (its connection log has
not been matched yet) are not scored as an attacker; they wait until the real
client IP is known (backend/collectors/ingress.py).

History (attacker_risk_history / session_risk_history) gets a row only when
the score or level changes, with the previous score and level, the change, the
rules added or removed, the triggering event type and session, and a short
explanation. Re-running the pipeline adds nothing. Each new attacker change
is also appended to logs/risk_updates.log, which scripts/live_pipeline.sh
prints in the terminal.

Run: python3 -m backend.detection.attacker_risk   (part of ./run_pipeline.sh)
"""

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.api.queries import get_risks_query
from backend.database import get_connection, table_exists
from backend.detection.risk_config import (
    BURST_FAILURES, BURST_WINDOW_SECONDS, FAMILIES, REPEATED_FAILURES, WINDOW_DAYS,
    clamp, level_for, rule_event_type, rule_reason, weight,
)

CONTEXT_RULES = {"decoy_correlation", "honeytoken_correlation", "ssh_correlation", "ml_anomaly"}
LEVEL_ORDER = {None: -1, "Low": 0, "Medium": 1, "High": 2, "Critical": 3}
ROOT = Path(__file__).resolve().parents[2]
MAX_TERMINAL_UPDATES = 10

TITLES = {
    "failed_single": "Failed login",
    "failed_multiple": "Repeated failed logins (3 or more)",
    "failed_burst": "Repeated login failures (5 or more within 60 seconds)",
    "http_failed_single": "Failed portal login",
    "http_failed_multiple": "Repeated failed portal logins (3 or more)",
}
FAMILY_PROTOCOL = {"ssh_failed_logins": "SSH", "http_failed_logins": "HTTP"}


def _now():
    return datetime.now(timezone.utc).isoformat()


def _parse(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def current_session_risks(conn):
    """{session_id: {risk_score, risk_level, evidence, ...}} for SSH and HTTP sessions."""
    risks = {}
    try:
        for row in conn.execute(f"SELECT * FROM ({get_risks_query(conn)})"):
            risks[row["session_id"]] = dict(row)
        return risks
    except Exception:  # combined_risk is missing until the ML step has run once
        pass
    for table, columns in (("risk_assessments", "session_id, risk_score, risk_level, evidence"),
                           ("deception_assessments", "session_id, risk_score, risk_level, evidence")):
        if table_exists(conn, table):
            for row in conn.execute(f"SELECT {columns} FROM {table}"):
                risks[row["session_id"]] = dict(row)
    return risks


# Docker reuses lab addresses: the gateway's address may belong to a test client
# container before or after the gateway existed. An address only counts as the
# gateway's while the gateway used it (first connection - 2 min to last activity + 1 h).
GATEWAY_BEFORE_SECONDS = 120
GATEWAY_AFTER_SECONDS = 3600


def gateway_periods(conn):
    """{lab-side gateway address: (start, end)} from the gateway connection log."""
    if not table_exists(conn, "ingress_connections"):
        return {}
    periods = {}
    for ip, first, last_open, last_close in conn.execute(
        "SELECT upstream_ip, MIN(opened_at), MAX(opened_at), MAX(closed_at) FROM ingress_connections GROUP BY upstream_ip"
    ):
        start, end = _parse(first), max(filter(None, (_parse(last_open), _parse(last_close))), default=None)
        if ip and start and end:
            periods[ip] = (start - timedelta(seconds=GATEWAY_BEFORE_SECONDS), end + timedelta(seconds=GATEWAY_AFTER_SECONDS))
    return periods


def gateway_addresses(conn):
    """Lab-side addresses the ingress gateway has used (see gateway_periods for the time limits)."""
    return set(gateway_periods(conn))


def pending_attribution(session, periods):
    """True while a session's source is still the gateway's address (real client not matched yet)."""
    if session.get("gateway_ip") or session.get("source_ip") not in periods:
        return False
    seen = _parse(session.get("first_seen"))
    start, end = periods[session["source_ip"]]
    return bool(seen and start <= seen <= end)


def _sessions(conn):
    """All sessions with source IP, service, times and current session risk evidence."""
    risks = current_session_risks(conn)
    items = []
    for table, service in (("sessions", "SSH"), ("http_sessions", "HTTP")):
        if not table_exists(conn, table):
            continue
        columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        gateway = "gateway_ip" if "gateway_ip" in columns else "NULL AS gateway_ip"
        for row in conn.execute(f"SELECT session_id, source_ip, first_seen, last_seen, {gateway} FROM {table}"):
            items.append({**dict(row), "service": service, "risk": risks.get(row["session_id"])})
    return items


def failed_logins(conn):
    """{session_id: [timestamps of failed logins]} for SSH and HTTP sessions."""
    found = {}
    if table_exists(conn, "events"):
        for sid, stamp in conn.execute(
            "SELECT session_id, timestamp FROM events WHERE event_type = 'cowrie.login.failed'"
        ):
            found.setdefault(sid, []).append(stamp)
    if table_exists(conn, "deception_events"):
        for sid, stamp in conn.execute(
            "SELECT session_id, event_time FROM deception_events WHERE event_type = 'http.login.failed'"
        ):
            found.setdefault(sid, []).append(stamp)
    return found


def _burst(times):
    times = sorted(t for t in (_parse(x) for x in times) if t)
    left = 0
    for right in range(len(times)):
        while (times[right] - times[left]).total_seconds() > BURST_WINDOW_SECONDS:
            left += 1
        if right - left + 1 >= BURST_FAILURES:
            return True
    return False


def _failure_tier(family, times):
    """The single rule of a failed-login family for a list of failure times (or None)."""
    if not times:
        return None
    if family == "ssh_failed_logins":
        if _burst(times):
            return "failed_burst"
        return "failed_multiple" if len(times) >= REPEATED_FAILURES else "failed_single"
    return "http_failed_multiple" if len(times) >= REPEATED_FAILURES else "http_failed_single"


def aggregate(sessions, failures=None):
    """Return (score, level, factors) for one observed source from its sessions.

    `failures` ({session_id: [failure timestamps]}) lets the failed-login tier
    use all sessions of the source; without it, the highest tier found in the
    sessions' own evidence is used. Either way only ONE tier per family counts.
    """
    latest = max((_parse(s["last_seen"]) for s in sessions if _parse(s["last_seen"])), default=None)
    start = latest - timedelta(days=WINDOW_DAYS) if latest else None
    factors = {}
    context = []
    protocols = set()
    in_window = []
    window_sessions = []
    for session in sessions:
        seen = _parse(session["last_seen"])
        if start and seen and seen < start:
            continue
        in_window.append(session["session_id"])
        window_sessions.append(session)
        risk = session.get("risk") or {}
        try:
            evidence = json.loads(risk.get("evidence") or "[]")
        except (TypeError, ValueError):
            evidence = []
        for item in evidence if isinstance(evidence, list) else []:
            if not isinstance(item, dict) or not item.get("rule"):
                continue
            rule = item["rule"]
            lines = [f"{session['session_id'][:16]}: {line}" for line in (item.get("evidence") or [])[:3]]
            if rule in CONTEXT_RULES or int(item.get("points") or 0) <= 0:
                context.append({"rule": rule, "title": item.get("title", rule), "sessions": [session["session_id"]],
                                "evidence": lines[:2]})
                continue
            points = int(item.get("points") or 0)
            factor = factors.setdefault(rule, {
                "rule": rule, "title": item.get("title", rule), "points": 0, "sessions": [], "evidence": [],
                "protocols": [],
            })
            factor["points"] = max(factor["points"], points)
            if session["session_id"] not in factor["sessions"]:
                factor["sessions"].append(session["session_id"])
            if session["service"] not in factor["protocols"]:
                factor["protocols"].append(session["service"])
            factor["evidence"] = (factor["evidence"] + lines)[:8]
            protocols.add(session["service"])

    # Failed-login families: exactly one tier per protocol (no 5 + 15 + 25 stacking).
    for family, members in FAMILIES.items():
        service = FAMILY_PROTOCOL[family]
        found = [factors.pop(rule) for rule in members if rule in factors]
        if failures is not None:
            ids = [s["session_id"] for s in window_sessions if s["service"] == service]
            times = [t for sid in ids for t in failures.get(sid, [])]
            tier = _failure_tier(family, times)
            if not tier:
                continue
            with_failures = [sid for sid in ids if failures.get(sid)]
            factors[tier] = {
                "rule": tier, "title": TITLES.get(tier, tier), "points": weight(tier),
                "sessions": with_failures[:50], "protocols": [service],
                "evidence": [f"{len(times)} failed {service} login(s) across {len(with_failures)} session(s) "
                             f"from this source (thresholds: {REPEATED_FAILURES} repeated"
                             + (f", {BURST_FAILURES} within {BURST_WINDOW_SECONDS} s brute force)" if service == "SSH" else ")")]
                            + [line for f in found for line in f["evidence"]][:5],
            }
            protocols.add(service)
        elif found:
            best = max(found, key=lambda f: f["points"])
            best["sessions"] = sorted({sid for f in found for sid in f["sessions"]})
            factors[best["rule"]] = best

    if {"SSH", "HTTP"} <= protocols and weight("cross_protocol"):
        factors["cross_protocol"] = {
            "rule": "cross_protocol", "title": "Scored evidence on both the SSH and the HTTP honeypot",
            "points": weight("cross_protocol"), "sessions": [], "protocols": ["SSH", "HTTP"],
            "evidence": ["Same source IP; a shared address is not proof of one person."],
        }
    ordered = sorted(factors.values(), key=lambda f: (-f["points"], f["rule"]))
    raw = sum(f["points"] for f in ordered)
    score = clamp(raw)
    return score, level_for(score), {
        "factors": ordered, "context": context[:20], "raw_points": raw, "capped": raw > 100,
        "window_days": WINDOW_DAYS, "sessions_in_window": in_window[:200],
    }


# ----------------------------------------------------------- change details


def _factor_points(factors):
    """{rule: points} from a factors list or JSON text (scored factors only)."""
    if isinstance(factors, str):
        try:
            factors = json.loads(factors or "[]")
        except ValueError:
            factors = []
    if isinstance(factors, dict):
        factors = factors.get("factors") or []
    return {f["rule"]: int(f.get("points") or 0) for f in factors or []
            if isinstance(f, dict) and f.get("rule") and int(f.get("points") or 0) > 0}


def describe_change(previous_score, previous_level, previous_rules, score, level, rules, factor_details=None,
                    session_times=None):
    """Before-and-after details for one score change (pure function, used for both history tables)."""
    added = [{"rule": r, "points": p - previous_rules.get(r, 0)} for r, p in rules.items()
             if p > previous_rules.get(r, 0)]
    removed = [{"rule": r, "points": previous_rules[r] - rules.get(r, 0)} for r in previous_rules
               if previous_rules[r] > rules.get(r, 0)]
    added.sort(key=lambda x: -x["points"])
    removed.sort(key=lambda x: -x["points"])
    main = (added or removed or [None])[0]
    trigger_rule = main["rule"] if main else None
    trigger_session = trigger_time = None
    details = (factor_details or {}).get(trigger_rule) or {}
    sessions = details.get("sessions") or []
    if sessions:
        times = session_times or {}
        trigger_session = max(sessions, key=lambda sid: times.get(sid) or "")
        trigger_time = times.get(trigger_session)
    change = score - (previous_score or 0)
    if previous_score is None:
        lead = f"First assessment: {score} ({level})."
    else:
        lead = f"Score {previous_score} ({previous_level}) -> {score} ({level}), {change:+d}."
    parts = [lead]
    for item in added[:3]:
        parts.append(f"+{item['points']} {rule_reason(item['rule'])}")
    for item in removed[:3]:
        parts.append(f"-{item['points']} no longer applies: {rule_reason(item['rule'])}")
    if not added and not removed and previous_score is not None:
        parts.append("Same rules; level thresholds or the 100-point cap changed the result.")
    return {
        "previous_score": previous_score, "previous_level": previous_level, "score_change": change,
        "trigger_rule": trigger_rule, "rules_added": json.dumps(added), "rules_removed": json.dumps(removed),
        "trigger_event_type": rule_event_type(trigger_rule) if trigger_rule else None,
        "trigger_session_id": trigger_session, "trigger_event_time": trigger_time,
        "explanation": " ".join(parts)[:600],
    }


def _columns(conn, table):
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _record_history(conn, table, key_column, key, score, level, stamp, extra=None, change=None):
    """Insert a history row if score or level changed. Returns the change details or None."""
    columns_present = _columns(conn, table)
    detail_columns = "previous_score" in columns_present
    last = conn.execute(
        f"SELECT * FROM {table} WHERE {key_column} = ? ORDER BY id DESC LIMIT 1", (key,)
    ).fetchone()
    if last and (last["risk_score"], last["risk_level"]) == (score, level):
        return None
    values = {key_column: key, "risk_score": score, "risk_level": level, "assessed_at": stamp, **(extra or {})}
    details = None
    if change is not None:
        previous_rules = _factor_points(last["factors"]) if last is not None and "factors" in last.keys() else {}
        details = change(last["risk_score"] if last else None, last["risk_level"] if last else None, previous_rules)
        if detail_columns:
            values.update(details)
    values = {k: v for k, v in values.items() if k in columns_present}
    conn.execute(
        f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' for _ in values)})", list(values.values())
    )
    return details or {}


# ------------------------------------------------------------ terminal output


def _updates_file():
    log_dir = Path(os.environ.get("CYBERTRAP_LOG_DIR", ROOT / "logs"))
    return log_dir / "risk_updates.log"


def format_update(update):
    """Readable terminal block for one attacker risk change. Never contains passwords or token values."""
    previous = update.get("previous_score")
    lines = [
        "[CYBERTRAP RISK UPDATE]",
        f"  Attacker:       {update['source_ip']}",
        f"  Session:        {update.get('trigger_session_id') or '-'}",
        f"  Event:          {update.get('trigger_event_type') or '-'}",
        f"  Rule:           {update.get('trigger_rule') or '-'}"
        + (f"  ({rule_reason(update['trigger_rule'])})" if update.get("trigger_rule") else ""),
        f"  Previous score: {previous if previous is not None else 'none'}"
        + (f" ({update.get('previous_level')})" if previous is not None else ""),
        f"  New score:      {update['risk_score']} ({update['score_change']:+d})",
        f"  Risk level:     {update['risk_level']}",
    ]
    if LEVEL_ORDER.get(update["risk_level"], -1) >= LEVEL_ORDER["High"] and \
            LEVEL_ORDER.get(update["risk_level"], -1) > LEVEL_ORDER.get(update.get("previous_level"), -1):
        lines.append(f"  !!! WARNING: {update['source_ip']} reached {update['risk_level'].upper()} risk. "
                     "Investigate in the dashboard (Attackers).")
    return "\n".join(lines)


def _write_updates(updates, stamp):
    if not updates:
        return
    path = _updates_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            for update in updates:
                handle.write(f"{stamp[:19]}Z\n{format_update(update)}\n\n")
    except OSError as error:
        print(f"[WARN] Could not write {path}: {error}")


# ---------------------------------------------------------------------- run


def run(verbose=True):
    from backend.migrations import migrate

    migrate(verbose=False)
    conn = get_connection()
    stamp = _now()
    changed_attackers = changed_sessions = 0
    updates = []
    pending = 0
    try:
        with conn:
            sessions = _sessions(conn)
            gateways = gateway_periods(conn)
            session_times = {s["session_id"]: s["last_seen"] for s in sessions}
            for session in sessions:
                risk = session.get("risk") or {}
                if risk.get("risk_score") is None or not risk.get("risk_level"):
                    continue
                score, level = int(risk["risk_score"]), risk["risk_level"]
                rules = {}
                try:
                    for item in json.loads(risk.get("evidence") or "[]"):
                        if isinstance(item, dict) and item.get("rule") and int(item.get("points") or 0) > 0:
                            rules[item["rule"]] = max(rules.get(item["rule"], 0), int(item["points"]))
                except (TypeError, ValueError):
                    pass
                factor_details = {rule: {"sessions": [session["session_id"]]} for rule in rules}
                extra = {"service": session["service"], "source_ip": session["source_ip"],
                         "factors": json.dumps([{"rule": r, "points": p} for r, p in rules.items()])}
                if _record_history(
                    conn, "session_risk_history", "session_id", session["session_id"], score, level, stamp, extra,
                    change=lambda ps, pl, pr, s=score, lv=level, r=rules, fd=factor_details:
                        describe_change(ps, pl, pr, s, lv, r, fd, session_times),
                ) is not None:
                    changed_sessions += 1

            failures = failed_logins(conn)
            by_ip = {}
            for session in sessions:
                if not session["source_ip"]:
                    continue
                if pending_attribution(session, gateways):
                    pending += 1
                    continue
                by_ip.setdefault(session["source_ip"], []).append(session)
            for ip, items in by_ip.items():
                score, level, factors = aggregate(items, failures)
                first = min((s["first_seen"] for s in items if s["first_seen"]), default=None)
                last = max((s["last_seen"] for s in items if s["last_seen"]), default=None)
                conn.execute(
                    """
                    INSERT INTO attacker_risk (source_ip, risk_score, risk_level, factors, session_count,
                                               first_seen, last_seen, assessed_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(source_ip) DO UPDATE SET
                        risk_score = excluded.risk_score, risk_level = excluded.risk_level,
                        factors = excluded.factors, session_count = excluded.session_count,
                        first_seen = excluded.first_seen, last_seen = excluded.last_seen,
                        assessed_at = excluded.assessed_at
                    """,
                    (ip, score, level, json.dumps(factors), len(items), first, last, stamp),
                )
                points = {f["rule"]: f["points"] for f in factors["factors"]}
                details_by_rule = {f["rule"]: f for f in factors["factors"]}
                change = _record_history(
                    conn, "attacker_risk_history", "source_ip", ip, score, level, stamp,
                    {"factors": json.dumps([{"rule": r, "points": p} for r, p in points.items()])},
                    change=lambda ps, pl, pr, s=score, lv=level, r=points, fd=details_by_rule:
                        describe_change(ps, pl, pr, s, lv, r, fd, session_times),
                )
                if change is not None:
                    changed_attackers += 1
                    updates.append({"source_ip": ip, "risk_score": score, "risk_level": level, **change})
            # Sources whose sessions were removed (demo reset) no longer have a current score.
            current = set(by_ip)
            for (ip,) in conn.execute("SELECT source_ip FROM attacker_risk").fetchall():
                if ip not in current:
                    conn.execute("DELETE FROM attacker_risk WHERE source_ip = ?", (ip,))
    finally:
        conn.close()
    _write_updates(updates, stamp)
    if verbose:
        for update in updates[:MAX_TERMINAL_UPDATES]:
            print(format_update(update))
        if len(updates) > MAX_TERMINAL_UPDATES:
            print(f"... {len(updates) - MAX_TERMINAL_UPDATES} more risk updates in {_updates_file()}")
        print(f"[OK] Observed-attacker risk: {len(by_ip)} source IPs ({changed_attackers} changed); "
              f"session risk history: {changed_sessions} new entries"
              + (f"; {pending} session(s) waiting for gateway attribution" if pending else "") + ".")
    return {"sources": len(by_ip), "changed_attackers": changed_attackers, "changed_sessions": changed_sessions,
            "pending_attribution": pending, "updates": updates}


if __name__ == "__main__":
    run()
