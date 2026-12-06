"""
Phase 6 - Investigation chatbot (deterministic, database-driven).

Matches the question to a fixed set of read-only queries and answers only
from stored evidence. It never invents activity, never runs commands or
arbitrary SQL, and never contacts external services.

Example questions:
    Which session has the highest risk?
    What commands did this attacker execute?
    Why was this session classified as suspicious?
    Did this session access any decoy files?
    What happened first in this attack chain?
    Show the login attempts / Where did it come from? / What client was used?
    Which sessions are related to this one? (IP-based correlation, never proof of identity)
    How many attacks occurred today? / Show the latest SSH brute-force simulation
    Which IP generated the most failed logins? / Which attacker accessed a honeytoken?
    Show suspicious commands from session X / Compare session A and session B
    Which sessions have similar fingerprints? / Show HTTP reconnaissance activity
    Which events triggered ML anomaly detection? / Which lab attackers are recorded?
    Which source IP generated the most events? / Which sessions have Critical risk?
    Show the latest SSH activity / Which decoy files were accessed?
    Has any honeytoken been triggered? / What evidence contributed to this attacker's score?
"""

import re
from datetime import datetime, timezone

from backend.api.queries import SESSIONS, dashboard, investigate, rows
from backend.correlation import CORRELATION_NOTE, CORRELATION_WINDOW_HOURS

SESSION_TOKEN = re.compile(r"\b(HTTP_[0-9a-f]{32}|[0-9a-f]{12})\b", re.IGNORECASE)
REFUSE = re.compile(r"^\s*(please\s+)?(run|execute|exec|delete|drop|remove|kill|shutdown|reboot|install|wget|curl|rm)\b", re.IGNORECASE)

HELP = (
    "I answer from stored CyberTrap evidence only. Try: 'Which session has the highest risk?', "
    "'What commands did this attacker execute?', 'Why was this session classified as suspicious?', "
    "'Did this session access any decoy files?', 'What happened first in this attack chain?', "
    "'Show the login attempts', 'Where did it come from?', 'What client was used?', "
    "'Which sessions are related to this one?', 'How many attacks occurred today?', "
    "'Show the latest brute-force simulation', 'Which IP generated the most failed logins?', "
    "'Which attacker accessed a honeytoken?', 'Compare session A and session B', "
    "'Which sessions have similar fingerprints?', 'Show HTTP reconnaissance activity', "
    "'Which events triggered ML anomaly detection?', 'Which source IP generated the most events?', "
    "'Which sessions have Critical risk?', 'Show the latest SSH activity', 'Which decoy files were accessed?', "
    "'Has any honeytoken been triggered?', 'What evidence contributed to this attacker's score?'. "
    "Select a session (or include its ID) for session-specific questions."
)


def has(q, *words):
    return any(word in q for word in words)


def result(answer, evidence=None, session_id=None):
    payload = {"answer": answer, "evidence": evidence or []}
    if session_id:
        payload["session_id"] = session_id
    return payload


def known_session(conn, candidate):
    if not candidate:
        return None
    row = rows(conn, f"SELECT session_id FROM ({SESSIONS}) WHERE session_id = ?", (candidate,))
    return row[0]["session_id"] if row else None


def all_sessions_in_text(conn, question):
    """Known session IDs mentioned in the question, in order, without duplicates."""
    found = []
    for token in SESSION_TOKEN.findall(question):
        for variant in (token, token.lower(), "HTTP_" + token[5:].lower() if token.upper().startswith("HTTP_") else token):
            sid = known_session(conn, variant)
            if sid and sid not in found:
                found.append(sid)
                break
    return found


def find_session_in_text(conn, question):
    for token in SESSION_TOKEN.findall(question):
        for variant in (token, token.lower(), "HTTP_" + token[5:].lower() if token.upper().startswith("HTTP_") else token):
            sid = known_session(conn, variant)
            if sid:
                return sid
    return None


def highest_risk(conn, service=None):
    where = "WHERE risk_score IS NOT NULL" + (" AND service = ?" if service else "")
    params = (service,) if service else ()
    data = rows(conn, f"SELECT * FROM ({SESSIONS}) {where} ORDER BY risk_score DESC, last_seen DESC LIMIT 1", params)
    return data[0] if data else None


# ----------------------------------------------------------- session answers


def answer_commands(conn, sid, data):
    commands = [e for e in data["timeline"] if e.get("command")]
    if data["session"]["service"] == "HTTP":
        requests = [e for e in data["timeline"]]
        paths = [f"{e['event_type']} {((e.get('details') or {}).get('path') or '')}".strip() for e in requests]
        return result(
            f"Session {sid} is an HTTP decoy session; it has no shell commands. It made {len(requests)} recorded requests: "
            + "; ".join(paths[:12]) + ("…" if len(paths) > 12 else "."),
            requests[:20], sid,
        )
    if not commands:
        return result(f"No shell commands were recorded for session {sid}.", [], sid)
    listing = "; ".join(f"{i}. {e['command']}" for i, e in enumerate(commands, 1))
    return result(
        f"Session {sid} executed {len(commands)} recorded commands, in order: {listing}. "
        "Commands ran inside the Cowrie emulated shell, not on a real system.",
        [{"event_time": e["event_time"], "stage": e.get("stage"), "command": e["command"]} for e in commands],
        sid,
    )


def answer_why(conn, sid, data):
    risk = data.get("risk") or {}
    reasons = risk.get("reasons") or []
    if isinstance(reasons, str):
        reasons = [reasons]
    evidence = risk.get("evidence") or []
    level = risk.get("risk_level") or "Unassessed"
    score = risk.get("risk_score")
    ml = data.get("ml") or {}
    parts = [f"Session {sid} is rated {level}" + (f" ({score}/100)" if score is not None else "") + "."]
    if reasons:
        parts.append("Triggered rules: " + "; ".join(str(r) for r in reasons) + ".")
    if ml:
        parts.append(
            f"The ML model ({ml.get('data_origin') or 'synthetic'} training data) "
            + ("flagged it as an anomaly" if ml.get("is_anomaly") == 1 else "did not flag it")
            + (f" with decision score {ml['decision_score']:+.4f}." if isinstance(ml.get("decision_score"), (int, float)) else ".")
        )
    if any(isinstance(item, dict) and str(item.get("rule", "")).endswith("correlation") for item in evidence):
        parts.append(
            "Correlation rules are based on a shared source IP within "
            f"{CORRELATION_WINDOW_HOURS} hours; a shared IP is not proof of the same attacker."
        )
    parts.append("Scores are experimental investigation priorities, not proof of intent.")
    rows_out = [
        {"rule": item.get("title"), "points": item.get("points"), "evidence": "; ".join(item.get("evidence") or [])}
        for item in evidence if isinstance(item, dict)
    ]
    return result(" ".join(parts), rows_out or [{"reason": r} for r in reasons], sid)


# Stages that are not suspicious on their own; everything else (discovery,
# credential access, download, execution, persistence, evasion) is.
NEUTRAL_STAGES = {"Other command", "Other activity", "File interaction", "Command error"}


def answer_suspicious_commands(conn, sid, data):
    if data["session"]["service"] == "HTTP":
        return answer_commands(conn, sid, data)
    flagged = [e for e in data["timeline"] if e.get("command") and e.get("stage") and e.get("stage") not in NEUTRAL_STAGES]
    if not [e for e in data["timeline"] if e.get("command")]:
        return result(f"No shell commands were recorded for session {sid}.", [], sid)
    if not flagged:
        return result(f"Session {sid} has commands, but none were classified into a suspicious stage.", [], sid)
    listing = "; ".join(f"{e['command']} ({e['stage']})" for e in flagged)
    return result(
        f"Session {sid} ran {len(flagged)} commands classified as suspicious: {listing}. "
        "They were typed into Cowrie's emulated shell, not run on a real system.",
        [{"event_time": e["event_time"], "stage": e["stage"], "command": e["command"]} for e in flagged], sid,
    )


def _table(conn, name):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def db_today(conn):
    today = datetime.now(timezone.utc).date().isoformat()
    data = rows(conn, f"SELECT service, COUNT(*) AS sessions FROM ({SESSIONS}) WHERE substr(first_seen, 1, 10) = ? GROUP BY service", (today,))
    total = sum(r["sessions"] for r in data)
    latest = rows(conn, f"SELECT MAX(last_seen) AS t FROM ({SESSIONS})")[0]["t"]
    if total == 0:
        return result(
            f"No sessions started today ({today}, UTC). "
            + (f"The most recent stored activity is from {latest}." if latest else "No sessions are stored at all yet."),
            [], None,
        )
    parts = ", ".join(f"{r['sessions']} {r['service']}" for r in data)
    return result(f"{total} sessions started today ({today}, UTC): {parts}. Every honeypot session is treated as attacker activity.", data)


def db_latest_bruteforce(conn):
    data = []
    if _table(conn, "lab_attackers") and "lab_attacker_id" in {r[1] for r in conn.execute("PRAGMA table_info(sessions)")}:
        data = rows(conn, f"""
            SELECT s.session_id, s.source_ip, s.first_seen, s.risk_score, s.risk_level, a.attacker_name
            FROM ({SESSIONS}) s JOIN sessions t USING(session_id) JOIN lab_attackers a ON a.id = t.lab_attacker_id
            WHERE a.simulation_profile = 'bruteforce' ORDER BY s.first_seen DESC LIMIT 1""")
    if not data:
        data = rows(conn, f"""
            SELECT s.session_id, s.source_ip, s.first_seen, s.risk_score, s.risk_level, NULL AS attacker_name
            FROM ({SESSIONS}) s
            WHERE s.service = 'SSH' AND (SELECT COUNT(*) FROM events e WHERE e.session_id = s.session_id
                                          AND e.event_type = 'cowrie.login.failed') >= 3
            ORDER BY s.first_seen DESC LIMIT 1""")
    if not data:
        return result("No brute-force activity (3 or more failed SSH logins in one session) is stored.")
    top = data[0]
    attempts = rows(conn, "SELECT timestamp AS event_time, event_type, username FROM events WHERE session_id = ? "
                          "AND event_type IN ('cowrie.login.failed', 'cowrie.login.success') ORDER BY timestamp", (top["session_id"],))
    failed = sum(1 for a in attempts if a["event_type"] == "cowrie.login.failed")
    names = sorted({a["username"] for a in attempts if a["username"]})
    return result(
        f"The latest brute-force session is {top['session_id']} from {top['source_ip']}"
        + (f" ({top['attacker_name']})" if top.get("attacker_name") else "")
        + f", started {top['first_seen']}: {failed} failed and {len(attempts) - failed} successful logins, usernames: "
        + (", ".join(names) or "none recorded") + f". Risk: {top['risk_level'] or 'Unassessed'}"
        + (f" ({top['risk_score']}/100)." if top["risk_score"] is not None else "."),
        attempts, top["session_id"],
    )


def db_failed_by_ip(conn):
    data = rows(conn, """
        SELECT source_ip, COUNT(*) AS failed_logins, COUNT(DISTINCT session_id) AS sessions,
               COUNT(DISTINCT username) AS usernames
        FROM events WHERE event_type = 'cowrie.login.failed' GROUP BY source_ip ORDER BY failed_logins DESC LIMIT 10""")
    if not data:
        return result("No failed SSH logins are stored, so no IP can be named.")
    top = data[0]
    return result(
        f"{top['source_ip']} generated the most failed logins: {top['failed_logins']} across {top['sessions']} sessions "
        f"with {top['usernames']} different usernames. An IP address can be shared (NAT, the lab client), so this ranks addresses, not people.",
        data,
    )


def db_honeytoken_attackers(conn):
    if not _table(conn, "deception_events"):
        return result("No HTTP decoy data is stored yet.")
    attacker = ""
    join = ""
    if _table(conn, "lab_attackers") and "lab_attacker_id" in {r[1] for r in conn.execute("PRAGMA table_info(http_sessions)")}:
        join = "LEFT JOIN lab_attackers a ON a.id = h.lab_attacker_id"
        attacker = ", a.attacker_name"
    else:
        attacker = ", NULL AS attacker_name"
    data = rows(conn, f"""
        SELECT e.session_id, h.source_ip, e.event_time {attacker}
        FROM deception_events e JOIN http_sessions h USING(session_id) {join}
        WHERE e.event_type IN ('http.honeytoken.triggered', 'honeytoken.triggered') ORDER BY e.event_time DESC LIMIT 20""")
    if not data:
        return result("No honeytoken was triggered in the stored data (zero events, not missing data).")
    names = sorted({f"{r['attacker_name'] or 'unlinked session'} ({r['source_ip']})" for r in data})
    return result(
        f"{len(data)} honeytoken trigger(s) recorded, by: " + "; ".join(names)
        + ". The honeytoken is synthetic lab data; its value is never stored.",
        data, data[0]["session_id"],
    )


IP_TOKEN = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def db_top_ip_events(conn):
    from backend.api.queries import EVENTS

    data = rows(conn, f"SELECT source_ip, COUNT(*) AS events, COUNT(DISTINCT session_id) AS sessions, "
                      f"SUM(service = 'SSH') AS ssh_events, SUM(service = 'HTTP') AS http_events "
                      f"FROM ({EVENTS}) GROUP BY source_ip ORDER BY events DESC LIMIT 10")
    if not data:
        return result("No events are stored yet, so no source IP can be named.")
    top = data[0]
    return result(
        f"{top['source_ip']} generated the most events: {top['events']} ({top['ssh_events']} SSH, {top['http_events']} HTTP) "
        f"across {top['sessions']} sessions. An IP address can be shared, so this ranks addresses, not people.", data)


def db_critical_sessions(conn):
    data = rows(conn, f"SELECT session_id, service, source_ip, risk_score, risk_level, last_seen FROM ({SESSIONS}) "
                      "WHERE risk_level = 'Critical' ORDER BY risk_score DESC, last_seen DESC LIMIT 20")
    if not data:
        return result("No session currently has Critical risk (score 71-100) in the stored data.")
    return result(f"{len(data)} session(s) have Critical risk: "
                  + "; ".join(f"{d['session_id']} ({d['service']}, {d['source_ip']}, {d['risk_score']}/100)" for d in data[:8])
                  + ". Scores are explainable investigation priorities, not probabilities.", data, data[0]["session_id"])


def db_latest_ssh(conn):
    data = rows(conn, "SELECT e.session_id, COALESCE(s.source_ip, e.source_ip) AS source_ip, e.event_type, e.username, "
                      "e.command, e.timestamp AS event_time FROM events e LEFT JOIN sessions s USING(session_id) "
                      "ORDER BY e.timestamp DESC, e.id DESC LIMIT 15")
    if not data:
        return result("No SSH activity is stored yet.")
    latest = data[0]
    return result(f"The latest SSH event is {latest['event_type']} in session {latest['session_id']} from "
                  f"{latest['source_ip']} at {latest['event_time']}. The 15 most recent SSH events are listed.",
                  data, latest["session_id"])


def db_decoys_accessed(conn):
    if not _table(conn, "deception_alerts"):
        return result("No decoy alerts are stored yet.")
    data = rows(conn, "SELECT decoy_id, filename, protocol, alert_type, source_ip, session_id, first_seen, repeat_count "
                      "FROM deception_alerts WHERE alert_type IN ('decoy.accessed', 'decoy.downloaded') "
                      "ORDER BY first_seen DESC LIMIT 30")
    if not data:
        return result("No decoy file was accessed or downloaded in the stored data (zero alerts, not missing data).")
    files = sorted({f"{d['filename']} ({d['protocol']} {d['decoy_id']})" for d in data})
    return result(f"{len(data)} decoy alert(s). Files: " + ", ".join(files)
                  + ". All decoy files contain fabricated demonstration data.", data, data[0]["session_id"])


def db_honeytoken_status(conn):
    if not _table(conn, "deception_alerts"):
        return db_honeytoken_attackers(conn)
    data = rows(conn, "SELECT token_id, token_type, source_ip, session_id, request_path, first_seen, last_seen, repeat_count "
                      "FROM deception_alerts WHERE alert_type = 'honeytoken.triggered' ORDER BY first_seen DESC LIMIT 20")
    if not data:
        return result("No. The honeytoken has not been presented to the monitored endpoint in the stored data. "
                      "(Opening or downloading the file that contains it does not count as a trigger.)")
    first = data[0]
    return result(f"Yes. {len(data)} honeytoken trigger alert(s); latest: token {first['token_id']} from {first['source_ip']} "
                  f"at {first['first_seen']} on {first['request_path']} (presented {first['repeat_count']} time(s) in that alert). "
                  "The token value is never stored.", data, first["session_id"])


def db_attacker_score(conn, question, sid):
    from backend.api.intel import attacker_risk_for

    ip = None
    match = IP_TOKEN.search(question)
    if match:
        ip = match.group(1)
    elif sid:
        row = rows(conn, f"SELECT source_ip FROM ({SESSIONS}) WHERE session_id = ?", (sid,))
        ip = row[0]["source_ip"] if row else None
    elif _table(conn, "attacker_risk"):
        top = rows(conn, "SELECT source_ip FROM attacker_risk ORDER BY risk_score DESC, last_seen DESC LIMIT 1")
        ip = top[0]["source_ip"] if top else None
    risk = attacker_risk_for(conn, ip) if ip else None
    if not risk:
        return result("No observed-attacker risk assessment is stored" + (f" for {ip}." if ip else " yet."))
    factors = (risk.get("factors") or {}).get("factors") or []
    if not factors:
        return result(f"Observed source {ip} has score {risk['risk_score']}/100 ({risk['risk_level']}): no scored evidence.", [risk])
    parts = "; ".join(f"{f['title']} +{f['points']} ({len(f['sessions'])} session(s))" for f in factors)
    return result(f"Observed source {ip}: {risk['risk_score']}/100 ({risk['risk_level']}), assessed {risk['assessed_at']}. "
                  f"Contributing evidence (each type counted once): {parts}. A shared IP is not proof of one person.",
                  factors, sid)


def db_similar_fingerprints(conn):
    if not _table(conn, "device_fingerprints"):
        return result("No client fingerprints are stored yet.")
    data = rows(conn, """
        SELECT fingerprint_id, client_version, hassh, COUNT(*) AS sessions, GROUP_CONCAT(session_id, ', ') AS session_ids
        FROM device_fingerprints WHERE fingerprint_id IS NOT NULL
        GROUP BY fingerprint_id HAVING COUNT(*) > 1 ORDER BY sessions DESC LIMIT 10""")
    if not data:
        return result("No two SSH sessions share the same client fingerprint.")
    listing = "; ".join(f"{r['client_version'] or 'unknown client'}: {r['session_ids']}" for r in data)
    return result(
        f"{len(data)} client fingerprints are shared by more than one session: {listing}. "
        "Matching client software is common (same tool or library) and does not prove the same person.",
        data,
    )


def db_http_recon(conn):
    if not _table(conn, "deception_events"):
        return result("No HTTP decoy data is stored yet.")
    data = rows(conn, """
        SELECT e.session_id, h.source_ip, e.event_time, e.event_type, json_extract(e.details, '$.path') AS path
        FROM deception_events e JOIN http_sessions h USING(session_id)
        WHERE e.event_type IN ('http.robots.requested', 'http.probe.suspicious', 'http.admin.login_attempt', 'http.request.unknown')
        ORDER BY e.event_time DESC LIMIT 30""")
    if not data:
        return result("No HTTP reconnaissance (robots.txt, admin or sensitive path probes) is stored.")
    sessions = sorted({r["session_id"] for r in data})
    paths = sorted({r["path"] for r in data if r["path"]})
    return result(
        f"{len(data)} recent HTTP reconnaissance events from {len(sessions)} sessions, probing: " + ", ".join(paths[:15]) + ".",
        data, sessions[0] if len(sessions) == 1 else None,
    )


def db_ml_triggers(conn):
    if not _table(conn, "ml_results"):
        return result("No ML results are stored. The model may be missing; run ./run_pipeline.sh.")
    data = rows(conn, "SELECT session_id, decision_score, model_version, data_origin, explanation, top_features, updated_at "
                      "FROM ml_results WHERE is_anomaly = 1 ORDER BY decision_score LIMIT 10")
    scored = rows(conn, "SELECT COUNT(*) AS n FROM ml_results")[0]["n"]
    if not data:
        return result(f"The model scored {scored} sessions and flagged none as anomalous." if scored else
                      "No session has an ML result yet (model missing or no complete behaviour profiles).")
    return result(
        f"The Isolation Forest scores whole sessions, not single events. It flagged {len(data)} of {scored} scored sessions; "
        "the features furthest from the synthetic training baseline are listed per session. "
        "The model was trained on synthetic data and an anomaly is not proof of an attack.",
        data, data[0]["session_id"],
    )


def db_attackers(conn):
    if not _table(conn, "lab_attackers"):
        return result("No lab attackers are stored. Run ./scripts/simulate_attackers.sh, then the pipeline.")
    data = rows(conn, "SELECT a.id, a.attacker_name, a.simulation_profile, a.source_ip, r.name AS run_name "
                      "FROM lab_attackers a LEFT JOIN lab_runs r ON r.id = a.lab_run_id ORDER BY a.first_seen DESC LIMIT 20")
    if not data:
        return result("No lab attackers are stored yet.")
    return result(
        f"{len(data)} lab attackers (most recent first): "
        + "; ".join(f"{r['attacker_name']} ({r['simulation_profile']}, {r['source_ip'] or 'IP not reported'})" for r in data[:8])
        + ". Lab attacker IDs are simulation identities, not real people.",
        data,
    )


def db_compare(conn, first, second):
    from backend.api.intel import compare

    data = compare(conn, first, second)
    if not data:
        return result("One of the sessions was not found.")
    return result(
        f"Comparing {first} and {second}: {data['verdict']} "
        + (("Evidence: " + "; ".join(data["evidence"]) + ". ") if data["evidence"] else "")
        + f"Client fingerprints: {data['fingerprint']['level']}. IP relationship: {data['ip_relationship']['relation']}. "
        "Similar behaviour or a shared IP never proves the same person.",
        [{"check": "verdict", "value": data["verdict"]}, *[{"check": "evidence", "value": e} for e in data["evidence"]]],
        first,
    )


DECOY_TYPES = {"http.decoy.accessed", "http.honeytoken.triggered", "http.decoy.denied", "http.decoy.missing",
               "decoy.accessed", "decoy.downloaded", "honeytoken.triggered"}
FILE_TYPES = {"http.decoy.accessed", "decoy.accessed", "decoy.downloaded"}
TOKEN_TYPES = {"http.honeytoken.triggered", "honeytoken.triggered"}


def related_block(data):
    """Correlation data from the investigation (same source IP within the window)."""
    related = data.get("related") or {}
    return related.get("http_events") or [], related.get("ssh_sessions") or []


def answer_decoys(conn, sid, data):
    if data["session"]["service"] == "HTTP":
        events = [e for e in data["timeline"] if e["event_type"] in DECOY_TYPES]
        files = [(e.get("details") or {}).get("filename") for e in events if e["event_type"] in FILE_TYPES]
        tokens = sum(e["event_type"] in TOKEN_TYPES for e in events)
        if not events:
            return result(f"No decoy file access was recorded for HTTP session {sid}.", [], sid)
        text = f"Yes. HTTP session {sid} viewed or downloaded {len(files)} decoy file(s): {', '.join(f for f in files if f) or 'none'}"
        text += f", and presented the synthetic honeytoken {tokens} time(s)." if tokens else "."
        text += " All decoy files are synthetic."
        return result(text, events[:20], sid)

    ssh_alerts = [a for a in data.get("deception_alerts") or [] if a.get("protocol") == "SSH"]
    if ssh_alerts:
        files = sorted({f"{a['filename']} ({a['decoy_id']})" for a in ssh_alerts})
        return result(f"Yes. SSH session {sid} accessed SSH decoy file(s) in the Cowrie fake filesystem: {', '.join(files)}. "
                      "The files are fabricated; nothing on the real host was touched.", ssh_alerts, sid)

    # SSH sessions cannot download HTTP documents themselves. Report decoy
    # activity from the same source IP only as a possible correlation.
    http_events, _ = related_block(data)
    events = [e for e in http_events if e["event_type"] in FILE_TYPES | TOKEN_TYPES]
    ip = data["session"]["source_ip"]
    if not events:
        return result(
            f"SSH session {sid} did not access decoy files directly, and no HTTP decoy downloads were recorded "
            f"from its source IP ({ip}) within {CORRELATION_WINDOW_HOURS} hours of the session.",
            [], sid,
        )
    files = [(e.get("details") or {}).get("filename") for e in events if e["event_type"] in FILE_TYPES]
    tokens = sum(e["event_type"] in TOKEN_TYPES for e in events)
    http_sessions = sorted({e["session_id"] for e in events})
    text = (
        f"SSH session {sid} did not access decoy files directly. Possible correlation: HTTP session(s) "
        f"{', '.join(http_sessions)} from the same source IP ({ip}), active within {CORRELATION_WINDOW_HOURS} hours, "
        f"downloaded {len(files)} decoy file(s): {', '.join(f for f in files if f) or 'none'}"
    )
    text += f" and submitted the synthetic honeytoken {tokens} time(s)." if tokens else "."
    text += " A shared IP address is not proof of the same attacker. All decoy files are synthetic."
    return result(text, events[:20], sid)


def answer_related(conn, sid, data):
    http_events, ssh_sessions = related_block(data)
    ip = data["session"]["source_ip"]
    if data["session"]["service"] == "HTTP":
        if not ssh_sessions:
            return result(
                f"No SSH sessions were recorded from {ip} within {CORRELATION_WINDOW_HOURS} hours of HTTP session {sid}.",
                [], sid,
            )
        listing = ", ".join(f"{s['session_id']} ({s.get('risk_level') or 'Unassessed'})" for s in ssh_sessions)
        return result(
            f"Possible correlation for HTTP session {sid}: SSH session(s) {listing} share its source IP ({ip}). "
            + CORRELATION_NOTE,
            ssh_sessions, sid,
        )
    if not http_events:
        return result(
            f"No HTTP decoy activity was recorded from {ip} within {CORRELATION_WINDOW_HOURS} hours of SSH session {sid}.",
            [], sid,
        )
    http_sessions = sorted({e["session_id"] for e in http_events})
    return result(
        f"Possible correlation for SSH session {sid}: {len(http_events)} HTTP decoy event(s) from HTTP session(s) "
        f"{', '.join(http_sessions)} share its source IP ({ip}). " + CORRELATION_NOTE,
        http_events[:20], sid,
    )


def answer_first(conn, sid, data):
    timeline = data["timeline"]
    if not timeline:
        return result(f"No timeline events are stored for session {sid}.", [], sid)
    first = timeline[:3]
    described = "; then ".join(
        f"{e.get('description') or e['event_type']} at {e['event_time']}" for e in first
    )
    return result(f"The first recorded actions of session {sid} were: {described}.", first, sid)


def answer_timeline(conn, sid, data):
    timeline = data["timeline"]
    chain = data.get("chain") or {}
    stages = chain.get("stages") or []
    summary = chain.get("summary") or f"{len(timeline)} events are recorded."
    text = f"{summary}"
    if stages and "->" not in summary:
        text += " Stage order: " + " → ".join(stages) + "."
    return result(text, timeline[:30], sid)


def answer_logins(conn, sid, data):
    attempts = [e for e in data["timeline"] if (e.get("event_type") or "").startswith("cowrie.login")]
    if not attempts:
        return result(f"No SSH login attempts are recorded for session {sid}.", [], sid)
    failed = sum(e["event_type"] == "cowrie.login.failed" for e in attempts)
    ok = len(attempts) - failed
    users = sorted({e.get("username") for e in attempts if e.get("username")})
    return result(
        f"Session {sid} made {len(attempts)} login attempts: {failed} failed and {ok} accepted by the decoy. "
        f"Usernames: {', '.join(users) or 'none recorded'}. Passwords are never stored.",
        [{"event_time": e["event_time"], "event_type": e["event_type"], "username": e.get("username")} for e in attempts],
        sid,
    )


def answer_location(conn, sid, data):
    geo = data.get("geolocation")
    ip = data["session"]["source_ip"]
    if not geo:
        return result(f"Session {sid} came from {ip or 'an unknown IP'}. No geolocation is stored (HTTP sessions are not geolocated).", [data["session"]], sid)
    if geo.get("geo_status") != "Estimated":
        return result(
            f"Session {sid} came from {ip} ({geo.get('ip_type')}). It has no public geography ({geo.get('geo_status')}), "
            "which is expected for the isolated lab network.",
            [geo], sid,
        )
    place = ", ".join(filter(None, [geo.get("city"), geo.get("region"), geo.get("country")]))
    return result(
        f"Session {sid} came from {ip}, estimated at {place} (±{geo.get('accuracy_radius')} km), "
        f"network AS{geo.get('asn')} {geo.get('organization') or ''}. This is approximate network geography, not a device location.",
        [geo], sid,
    )


def answer_device(conn, sid, data):
    device = data.get("device")
    if not device:
        return result(f"No client fingerprint is stored for session {sid}.", [], sid)
    if "user_agent" in device and "fingerprint_id" not in device:
        return result(f"HTTP session {sid} used the user agent: {device.get('user_agent') or 'not recorded'}.", [device], sid)
    return result(
        f"Session {sid} used {device.get('client_family')} ({device.get('client_version') or 'no banner'}), "
        f"HASSH {device.get('hassh') or 'unavailable'}, fingerprint {device.get('fingerprint_id') or 'unavailable'}. "
        "A fingerprint describes client software, not a person or physical device.",
        [device], sid,
    )


def answer_ml(conn, sid, data):
    ml = data.get("ml")
    if not ml:
        return result(f"No ML result is stored for session {sid} (ML applies to SSH sessions).", [], sid)
    return result(
        f"The Isolation Forest ({ml.get('data_origin') or 'synthetic'} training data) "
        + ("flagged" if ml.get("is_anomaly") == 1 else "did not flag")
        + f" session {sid}. {ml.get('explanation') or ''} An anomaly is not proof of an attack.",
        [ml], sid,
    )


def answer_similar(conn, sid, data):
    pairs = rows(
        conn,
        """
        SELECT * FROM session_similarities
        WHERE (session_a = ? OR session_b = ?) AND similarity_score IS NOT NULL
        ORDER BY similarity_score DESC LIMIT 10
        """,
        (sid, sid),
    )
    if not pairs:
        return result(f"No stored similarity comparisons include session {sid}.", [], sid)
    best = pairs[0]
    other = best["session_b"] if best["session_a"] == sid else best["session_a"]
    return result(
        f"Session {sid} is most similar to {other} ({best['similarity_score']}%, {best['similarity_level']}). "
        "Similarity is not proof of a shared identity.",
        pairs, sid,
    )


def answer_summary(conn, sid, data):
    risk = data.get("risk") or {}
    summary = (data.get("chain") or {}).get("summary") or f"{len(data['timeline'])} events are recorded."
    reasons = risk.get("reasons") or []
    if isinstance(reasons, str):
        reasons = [reasons]
    return result(
        f"{summary} Risk: {risk.get('risk_level') or 'Unassessed'}"
        + (f" ({risk.get('risk_score')}/100)" if risk.get("risk_score") is not None else "")
        + (". " + " ".join(map(str, reasons)) if reasons else "."),
        [data["session"]], sid,
    )


SESSION_INTENTS = [
    (("suspicious command", "malicious command", "dangerous command"), answer_suspicious_commands),
    (("command", "execute", "executed", "typed", "ran "), answer_commands),
    (("why", "suspicious", "reason", "classified", "explain", "evidence"), answer_why),
    (("decoy", "document", "file", "honeytoken", "token"), answer_decoys),
    (("first", "begin", "start"), answer_first),
    (("login", "password", "username", "brute", "authenticat"), answer_logins),
    (("where", "country", "location", "geo", "come from", "came from"), answer_location),
    (("device", "client", "fingerprint", "hassh", "software"), answer_device),
    (("anomal", "machine learning", " ml", "model"), answer_ml),
    (("related", "correlat", "same attacker", "same ip", "same source", "linked", "connected"), answer_related),
    (("similar",), answer_similar),
    (("timeline", "happen", "sequence", "order", "chain", "stage"), answer_timeline),
]

# Intents that make sense for "this attacker" even when no session is selected.
DEFAULTABLE = {answer_commands, answer_why, answer_first, answer_logins, answer_timeline, answer_device, answer_location}


# --------------------------------------------------------------------- entry


def answer(conn, question, session_id=None):
    q = " " + question.casefold().strip() + " "

    if REFUSE.match(question):
        return result("I only answer questions about stored evidence. I cannot run commands or change anything.")

    mentioned = all_sessions_in_text(conn, question)
    if len(mentioned) >= 2 and has(q, "compare", "versus", " vs ", "difference", "differ", "similar to"):
        return db_compare(conn, mentioned[0], mentioned[1])

    sid = find_session_in_text(conn, question) or known_session(conn, session_id)
    if session_id and not sid:
        return result("Session not found.")

    # Database-wide questions with specific wording (checked before session intents).
    if has(q, " today", "this day"):
        return db_today(conn)
    if has(q, "brute") and has(q, "latest", "last ", "recent", "show"):
        return db_latest_bruteforce(conn)
    if has(q, "failed login", "failed logins", "login failures") and has(q, "which ip", "what ip", "most", "top"):
        return db_failed_by_ip(conn)
    if has(q, "honeytoken") and has(q, "which attacker", "who ", "which session", "which sessions", "accessed a honeytoken"):
        return db_honeytoken_attackers(conn)
    if has(q, "similar fingerprint", "same fingerprint", "shared fingerprint", "fingerprints match"):
        return db_similar_fingerprints(conn)
    if has(q, "http recon", "http reconnaissance", "web recon", "http probe", "http scan"):
        return db_http_recon(conn)
    if has(q, "anomal", " ml", "machine learning") and has(q, "which event", "what event", "triggered", "trigger"):
        return db_ml_triggers(conn)
    if has(q, "most events", "most activity") and has(q, "ip", "source", "address"):
        return db_top_ip_events(conn)
    if has(q, "critical") and has(q, "session"):
        return db_critical_sessions(conn)
    if has(q, "latest ssh", "recent ssh", "last ssh"):
        return db_latest_ssh(conn)
    if has(q, "decoy") and has(q, "which", "what", "list", "accessed", "downloaded") and not sid:
        return db_decoys_accessed(conn)
    if has(q, "honeytoken") and has(q, "has any", "any honeytoken", "been triggered", "was triggered", "triggered?"):
        return db_honeytoken_status(conn)
    if has(q, "attacker") and has(q, "score", "evidence", "contribut"):
        return db_attacker_score(conn, question, sid)
    if has(q, "lab attacker", "attackers", "simulated attacker") and not sid:
        return db_attackers(conn)

    if has(q, "highest risk", "most dangerous", "riskiest", "top risk", "most suspicious", "worst"):
        top = highest_risk(conn)
        if not top:
            return result("No assessed sessions are stored yet.")
        data = investigate(conn, top["session_id"])
        why = answer_why(conn, top["session_id"], data) if data else None
        return result(
            f"The highest-risk session is {top['session_id']} ({top['service']} from {top['source_ip']}), "
            f"rated {top['risk_level']} at {top['risk_score']}/100. " + (why["answer"] if why else ""),
            [top] + (why["evidence"] if why else []),
            top["session_id"],
        )

    for words, handler in SESSION_INTENTS:
        if not has(q, *words):
            continue
        if sid:
            data = investigate(conn, sid)
            if not data:
                return result("Session not found.")
            return handler(conn, sid, data)
        if handler in DEFAULTABLE:
            top = highest_risk(conn, "SSH") or highest_risk(conn)
            if top:
                data = investigate(conn, top["session_id"])
                if data:
                    response = handler(conn, top["session_id"], data)
                    response["answer"] = (
                        f"No session was selected, so this uses the highest-risk session {top['session_id']}. "
                        + response["answer"]
                    )
                    return response
        break  # fall through to the database-wide answers below

    if has(q, "honeytoken", "decoy"):
        data = rows(
            conn,
            "SELECT session_id, event_type, event_time, details FROM deception_events "
            "WHERE event_type IN (?, ?, ?, ?, ?) ORDER BY event_time DESC LIMIT 10",
            ("http.honeytoken.triggered", "http.decoy.accessed", "honeytoken.triggered", "decoy.accessed", "decoy.downloaded"),
        )
        return result(f"Found {len(data)} recent decoy download or honeytoken events (up to 10).", data)

    if has(q, "anomal", "machine learning"):
        data = rows(conn, "SELECT * FROM ml_results WHERE is_anomaly = 1 ORDER BY decision_score LIMIT 10")
        return result(f"Found {len(data)} model-flagged sessions (up to 10). An anomaly is not proof of an attack.", data)

    if has(q, "similar"):
        data = rows(conn, "SELECT * FROM session_similarities WHERE similarity_score IS NOT NULL ORDER BY similarity_score DESC LIMIT 10")
        return result(f"Found {len(data)} top behavioural comparisons. Similarity is not proof of shared identity.", data)

    if has(q, "risk", "critical", "dangerous"):
        data = rows(conn, f"SELECT * FROM ({SESSIONS}) WHERE risk_level IN ('High', 'Critical') ORDER BY risk_score DESC, session_id LIMIT 10")
        return result(f"Found {len(data)} high or critical risk sessions (up to 10). Scores are experimental.", data)

    if has(q, "summary", "overview", "total", "how many", "statistic"):
        stats = dashboard(conn)["stats"]
        return result(
            f"The database contains {stats['total_sessions']} sessions and {stats['total_events']} events; "
            f"{stats['high_risk_sessions']} sessions have high or critical scores, {stats['anomalies']} were flagged by ML "
            f"and {stats['honeytoken_triggers']} honeytoken triggers were recorded.",
            [stats],
        )

    if sid:
        data = investigate(conn, sid)
        if data:
            return answer_summary(conn, sid, data)

    return result(HELP)
