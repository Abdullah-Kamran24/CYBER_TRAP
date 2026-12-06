"""
Lab attackers, ingress source-IP resolution, new API endpoints and the live
stream, on the fixture logs in a temporary database.

Run from the project root (geoip2 from requirements.txt must be installed):
    python3 -m unittest tests.test_lab_api -v
"""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"

STEPS = [
    "backend.intelligence.setup_intelligence",
    "backend.migrations",
    "backend.collectors.collector",
    "backend.deception.deception_engine",
    "backend.collectors.lab_manifest",
    "backend.intelligence.intelligence_engine",
    "backend.intelligence.attack_chain",
    "backend.intelligence.behavior_engine",
    "backend.detection.rule_engine",
    "backend.detection.ml_detector",
]

NORMAL, SUSPICIOUS, VARIANT, BRUTE = "a1b2c3d4e5f6", "b2c3d4e5f6a1", "c3d4e5f6a1b2", "d4e5f6a1b2c3"
HTTP_ATTACK = "HTTP_0123456789abcdef0123456789abcdef"
LAPTOP = "192.168.1.20"

MANIFEST = [
    {"type": "run", "run_id": "RUN_T1", "name": "Fixture run", "scenario": "all", "status": "running",
     "started_at": "2026-11-29T09:59:50+00:00"},
    {"type": "attacker", "run_id": "RUN_T1", "attacker_id": "RUN_T1-A", "attacker_name": "Attacker A",
     "attacker_type": "Normal SSH user (baseline)", "profile": "normal", "source_ip": "172.20.0.5",
     "client_fingerprint": "SSH-2.0-OpenSSH_9.6p1", "first_seen": "2026-11-29T09:59:58+00:00",
     "last_seen": "2026-11-29T10:00:10+00:00", "metadata": {"category": "baseline"}},
    {"type": "attacker", "run_id": "RUN_T1", "attacker_id": "RUN_T1-B", "attacker_name": "Attacker B",
     "profile": "reconnaissance", "source_ip": "172.20.0.6",
     "first_seen": "2026-11-29T10:01:55+00:00", "last_seen": "2026-11-29T10:03:30+00:00"},
    {"type": "run", "run_id": "RUN_T1", "status": "completed", "ended_at": "2026-11-29T10:03:40+00:00"},
    {"type": "attacker", "run_id": "RUN_R", "attacker_id": "RUN_R-REMOTE", "attacker_name": "Laptop 2",
     "attacker_type": "Approved remote demo client", "profile": "manual", "source_ip": LAPTOP,
     "first_seen": "2026-11-29T10:05:00+00:00"},
    "not json at all",
    {"type": "attacker", "run_id": "bad id with spaces", "attacker_id": "X"},
]

# Gateway log: Brute-force session d4e5... (Cowrie saw 172.20.0.7:40000) came from the laptop.
INGRESS = [
    {"event": "open", "conn_key": "c1", "service": "SSH", "client_ip": LAPTOP, "client_port": 51000,
     "upstream_ip": "172.20.0.7", "upstream_port": 40000, "timestamp": "2026-11-29T10:05:59.900000+00:00"},
    {"event": "close", "conn_key": "c1", "bytes_in": 900, "bytes_out": 1500, "timestamp": "2026-11-29T10:06:07+00:00"},
    {"event": "rejected", "service": "SSH", "client_ip": "192.168.1.99", "reason": "not in ALLOWED_CLIENTS",
     "timestamp": "2026-11-29T10:06:30+00:00"},
    {"event": "open", "conn_key": "c2", "service": "SSH", "client_ip": "not-an-ip", "client_port": 1,
     "upstream_ip": "172.20.0.7", "upstream_port": 40001, "timestamp": "2026-11-29T10:06:00+00:00"},
]


class FixtureDatabase(unittest.TestCase):
    """Builds the fixture database once per test class (no tests of its own)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.logs = base / "logs"
        cls.logs.mkdir()
        shutil.copy(FIXTURES / "cowrie_sample.json", cls.logs / "cowrie.json")
        shutil.copy(FIXTURES / "http_sample.json", cls.logs / "http_events.json")
        (cls.logs / "lab_manifest.jsonl").write_text(
            "\n".join(x if isinstance(x, str) else json.dumps(x) for x in MANIFEST) + "\n")
        (cls.logs / "ingress_connections.json").write_text("\n".join(json.dumps(x) for x in INGRESS) + "\n")
        (cls.logs / "lab_status.json").write_text(json.dumps({
            "checked_at": "2026-11-29T10:10:00Z", "network": {"name": "cybertrap_lab", "exists": True, "internal": True},
            "containers": [{"name": "cybertrap_cowrie", "exists": True, "running": True, "lab_ip": "172.20.0.2", "isolated": True},
                           {"name": "cybertrap_http", "exists": True, "running": True, "lab_ip": "172.20.0.3", "isolated": True}],
            "remote_access": True, "isolated": True}))
        cls.db = base / "cybertrap.db"
        cls.env = {**os.environ, "CYBERTRAP_DB": str(cls.db), "CYBERTRAP_LOG_DIR": str(cls.logs)}
        for step in STEPS:
            cls.run_step(step)
        cls.patch = mock.patch.dict(os.environ, {"CYBERTRAP_LOG_DIR": str(cls.logs)})
        cls.patch.start()
        from backend.api import intel
        cls.intel_log_dir = intel.LOG_DIR
        intel.LOG_DIR = cls.logs

    @classmethod
    def tearDownClass(cls):
        from backend.api import intel
        intel.LOG_DIR = cls.intel_log_dir
        cls.patch.stop()
        cls.tmp.cleanup()

    @classmethod
    def run_step(cls, step, *args):
        result = subprocess.run([sys.executable, "-m", step, *args], cwd=ROOT, env=cls.env, capture_output=True, text=True)
        if result.returncode != 0:
            raise AssertionError(f"{step} failed:\n{result.stdout}\n{result.stderr}")
        return result.stdout

    def query(self, sql, params=()):
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in conn.execute(sql, params)]
        finally:
            conn.close()

    def client(self):
        from backend.app import create_app
        return create_app(self.db, require_auth=False).test_client()

    def get(self, url, status=200):
        response = self.client().get(url)
        self.assertEqual(response.status_code, status, response.get_data(as_text=True)[:300])
        return response.get_json()


class LabApiTests(FixtureDatabase):

    # ---------------------------------------------------------- migrations

    def test_migrations_recorded_and_idempotent(self):
        versions = [r["version"] for r in self.query("SELECT version FROM schema_migrations ORDER BY version")]
        self.assertEqual(versions, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
        before = self.query("SELECT COUNT(*) AS n FROM events")[0]["n"]
        self.run_step("backend.migrations")
        self.assertEqual(self.query("SELECT COUNT(*) AS n FROM events")[0]["n"], before)
        self.assertEqual(len(self.query("SELECT * FROM schema_migrations")), 10)

    # ---------------------------------------------------------- manifest + ingress

    def test_manifest_imported_and_invalid_lines_skipped(self):
        runs = {r["id"]: r for r in self.query("SELECT * FROM lab_runs")}
        self.assertEqual(runs["RUN_T1"]["status"], "completed")
        self.assertEqual(runs["RUN_T1"]["ended_at"], "2026-11-29T10:03:40+00:00")
        self.assertIn("RUN_R", runs)  # placeholder run for an attacker line without run line
        ids = {r["id"] for r in self.query("SELECT id FROM lab_attackers")}
        self.assertEqual(ids, {"RUN_T1-A", "RUN_T1-B", "RUN_R-REMOTE"})

    def test_sessions_linked_by_ip_and_time_window(self):
        links = {r["session_id"]: r["lab_attacker_id"] for r in self.query("SELECT session_id, lab_attacker_id FROM sessions")}
        self.assertEqual(links[NORMAL], "RUN_T1-A")
        self.assertEqual(links[SUSPICIOUS], "RUN_T1-B")
        self.assertIsNone(links[VARIANT], "same IP but outside Attacker B's window must stay unlinked")
        self.assertEqual(links[BRUTE], "RUN_R-REMOTE")
        http = {r["session_id"]: r["lab_attacker_id"] for r in self.query("SELECT session_id, lab_attacker_id FROM http_sessions")}
        self.assertEqual(http[HTTP_ATTACK], "RUN_T1-B")

    def test_ingress_restores_real_client_ip(self):
        row = self.query("SELECT source_ip, gateway_ip FROM sessions WHERE session_id = ?", (BRUTE,))[0]
        self.assertEqual(row, {"source_ip": LAPTOP, "gateway_ip": "172.20.0.7"})
        events = {r["source_ip"] for r in self.query("SELECT source_ip FROM events WHERE session_id = ?", (BRUTE,))}
        self.assertEqual(events, {LAPTOP})
        self.assertEqual(len(self.query("SELECT * FROM ingress_connections")), 1, "rejected/invalid lines are not stored")
        # Re-running the collector must not put the gateway address back.
        self.run_step("backend.collectors.collector", "--full")
        self.assertEqual(self.query("SELECT source_ip FROM sessions WHERE session_id = ?", (BRUTE,))[0]["source_ip"], LAPTOP)

    def test_ambiguous_attackers_do_not_link(self):
        from backend.collectors.lab_manifest import link_sessions
        conn = sqlite3.connect(":memory:")
        conn.executescript("""
            CREATE TABLE lab_attackers (id TEXT PRIMARY KEY, source_ip TEXT, first_seen TEXT, last_seen TEXT);
            CREATE TABLE sessions (session_id TEXT, source_ip TEXT, first_seen TEXT, lab_attacker_id TEXT);
            INSERT INTO lab_attackers VALUES ('X', '10.0.0.1', '2026-01-01T00:00:00+00:00', '2026-01-01T01:00:00+00:00'),
                                             ('Y', '10.0.0.1', '2026-01-01T00:30:00+00:00', '2026-01-01T02:00:00+00:00');
            INSERT INTO sessions VALUES ('s1', '10.0.0.1', '2026-01-01T00:45:00+00:00', NULL),
                                        ('s2', '10.0.0.1', '2026-01-01T01:30:00+00:00', NULL);
        """)
        result = link_sessions(conn)
        self.assertEqual(result, {"linked": 1, "ambiguous": 1})
        self.assertEqual(dict(conn.execute("SELECT session_id, lab_attacker_id FROM sessions").fetchall()), {"s1": None, "s2": "Y"})

    # ---------------------------------------------------------- endpoints

    def test_attackers_endpoint(self):
        data = self.get("/api/attackers")
        by_id = {a["id"]: a for a in data["items"]}
        self.assertEqual(by_id["RUN_T1-B"]["session_count"], 3)  # 1 SSH + 2 HTTP
        self.assertEqual(by_id["RUN_T1-B"]["http_sessions"], 2)
        self.assertEqual(by_id["RUN_T1-B"]["highest_risk_level"], "Critical")
        self.assertIn(f"ip:172.20.0.6", by_id)  # the unlinked variant session, grouped by IP
        self.assertEqual(by_id["ip:172.20.0.6"]["kind"], "source_ip_group")
        self.assertIn("not real people", data["note"])
        detail = self.get("/api/attackers/RUN_T1-B")
        self.assertEqual({s["session_id"] for s in detail["sessions"]},
                         {SUSPICIOUS, HTTP_ATTACK, "HTTP_fedcba9876543210fedcba9876543210"})
        self.assertTrue(detail["commands"])
        self.get("/api/attackers/ip:172.20.0.6")
        self.get("/api/attackers/does-not-exist", 404)
        self.get("/api/attackers/" + "x" * 200, 400)
        self.assertEqual(self.get("/api/attackers?kind=lab_attacker")["total"], 3)

    def test_sessions_filters_and_validation(self):
        data = self.get("/api/sessions?attacker=RUN_T1-A")
        self.assertEqual([s["session_id"] for s in data["items"]], [NORMAL])
        self.assertEqual(data["items"][0]["attacker_name"], "Attacker A")
        self.assertGreater(data["items"][0]["event_count"], 0)
        self.assertEqual(self.get("/api/sessions?q=192.168.1")["total"], 1)
        self.assertEqual(self.get("/api/sessions?q=%25")["total"], 0, "LIKE wildcards are escaped")
        self.get("/api/sessions?risk_level=Severe", 400)
        self.get("/api/sessions?service=FTP", 400)

    def test_session_events_and_related(self):
        events = self.get(f"/api/sessions/{SUSPICIOUS}/events?limit=5")
        self.assertEqual(len(events["items"]), 5)
        self.assertGreater(events["total"], 5)
        self.get("/api/sessions/nope/events", 404)
        related = self.get(f"/api/sessions/{SUSPICIOUS}/related")
        self.assertIn(VARIANT, [s["session_id"] for s in related["similar_sessions"]])
        self.assertIn(VARIANT, [s["session_id"] for s in related["same_fingerprint"]])
        self.assertEqual({s["session_id"] for s in related["same_lab_attacker"]},
                         {HTTP_ATTACK, "HTTP_fedcba9876543210fedcba9876543210"})
        self.assertIn("not proof", related["note"])

    def test_compare_two_attacks(self):
        data = self.get(f"/api/compare?a={SUSPICIOUS}&b={VARIANT}")
        self.assertEqual(data["verdict"], "Potentially related activity — supporting evidence available.")
        self.assertEqual(data["fingerprint"]["level"], "Exact fingerprint match")
        self.assertIsNotNone(data["behaviour"]["similarity_score"])
        self.assertIn("cat /etc/passwd", data["commands"]["overlap"])
        self.assertEqual(data["ip_relationship"]["relation"], "Same source IP")
        self.assertIn("not proof", data["note"])
        weak = self.get(f"/api/compare?a={NORMAL}&b={HTTP_ATTACK}")
        self.assertNotIn("Potentially related", weak["verdict"])
        self.get(f"/api/compare?a={NORMAL}&b={NORMAL}", 400)
        self.get(f"/api/compare?a={NORMAL}", 400)

    def test_investigation_has_attacker_and_http_chain(self):
        ssh = self.get(f"/api/sessions/{NORMAL}")
        self.assertEqual(ssh["lab_attacker"]["attacker_name"], "Attacker A")
        http = self.get(f"/api/sessions/{HTTP_ATTACK}")
        chain = http["http_chain"]
        stages = [step["stage"] for step in chain["steps"]]
        self.assertEqual(stages[0], "HTTP connection")
        self.assertIn("Decoy file accessed", stages)
        self.assertEqual(stages[-1], "Risk assessment updated")
        times = [step["event_time"] for step in chain["steps"][:-1]]
        self.assertEqual(times, sorted(times))
        listing = self.get("/api/attack-chains/http")
        self.assertEqual(listing["total"], 2)

    def test_topology_uses_stored_records(self):
        data = self.get("/api/topology")
        nodes = {n["id"]: n for n in data["nodes"]}
        self.assertEqual(nodes["cowrie"]["ip"], "172.20.0.2")
        self.assertEqual(nodes["cowrie"]["status"], "running")
        self.assertIn("gateway", nodes, "sessions that came through the ingress gateway show the gateway node")
        self.assertEqual(nodes["RUN_R-REMOTE"]["ip"], LAPTOP)
        self.assertTrue(nodes["RUN_R-REMOTE"]["via_gateway"])
        attack = [e for e in data["edges"] if e["kind"] == "attack" and e["source"] == "RUN_T1-B"]
        self.assertEqual({e["target"] for e in attack}, {"cowrie", "http"})
        events = self.get(f"/api/topology/events?session_id={SUSPICIOUS}")
        times = [e["event_time"] for e in events["items"]]
        self.assertEqual(times, sorted(times))
        self.assertTrue(all(e["target"] == "cowrie" for e in events["items"]))
        self.get("/api/topology?since=yesterday", 400)

    def test_map_summary_uses_explicit_categories(self):
        data = self.get("/api/map/summary")
        self.assertEqual(data["public_ips"], 0)
        self.assertEqual(data["public_with_coordinates"], 0)
        self.assertEqual(data["non_public_ips"], data["unique_ips"])
        self.assertEqual(self.get("/api/map")["total"], 0, "private lab and LAN addresses are never mapped")
        self.get("/api/map?risk_level=Bad", 400)

    def test_ml_status_overview_fingerprints_reports(self):
        status = self.get("/api/ml/status")
        self.assertIn(status["status"], ("ready", "model present, no sessions scored yet", "model missing"))
        self.assertTrue(any("synthetic" in item for item in status["limitations"]))
        overview = self.get("/api/overview")
        for key in ("critical_sessions", "active_connections", "successful_logins", "lab_attackers"):
            self.assertIn(key, overview["stats"])
        self.assertTrue(overview["categories"])
        self.assertTrue(overview["activity"])
        self.assertEqual(overview["lab"]["lab"]["network"]["internal"], True)
        fps = self.get("/api/fingerprints")
        self.assertTrue(any(f["session_count"] >= 2 for f in fps["ssh"]))
        self.assertIn("never identifies", fps["note"])
        reports = self.get("/api/reports")
        self.assertEqual({r["type"] for r in reports["items"]}, {"sessions", "events", "risks", "attackers", "deception", "ml"})
        response = self.client().get("/api/reports/export?type=events&format=csv")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_data(as_text=True).startswith("session_id,"))
        response = self.client().get("/api/reports/export?type=attackers&format=json")
        self.assertEqual(json.loads(response.get_data(as_text=True))["type"], "attackers")
        self.get("/api/reports/export?type=passwords&format=csv", 400)

    def test_csv_formula_injection_guard(self):
        from backend.api.intel import to_csv
        text = to_csv([{"command": "=cmd|' /C calc'!A0", "other": "+1", "safe": "ls -la"}])
        self.assertIn("'=cmd", text)
        self.assertIn("'+1", text)
        self.assertIn("ls -la", text)

    def test_cross_origin_post_refused_and_rate_limit(self):
        client = self.client()
        refused = client.post("/api/chatbot", json={"question": "How many sessions?"}, headers={"Origin": "http://evil.example"})
        self.assertEqual(refused.status_code, 403)
        allowed = client.post("/api/chatbot", json={"question": "How many sessions?"}, headers={"Origin": "http://localhost:5173"})
        self.assertEqual(allowed.status_code, 200)
        self.assertNotIn("Access-Control-Allow-Origin", allowed.headers)
        codes = [client.post("/api/chatbot", json={"question": "hi"}).status_code for _ in range(35)]
        self.assertIn(429, codes)

    # ---------------------------------------------------------- live stream

    def test_stream_detects_new_events_and_changes(self):
        from backend.api.queries import connect
        from backend.streaming import event_stream as es

        copy = Path(self.tmp.name) / "stream.db"
        shutil.copy(self.db, copy)
        with connect(copy) as conn:
            cursor = es.current_cursor(conn)
            snapshot = es.state_snapshot(conn)
        writable = sqlite3.connect(copy)
        writable.execute(
            "INSERT INTO events (event_key, session_id, source_ip, event_type, command, timestamp) "
            "VALUES ('new-key', ?, '172.20.0.5', 'cowrie.command.input', 'whoami', '2026-11-29T11:00:00+00:00')",
            (NORMAL,),
        )
        writable.execute("UPDATE combined_risk SET risk_score = 99, risk_level = 'Critical' WHERE session_id = ?", (NORMAL,))
        writable.commit()
        writable.close()
        conn = connect(copy)
        try:
            events, new_cursor = es.new_events(conn, cursor)
            changes = es.state_changes(snapshot, es.state_snapshot(conn))
        finally:
            conn.close()
        self.assertEqual([(e["kind"], e["command"]) for e in events], [("ssh.command", "whoami")])
        self.assertGreater(new_cursor[0], cursor[0])
        risk = [c for c in changes if c["kind"] == "risk.updated"]
        self.assertEqual(len(risk), 1)
        self.assertEqual(risk[0]["risk_score"], 99)
        self.assertFalse([c for c in changes if c["kind"] == "ml.updated"], "no ML message without a new ML row")
        self.assertEqual(es.parse_cursor("12:34"), (12, 34, None))  # older two-part cursor still accepted
        self.assertEqual(es.parse_cursor("12:34:5"), (12, 34, 5))
        self.assertIsNone(es.parse_cursor("x:1"))
        self.assertIsNone(es.parse_cursor("1:2:3:4"))

    def test_stream_endpoint_resumes_from_last_event_id(self):
        from backend.streaming import event_stream as es

        with mock.patch.object(es, "MAX_SECONDS", 0.2), mock.patch.object(es, "POLL_SECONDS", 0.05):
            response = self.client().get("/api/stream", headers={"Last-Event-ID": "0:0"})
            body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.mimetype == "text/event-stream")
        self.assertIn("event: hello", body)
        self.assertIn('"kind":"ssh.connection"', body, "Last-Event-ID 0:0 replays stored events")
        self.assertIn("event: bye", body)


class ChatbotQuestionTests(FixtureDatabase):
    """New database-wide chatbot questions on the same fixture database."""

    def ask(self, question, session_id=None):
        payload = {"question": question}
        if session_id:
            payload["session_id"] = session_id
        response = self.client().post("/api/chatbot", json=payload)
        self.assertEqual(response.status_code, 200)
        return response.get_json()

    def test_today_distinguishes_zero_from_missing(self):
        answer = self.ask("How many attacks occurred today?")["answer"]
        self.assertIn("No sessions started today", answer)
        self.assertIn("most recent stored activity", answer)

    def test_latest_bruteforce_and_failed_logins_by_ip(self):
        answer = self.ask("Show the latest SSH brute-force simulation")
        self.assertEqual(answer["session_id"], BRUTE)
        self.assertIn("failed", answer["answer"])
        top = self.ask("Which IP generated the most failed logins?")
        expected = self.query("SELECT source_ip, COUNT(*) AS n FROM events WHERE event_type='cowrie.login.failed' "
                              "GROUP BY source_ip ORDER BY n DESC LIMIT 1")[0]
        self.assertTrue(top["answer"].startswith(expected["source_ip"]))
        self.assertIn("not people", top["answer"])

    def test_honeytoken_attacker_and_http_recon(self):
        answer = self.ask("Which attacker accessed a honeytoken?")
        self.assertIn("Attacker B", answer["answer"])
        self.assertTrue(all(e["session_id"].startswith("HTTP_") for e in answer["evidence"]))
        recon = self.ask("Show HTTP reconnaissance activity")
        self.assertIn("/admin", recon["answer"])

    def test_compare_two_sessions_and_similar_fingerprints(self):
        answer = self.ask(f"Compare session {SUSPICIOUS} and session {VARIANT}")
        self.assertIn("Potentially related activity", answer["answer"])
        self.assertIn("never proves", answer["answer"])
        fps = self.ask("Which sessions have similar fingerprints?")
        self.assertIn(SUSPICIOUS, fps["answer"])
        self.assertIn("does not prove", fps["answer"])

    def test_suspicious_commands_ml_triggers_and_attackers(self):
        answer = self.ask(f"Show suspicious commands from session {SUSPICIOUS}")
        commands = [e["command"] for e in answer["evidence"]]
        self.assertIn("cat /etc/passwd", commands)
        stored = {r["command"] for r in self.query("SELECT command FROM events WHERE session_id = ? AND command IS NOT NULL", (SUSPICIOUS,))}
        self.assertTrue(set(commands) <= stored, "answers only contain stored commands")
        ml = self.ask("Which events triggered ML anomaly detection?")
        anomalies = self.query("SELECT COUNT(*) AS n FROM ml_results WHERE is_anomaly = 1")[0]["n"]
        if anomalies:
            self.assertIn("scores whole sessions, not single events", ml["answer"])
            self.assertEqual(len(ml["evidence"]), anomalies)
        else:
            self.assertTrue("flagged none" in ml["answer"] or "No session has an ML result" in ml["answer"])
        attackers = self.ask("Which lab attackers are recorded?")
        self.assertIn("Attacker A", attackers["answer"])
        self.assertIn("not real people", attackers["answer"])

    def test_existing_questions_still_work(self):
        self.assertIn("Critical", self.ask("Why was this session classified as suspicious?", SUSPICIOUS)["answer"])
        self.assertIn("/100", self.ask("Which session has the highest risk?")["answer"])
        self.assertIn("sessions", self.ask("How many sessions are recorded?")["answer"])
