"""
Cross-service correlation tests (SSH <-> HTTP decoy).

Correlation must require the same source IP AND activity within the
24-hour window, and must always be described as a possible link, never as
proof of the same attacker.

Run from the project root:
    python3 -m unittest tests.test_correlation -v
"""

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

T0 = datetime(2026, 11, 20, 9, 0, 0, tzinfo=timezone.utc)
IP = "172.20.0.50"
NEAR = "aa11bb22cc33"   # SSH session 1 hour before the HTTP visit
FAR = "dd44ee55ff66"    # SSH session 30 hours after the HTTP visit
HTTP = "HTTP_" + "ab" * 16

STEPS = [
    "backend.intelligence.setup_intelligence",
    "backend.collectors.collector",
    "backend.deception.deception_engine",
    "backend.intelligence.intelligence_engine",
    "backend.intelligence.attack_chain",
    "backend.intelligence.behavior_engine",
    "backend.detection.rule_engine",
    "backend.detection.ml_detector",
]


def cowrie_session(session, start):
    def event(offset, eventid, **extra):
        stamp = (start + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        return {"session": session, "src_ip": IP, "eventid": eventid, "timestamp": stamp, **extra}

    return [
        event(0, "cowrie.session.connect"),
        event(1, "cowrie.client.version", version="SSH-2.0-OpenSSH_9.6"),
        event(2, "cowrie.login.success", username="root", password="never-stored"),
        event(4, "cowrie.command.input", input="whoami"),
        event(6, "cowrie.command.input", input="uname -a"),
        event(8, "cowrie.session.closed", duration=8),
    ]


def http_events(start):
    events = []
    for index, (kind, details) in enumerate([
        ("http.session.connect", {"path": "/"}),
        ("http.portal.visited", {"path": "/"}),
        ("http.decoy.accessed", {"path": "/documents/employee_records.txt", "filename": "employee_records.txt"}),
    ]):
        events.append({
            "event_key": f"{index:032x}",
            "session_id": HTTP,
            "source_ip": IP,
            "service": "HTTP",
            "event_type": kind,
            "user_agent": "test",
            "timestamp": (start + timedelta(seconds=index)).isoformat(),
            "details": {"method": "GET", **details},
        })
    return events


class CorrelationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        logs = base / "logs"
        logs.mkdir()
        cowrie = cowrie_session(NEAR, T0) + cowrie_session(FAR, T0 + timedelta(hours=31))
        (logs / "cowrie.json").write_text("\n".join(json.dumps(e) for e in cowrie) + "\n")
        (logs / "http_events.json").write_text(
            "\n".join(json.dumps(e) for e in http_events(T0 + timedelta(hours=1))) + "\n"
        )
        cls.db = base / "cybertrap.db"
        env = {**os.environ, "CYBERTRAP_DB": str(cls.db), "CYBERTRAP_LOG_DIR": str(logs)}
        for step in STEPS:
            result = subprocess.run([sys.executable, "-m", step], cwd=ROOT, env=env, capture_output=True, text=True)
            if result.returncode != 0:
                raise AssertionError(f"{step} failed:\n{result.stdout}\n{result.stderr}")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def connect(self):
        from backend.api.queries import connect

        return connect(self.db)

    def evidence(self, table, session_id, column="evidence"):
        conn = sqlite3.connect(self.db)
        try:
            row = conn.execute(f"SELECT {column} FROM {table} WHERE session_id = ?", (session_id,)).fetchone()
        finally:
            conn.close()
        return {item["rule"]: item for item in json.loads(row[0] or "[]")}

    def test_api_ssh_to_http_respects_window(self):
        from backend.api.queries import investigate

        with self.connect() as conn:
            near = investigate(conn, NEAR)["related"]
            far = investigate(conn, FAR)["related"]
        self.assertEqual({e["session_id"] for e in near["http_events"]}, {HTTP})
        self.assertEqual(far["http_events"], [], "a session 30 h later must not be correlated")
        self.assertEqual(near["correlation"]["window_hours"], 24)
        self.assertIn("not proof of the same attacker", near["correlation"]["note"])

    def test_api_http_to_ssh_respects_window(self):
        from backend.api.queries import investigate

        with self.connect() as conn:
            related = investigate(conn, HTTP)["related"]
        self.assertEqual([s["session_id"] for s in related["ssh_sessions"]], [NEAR])
        self.assertEqual(related["correlation"]["basis"], "source_ip_within_window")

    def test_rule_engine_correlation_wording_and_window(self):
        near = self.evidence("risk_assessments", NEAR)
        far = self.evidence("risk_assessments", FAR)
        self.assertIn("decoy_correlation", near)
        self.assertNotIn("decoy_correlation", far)
        self.assertTrue(near["decoy_correlation"]["title"].startswith("Possible correlation"))
        self.assertIn("not verified attacker identity", near["decoy_correlation"]["evidence"][0])

    def test_deception_engine_ssh_correlation_window(self):
        rules = self.evidence("deception_assessments", HTTP)
        lines = " ".join(rules["ssh_correlation"]["evidence"])
        self.assertIn(NEAR, lines)
        self.assertNotIn(FAR, lines)
        self.assertIn("not verified attacker identity", lines)

    def ask(self, question, session_id):
        from backend.chatbot.query_handler import answer

        with self.connect() as conn:
            return answer(conn, question, session_id)

    def test_chatbot_describes_possible_correlation(self):
        near = self.ask("Did this session access any decoy files?", NEAR)["answer"]
        self.assertIn("did not access decoy files directly", near)
        self.assertIn("Possible correlation", near)
        self.assertIn("not proof of the same attacker", near)
        self.assertNotIn("Yes.", near)

        far = self.ask("Did this session access any decoy files?", FAR)["answer"]
        self.assertIn("within 24 hours", far)

    def test_chatbot_related_sessions(self):
        response = self.ask("Which sessions are related to this one?", HTTP)
        self.assertIn(NEAR, response["answer"])
        self.assertNotIn(FAR, response["answer"])
        self.assertIn("not proof of the same attacker", response["answer"])
        self.assertEqual([s["session_id"] for s in response["evidence"]], [NEAR])

    def test_chatbot_why_mentions_correlation_caveat(self):
        response = self.ask("Why was this session classified as suspicious?", NEAR)
        self.assertIn("a shared IP is not proof of the same attacker", response["answer"])


if __name__ == "__main__":
    unittest.main()
