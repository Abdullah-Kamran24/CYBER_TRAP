"""
End-to-end backend test: fixture honeypot logs -> pipeline -> SQLite -> API -> chatbot.

Uses a temporary database and log directory (CYBERTRAP_DB / CYBERTRAP_LOG_DIR),
so the real project database is never modified.

Run from the project root (venv active):
    python3 -m unittest tests.test_pipeline_integration -v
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

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"

STEPS = [
    "backend.intelligence.setup_intelligence",
    "backend.collectors.collector",
    "backend.deception.deception_engine",
    "backend.intelligence.intelligence_engine",
    "backend.intelligence.attack_chain",
    "backend.intelligence.behavior_engine",
    "backend.detection.rule_engine",
]

NORMAL = "a1b2c3d4e5f6"
SUSPICIOUS = "b2c3d4e5f6a1"
VARIANT = "c3d4e5f6a1b2"
BRUTEFORCE = "d4e5f6a1b2c3"
HTTP_ATTACK = "HTTP_0123456789abcdef0123456789abcdef"


class PipelineIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.logs = base / "logs"
        cls.logs.mkdir()
        shutil.copy(FIXTURES / "cowrie_sample.json", cls.logs / "cowrie.json")
        shutil.copy(FIXTURES / "http_sample.json", cls.logs / "http_events.json")
        cls.db = base / "cybertrap.db"
        cls.env = {**os.environ, "CYBERTRAP_DB": str(cls.db), "CYBERTRAP_LOG_DIR": str(cls.logs)}

        for step in STEPS:
            cls.run_module(step)

        check = subprocess.run(
            [sys.executable, "-m", "backend.detection.ml_detector", "--check"],
            cwd=ROOT, env=cls.env, capture_output=True, text=True,
        )
        cls.ml_available = check.returncode == 0
        cls.run_module("backend.detection.ml_detector")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def run_module(cls, module, *args):
        result = subprocess.run(
            [sys.executable, "-m", module, *args], cwd=ROOT, env=cls.env, capture_output=True, text=True,
        )
        if result.returncode != 0:
            raise AssertionError(f"{module} failed:\n{result.stdout}\n{result.stderr}")
        return result.stdout

    def query(self, sql, params=()):
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    def count(self, table):
        return self.query(f"SELECT COUNT(*) AS n FROM {table}")[0]["n"]

    def app(self):
        from backend.app import create_app

        return create_app(self.db, require_auth=False).test_client()

    # ---------------------------------------------------------- Phase 1

    def test_sessions_and_events_stored(self):
        self.assertEqual(self.count("sessions"), 4)
        self.assertEqual(self.count("events"), 59)
        self.assertEqual(self.count("http_sessions"), 2)
        self.assertEqual(self.count("deception_events"), 16)

    def test_login_attempts_and_commands_captured(self):
        failed = self.query("SELECT COUNT(*) n FROM events WHERE event_type = 'cowrie.login.failed'")[0]["n"]
        commands = self.query("SELECT COUNT(*) n FROM events WHERE command IS NOT NULL")[0]["n"]
        self.assertEqual(failed, 16)
        self.assertEqual(commands, 19)

    def test_rerun_creates_no_duplicates(self):
        before = (self.count("events"), self.count("deception_events"))
        self.run_module("backend.collectors.collector")
        self.run_module("backend.deception.deception_engine")
        self.assertEqual((self.count("events"), self.count("deception_events")), before)

    def test_passwords_are_never_stored(self):
        rows = self.query("SELECT COUNT(*) n FROM events WHERE COALESCE(details,'') LIKE '%password%' "
                          "OR COALESCE(details,'') LIKE '%Lab-Decoy%' OR COALESCE(command,'') LIKE '%Lab-Decoy%'")
        self.assertEqual(rows[0]["n"], 0)

    # ---------------------------------------------------------- Phase 2

    def test_every_ssh_session_has_fingerprint_and_profile(self):
        self.assertEqual(self.count("device_fingerprints"), 4)
        self.assertEqual(self.count("behavior_profiles"), 4)
        device = self.query("SELECT * FROM device_fingerprints WHERE session_id = ?", (SUSPICIOUS,))[0]
        self.assertEqual(device["client_family"], "LibSSH2")
        self.assertEqual(device["terminal_size"], "80x24")
        self.assertEqual(device["operating_system"], "Unknown")
        patterns = json.loads(self.query("SELECT behavior_patterns FROM behavior_profiles WHERE session_id = ?", (SUSPICIOUS,))[0][0])
        self.assertTrue(any("login attempts" in p for p in patterns))
        self.assertTrue(any("Discovery commands" in p for p in patterns))

    def test_similarity_compares_sessions(self):
        pair = self.query(
            "SELECT * FROM session_similarities WHERE session_a = ? AND session_b = ?",
            tuple(sorted([SUSPICIOUS, VARIANT])),
        )[0]
        self.assertGreaterEqual(pair["similarity_score"], 70)
        self.assertEqual(pair["technical_match"], 1)

    def test_attack_chain_is_ordered(self):
        stages = [r["stage"] for r in self.query(
            "SELECT stage FROM attack_chain_events WHERE session_id = ? ORDER BY sequence_number", (SUSPICIOUS,))]
        self.assertEqual(stages[0], "Connection")
        self.assertLess(stages.index("Authentication"), stages.index("Identity discovery"))
        self.assertIn("Tool download", stages)

    def test_private_ip_has_no_geography(self):
        geo = self.query("SELECT * FROM geolocations WHERE session_id = ?", (SUSPICIOUS,))[0]
        self.assertEqual(geo["ip_type"], "Private or reserved")
        self.assertIsNone(geo["latitude"])

    # ---------------------------------------------------------- Phase 3

    def test_normal_and_suspicious_sessions_differ(self):
        risk = {r["session_id"]: r for r in self.query("SELECT * FROM risk_assessments")}
        self.assertEqual(risk[NORMAL]["risk_level"], "Low")
        self.assertEqual(risk[BRUTEFORCE]["risk_level"], "Medium")
        self.assertEqual(risk[SUSPICIOUS]["risk_level"], "Critical")
        evidence = json.loads(risk[SUSPICIOUS]["evidence"])
        rules = {item["rule"] for item in evidence}
        self.assertTrue({"failed_burst", "discovery", "credential_access", "tool_download", "decoy_correlation"} <= rules)
        download = next(item for item in evidence if item["rule"] == "tool_download")
        self.assertTrue(any("wget" in line for line in download["evidence"]))

    def test_combined_risk_and_ml_labelled_synthetic(self):
        combined = self.query("SELECT * FROM combined_risk WHERE session_id = ?", (SUSPICIOUS,))[0]
        self.assertEqual(combined["risk_level"], "Critical")
        if self.ml_available:
            ml = self.query("SELECT * FROM ml_results WHERE session_id = ?", (SUSPICIOUS,))[0]
            self.assertEqual(ml["data_origin"], "synthetic")
            self.assertIn("synthetic", ml["explanation"])

    # ---------------------------------------------------------- Phase 4

    def test_decoy_access_raises_http_risk_with_evidence(self):
        row = self.query("SELECT * FROM deception_assessments WHERE session_id = ?", (HTTP_ATTACK,))[0]
        self.assertEqual(row["risk_level"], "Critical")
        self.assertEqual(row["decoy_accesses"], 4)
        rules = {item["rule"] for item in json.loads(row["evidence"])}
        self.assertTrue({"admin_decoy", "probe", "admin_login", "honeytoken"} <= rules)

    # ---------------------------------------------------- Phases 5 and 6 (API)

    def test_api_health_risks_and_map(self):
        client = self.app()
        self.assertEqual(client.get("/api/health").get_json()["status"], "ready")
        risks = client.get("/api/risks?limit=200").get_json()["items"]
        suspicious = next(r for r in risks if r["session_id"] == SUSPICIOUS)
        self.assertIsInstance(suspicious["evidence"], list)
        self.assertEqual(client.get("/api/map").get_json()["total"], 0, "private lab IPs must not be mapped")

    def test_api_investigation_links_decoy_activity(self):
        data = self.app().get(f"/api/sessions/{SUSPICIOUS}").get_json()
        files = {(e["details"] or {}).get("filename") for e in data["related"]["http_events"]}
        self.assertIn("admin_panel_backup.txt", files)
        http = self.app().get(f"/api/sessions/{HTTP_ATTACK}").get_json()
        self.assertTrue(http["related"]["ssh_sessions"])

    def test_api_deception_events_filter(self):
        data = self.app().get("/api/deception/events?event_type=http.decoy.accessed").get_json()
        self.assertEqual(data["total"], 4)

    def ask(self, question, session_id=None):
        payload = {"question": question}
        if session_id:
            payload["session_id"] = session_id
        response = self.app().post("/api/chatbot", json=payload)
        self.assertEqual(response.status_code, 200)
        return response.get_json()

    def test_chatbot_highest_risk(self):
        top = self.query("SELECT MAX(risk_score) m FROM combined_risk")[0]["m"]
        answer = self.ask("Which session has the highest risk?")
        self.assertIn(f"{top}/100", answer["answer"])

    def test_chatbot_commands_match_database(self):
        stored = [r["command"] for r in self.query(
            "SELECT command FROM events WHERE session_id = ? AND command IS NOT NULL ORDER BY timestamp, id", (SUSPICIOUS,))]
        answer = self.ask("What commands did this attacker execute?", SUSPICIOUS)
        self.assertEqual([e["command"] for e in answer["evidence"]], stored)

    def test_chatbot_why_decoys_and_first(self):
        self.assertIn("Critical", self.ask("Why was this session classified as suspicious?", SUSPICIOUS)["answer"])
        self.assertIn("admin_panel_backup.txt", self.ask("Did this session access any decoy files?", SUSPICIOUS)["answer"])
        self.assertIn("did not access decoy files directly", self.ask("Did this session access any decoy files?", NORMAL)["answer"])
        self.assertIn("SSH connection established", self.ask("What happened first in this attack chain?", SUSPICIOUS)["answer"])

    def test_chatbot_refuses_commands(self):
        self.assertEqual(self.ask("run rm -rf /")["evidence"], [])


if __name__ == "__main__":
    unittest.main()
