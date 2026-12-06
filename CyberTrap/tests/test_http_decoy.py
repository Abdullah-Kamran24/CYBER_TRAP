"""
HTTP decoy tests (Flask test client, no network needed).

Run from the project root:
    python3 -m unittest tests.test_http_decoy -v
"""

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP_PATH = ROOT / "honeypot" / "http_decoy" / "app.py"


def load_decoy(log_file):
    os.environ["HTTP_LOG_FILE"] = str(log_file)
    spec = importlib.util.spec_from_file_location("cybertrap_http_decoy", APP_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules["cybertrap_http_decoy"] = module
    spec.loader.exec_module(module)
    module.app.config["TESTING"] = True
    return module


class HttpDecoyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / "http_events.json"
        self.decoy = load_decoy(self.log)
        self.client = self.decoy.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()
        os.environ.pop("HTTP_LOG_FILE", None)

    def events(self):
        return [json.loads(line) for line in self.log.read_text().splitlines() if line.strip()]

    def types(self):
        return [event["event_type"] for event in self.events()]

    def login(self, username="j.harper@corvane.lab", password="Harbor#2026"):
        return self.client.post("/login", data={"username": username, "password": password})

    def test_login_page_is_a_company_portal_without_cybertrap_branding(self):
        page = self.client.get("/").get_data(as_text=True)
        self.assertIn("Employee Authentication", page)
        self.assertIn("Forgot password?", page)
        for word in ("CyberTrap", "honeypot", "laboratory"):
            self.assertNotIn(word.lower(), page.lower())
        self.assertIn("http.portal.visited", self.types())

    def test_every_event_has_consistent_format(self):
        self.client.get("/")
        self.client.get("/robots.txt")
        for event in self.events():
            self.assertEqual(
                set(event),
                {"event_key", "session_id", "source_ip", "service", "event_type", "user_agent", "timestamp", "details"},
            )
            self.assertTrue(event["session_id"].startswith("HTTP_"))
            self.assertEqual(event["service"], "HTTP")
            self.assertIn("path", event["details"])

    def test_probe_escalates_deception_faster(self):
        self.client.get("/")
        self.client.get("/.env")
        self.client.get("/admin")
        self.assertIn("http.probe.suspicious", self.types())
        self.assertIn("http.deception.changed", self.types())

    def test_failed_login_records_username_but_never_the_password(self):
        response = self.login("root@corvane.lab", "Wr0ng-Secret!")
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("Wr0ng-Secret!", self.log.read_text())
        failed = [e for e in self.events() if e["event_type"] == "http.login.failed"][0]
        self.assertEqual(failed["details"]["username"], "root@corvane.lab")
        self.assertEqual(failed["details"]["result"], "failed")
        self.assertNotIn("password", {k for k in failed["details"] if k != "password_supplied"})
        # A failed attempt never grants access to the portal.
        self.assertEqual(self.client.get("/portal/documents").status_code, 302)

    def test_demo_login_opens_document_portal_and_records_decoys(self):
        response = self.login()
        self.assertEqual(response.status_code, 302)
        self.assertNotIn("Harbor#2026", self.log.read_text())
        page = self.client.get("/portal/documents").get_data(as_text=True)
        for name in ("database_backup.sql", "customer_records.csv", "confidential_report.pdf"):
            self.assertIn(name, page)
        self.assertEqual(self.client.get("/portal/documents/customer_records.csv/view").status_code, 200)
        response = self.client.get("/portal/documents/confidential_report.pdf/download")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data.startswith(b"%PDF"))
        response.close()
        viewed = [e for e in self.events() if e["event_type"] == "decoy.accessed"][0]
        downloaded = [e for e in self.events() if e["event_type"] == "decoy.downloaded"][0]
        self.assertEqual((viewed["details"]["decoy_id"], viewed["details"]["filename"]), ("DEC-HTTP-002", "customer_records.csv"))
        self.assertEqual(downloaded["details"]["filename"], "confidential_report.pdf")
        self.assertIn("http.login.accepted", self.types())

    def test_unknown_document_and_path_traversal_are_refused(self):
        self.login()
        self.assertEqual(self.client.get("/portal/documents/app.py/download").status_code, 404)
        self.assertEqual(self.client.get("/portal/documents/..%2Fapp.py/download").status_code, 404)
        self.assertNotIn("decoy.downloaded", self.types())

    def test_honeytoken_triggers_only_when_presented(self):
        self.login()
        backup = self.client.get("/portal/documents/database_backup.sql/download")
        self.assertIn(b"CYBERTRAP-FAKE-KEY-001", backup.data)
        backup.close()
        self.assertNotIn("honeytoken.triggered", self.types(), "downloading the file must not trigger the token")
        bad = self.client.get("/api/v1/integrations/status", headers={"X-API-Key": "guess-123"})
        self.assertEqual(bad.status_code, 401)
        good = self.client.get("/api/v1/integrations/status", headers={"Authorization": "Bearer CYBERTRAP-FAKE-KEY-001"})
        self.assertEqual(good.status_code, 200)
        trigger = [e for e in self.events() if e["event_type"] == "honeytoken.triggered"]
        self.assertEqual(len(trigger), 1)
        self.assertEqual(trigger[0]["details"]["token_id"], "HT-001")
        self.assertEqual(trigger[0]["details"]["endpoint"], "/api/v1/integrations/status")
        self.assertIn("http.token.invalid", self.types())
        log = self.log.read_text()
        self.assertNotIn("guess-123", log)
        self.assertEqual(log.count("CYBERTRAP-FAKE-KEY-001"), 0, "the token value is never logged")

    def test_deny_mode_rejects_the_demo_account(self):
        os.environ["PORTAL_AUTH_MODE"] = "deny"
        try:
            decoy = load_decoy(self.log)
            response = decoy.app.test_client().post("/login", data={"username": "j.harper@corvane.lab", "password": "Harbor#2026"})
            self.assertEqual(response.status_code, 401)
        finally:
            os.environ.pop("PORTAL_AUTH_MODE", None)

    def test_admin_login_never_stores_password(self):
        response = self.client.post("/admin/login", data={"username": "admin", "password": "SuperSecret!"})
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("SuperSecret!", self.log.read_text())
        attempt = [e for e in self.events() if e["event_type"] == "http.admin.login_attempt"][0]
        self.assertEqual(attempt["details"]["username"], "admin")

    def test_unknown_path_is_captured(self):
        self.assertEqual(self.client.get("/some/random/page").status_code, 404)
        self.assertIn("http.request.unknown", self.types())

    def test_decoy_files_are_synthetic(self):
        for path in (ROOT / "honeypot" / "http_decoy" / "decoy_files").glob("*.txt"):
            text = path.read_text().upper()
            self.assertTrue(any(word in text for word in ("FICTIONAL", "SIMULATED", "SYNTHETIC")), path.name)
        # Portal decoys: fabricated people use example.com addresses and 555-01xx numbers only.
        import re
        csv_text = (ROOT / "honeypot" / "http_decoy" / "decoy_files" / "customer_records.csv").read_text()
        emails = set(re.findall(r"[\w.]+@([\w.]+)", csv_text))
        self.assertEqual(emails, {"example.com"})
        self.assertTrue(all(p.startswith("+1-555-01") for p in re.findall(r"\+1-[\d-]+", csv_text)))


if __name__ == "__main__":
    unittest.main()
