"""
Tests for the administrator authentication, decoy/honeytoken alerts, risk
scoring, notifications, reports and the demo reset.

HTTP events are produced by the REAL HTTP honeypot (Flask test client), SSH
events are Cowrie-format lines; everything runs on a temporary database.

Run from the project root:
    python3 -m pytest tests/test_admin_and_deception.py -v
"""

import json
import os
import pickle
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

from test_http_decoy import load_decoy  # noqa: E402

STEPS = [
    "backend.intelligence.setup_intelligence",
    "backend.migrations",
    "backend.collectors.collector",
    "backend.deception.deception_engine",
    "backend.intelligence.attack_chain",
    "backend.intelligence.behavior_engine",
    "backend.detection.rule_engine",
    "backend.detection.ml_detector",
    "backend.detection.attacker_risk",
    "backend.notifications",
]
SSH_SID = "aa11bb22cc33"
T0 = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)


def cowrie(event, seconds, **extra):
    return {"eventid": event, "session": SSH_SID, "src_ip": "127.0.0.1",
            "timestamp": (T0 + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z"), **extra}


def ssh_lines():
    events = [cowrie("cowrie.session.connect", 0, src_port=50000, dst_ip="172.20.0.2", dst_port=2222, protocol="ssh")]
    events += [cowrie("cowrie.login.failed", 1, username="root", password="123456")]
    events += [cowrie("cowrie.login.success", 3, username="root", password="Corvane@2026")]
    for i, command in enumerate(["whoami", "pwd", "ls", "cat admin_passwords.txt", "cat /root/config.txt | grep api_key",
                                 "cat admin_passwords.txt"]):
        events.append(cowrie("cowrie.command.input", 5 + i, input=command))
    events.append(cowrie("cowrie.session.closed", 30, duration=30))
    return events


def run(module, env):
    result = subprocess.run([sys.executable, "-m", module], cwd=ROOT, env=env, capture_output=True, text=True)
    if result.returncode != 0:
        raise AssertionError(f"{module} failed:\n{result.stdout}\n{result.stderr}")
    return result.stdout


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.logs = base / "logs"
        cls.logs.mkdir()
        cls.db = base / "cybertrap.db"
        (cls.logs / "cowrie.json").write_text("\n".join(json.dumps(e) for e in ssh_lines()) + "\n")
        # Real honeypot traffic: failed login, demo login, view + download, token presented twice.
        decoy = load_decoy(cls.logs / "http_events.json")
        client = decoy.app.test_client()
        client.get("/")
        client.post("/login", data={"username": "admin@corvane.lab", "password": "guess1"})
        client.post("/login", data={"username": "j.harper@corvane.lab", "password": "Harbor#2026"})
        client.get("/portal/documents/database_backup.sql/view")
        client.get("/portal/documents/database_backup.sql/download").close()
        client.get("/api/v1/integrations/status", headers={"X-API-Key": "CYBERTRAP-FAKE-KEY-001"})
        client.get("/api/v1/integrations/status", headers={"X-API-Key": "CYBERTRAP-FAKE-KEY-001"})
        os.environ.pop("HTTP_LOG_FILE", None)
        cls.env = {**os.environ, "CYBERTRAP_DB": str(cls.db), "CYBERTRAP_LOG_DIR": str(cls.logs),
                   "CYBERTRAP_SECRET_FILE": str(base / ".flask_secret")}
        # A new database: the notification read positions start at 0, so every fixture event counts.
        run("backend.migrations", cls.env)
        for module in STEPS:
            run(module, cls.env)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def query(self, sql, params=()):
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in conn.execute(sql, params)]
        finally:
            conn.close()

    def app(self, **kwargs):
        with mock.patch.dict(os.environ, {"CYBERTRAP_SECRET_FILE": str(Path(self.tmp.name) / ".flask_secret")}):
            import importlib

            import backend.auth as auth

            importlib.reload(auth)
            from backend import app as app_module

            importlib.reload(app_module)
            return app_module.create_app(self.db, **kwargs)


class DeceptionAndRiskTests(Fixture):
    def test_alerts_are_deduplicated_and_tokens_need_presentation(self):
        alerts = self.query("SELECT * FROM deception_alerts ORDER BY first_seen")
        kinds = sorted((a["protocol"], a["alert_type"], a["decoy_id"] or a["token_id"]) for a in alerts)
        self.assertIn(("HTTP", "decoy.accessed", "DEC-HTTP-001"), kinds)
        self.assertIn(("HTTP", "decoy.downloaded", "DEC-HTTP-001"), kinds)
        self.assertIn(("SSH", "decoy.accessed", "DEC-SSH-001"), kinds)
        self.assertIn(("SSH", "decoy.accessed", "DEC-SSH-003"), kinds)
        tokens = [a for a in alerts if a["alert_type"] == "honeytoken.triggered"]
        self.assertEqual(len(tokens), 1, "two presentations within 10 minutes are one alert")
        self.assertEqual(tokens[0]["token_id"], "HT-001")
        self.assertEqual(tokens[0]["repeat_count"], 2)
        ssh_passwords = [a for a in alerts if a["decoy_id"] == "DEC-SSH-001"]
        self.assertEqual(len(ssh_passwords), 1)
        self.assertEqual(ssh_passwords[0]["repeat_count"], 2, "cat twice -> one alert, repeat 2")
        # `ls` alone never counts as access.
        self.assertFalse([a for a in alerts if "ls" == (json.loads(a["details"]).get("command") or "")])

    def test_rebuilding_alerts_is_idempotent(self):
        before = self.query("SELECT alert_key, repeat_count FROM deception_alerts ORDER BY alert_key")
        run("backend.deception.deception_engine", self.env)
        self.assertEqual(self.query("SELECT alert_key, repeat_count FROM deception_alerts ORDER BY alert_key"), before)

    def test_session_risk_is_explainable_and_bounded(self):
        ssh = self.query("SELECT * FROM risk_assessments WHERE session_id = ?", (SSH_SID,))[0]
        rules = {e["rule"]: e["points"] for e in json.loads(ssh["evidence"])}
        self.assertIn("ssh_decoy_access", rules)
        self.assertEqual(rules["failed_single"], 5)
        self.assertTrue(0 <= ssh["risk_score"] <= 100)
        http = self.query("SELECT * FROM deception_assessments")[0]
        rules = {e["rule"]: e["points"] for e in json.loads(http["evidence"])}
        self.assertEqual(rules["honeytoken"], 30)
        self.assertEqual(rules["decoy_access"], 20)
        self.assertEqual(rules["http_failed_single"], 5)
        self.assertNotIn("guess1", http["evidence"] + http["reasons"])

    def test_observed_attacker_risk_counts_each_evidence_type_once(self):
        risk = self.query("SELECT * FROM attacker_risk WHERE source_ip = '127.0.0.1'")[0]
        factors = json.loads(risk["factors"])["factors"]
        rules = [f["rule"] for f in factors]
        self.assertEqual(len(rules), len(set(rules)))
        self.assertIn("cross_protocol", rules)
        self.assertEqual(risk["risk_score"], min(100, sum(f["points"] for f in factors)))
        history = self.query("SELECT * FROM attacker_risk_history WHERE source_ip = '127.0.0.1'")
        run("backend.detection.attacker_risk", self.env)
        self.assertEqual(len(self.query("SELECT * FROM attacker_risk_history WHERE source_ip = '127.0.0.1'")), len(history),
                         "unchanged evidence adds no history row")

    def test_thresholds(self):
        from backend.detection.risk_config import clamp, level_for

        self.assertEqual([level_for(s) for s in (0, 20, 21, 40, 41, 70, 71, 100)],
                         ["Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"])
        self.assertEqual(clamp(150), 100)
        self.assertEqual(clamp(-5), 0)

    def test_ssh_decoy_command_matching(self):
        from backend.deception.catalog import ssh_decoys_in_command

        names = lambda c: [d["decoy_id"] for d in ssh_decoys_in_command(c)]  # noqa: E731
        self.assertEqual(names("cat admin_passwords.txt"), ["DEC-SSH-001"])
        self.assertEqual(names("ls -la /root/admin_passwords.txt"), [])
        self.assertEqual(names("cd /root; head -n 3 database_backup.sql"), ["DEC-SSH-002"])
        self.assertEqual(names("cat /root/config.txt | grep api_key"), ["DEC-SSH-003"])
        self.assertEqual(names("echo hello"), [])


class NotificationTests(Fixture):
    def test_notifications_created_once_and_clearing_keeps_events(self):
        notes = self.query("SELECT * FROM notifications")
        titles = {n["title"] for n in notes}
        # Update 5: single failed logins and connects are stored but not notified.
        self.assertNotIn("SSH login failed", titles)
        self.assertNotIn("New SSH connection", titles)
        self.assertIn("Honeytoken triggered", titles)
        self.assertIn("HTTP decoy downloaded", titles)
        self.assertTrue(titles & {"High-risk session", "Critical-risk session"}, titles)
        self.assertEqual(len({n["source_key"] for n in notes}), len(notes))
        run("backend.notifications", self.env)
        self.assertEqual(len(self.query("SELECT * FROM notifications")), len(notes), "re-run creates no duplicates")
        for note in notes:
            self.assertNotIn("Harbor#2026", note["details"] or "")
            self.assertNotIn("CYBERTRAP-FAKE-KEY-001", note["details"] or "")

        client = self.app(require_auth=False).test_client()
        events_before = self.query("SELECT COUNT(*) AS n FROM events")[0]["n"]
        listing = client.get("/api/notifications").get_json()
        self.assertGreater(listing["unread"], 0)
        first = listing["items"][0]["id"]
        self.assertEqual(client.post("/api/notifications/read", json={"ids": [first]}).get_json()["updated"], 1)
        self.assertEqual(client.post("/api/notifications/read", json={"ids": "x"}).status_code, 400)
        self.assertGreater(client.post("/api/notifications/clear").get_json()["cleared"], 0)
        self.assertEqual(client.get("/api/notifications").get_json()["total"], 0)
        self.assertEqual(self.query("SELECT COUNT(*) AS n FROM events")[0]["n"], events_before)
        self.assertTrue(self.query("SELECT * FROM admin_audit_log WHERE action = 'notifications.clear'"))

    def test_stream_sends_stored_notifications_with_three_part_cursor(self):
        from backend.streaming import event_stream as es
        from backend.api import queries as q

        writable = sqlite3.connect(self.db)
        writable.execute("UPDATE notifications SET cleared_at = NULL")  # another test may have cleared them
        writable.commit()
        writable.close()
        conn = q.connect(self.db)
        try:
            messages, cursor = es.new_events(conn, (0, 0, 0))
            self.assertTrue([m for m in messages if m["kind"] == "notification"])
            self.assertEqual(len(cursor), 3)
            clamped = es.clamp_cursor(conn, (10 ** 9, 10 ** 9, None))
            self.assertEqual(clamped, es.current_cursor(conn), "positions after a reset are clamped")
        finally:
            conn.close()


class ApiTests(Fixture):
    def test_authentication_required_and_audited(self):
        app = self.app()
        client = app.test_client()
        self.assertEqual(client.get("/api/dashboard").status_code, 401)
        me = client.get("/api/auth/me").get_json()
        self.assertFalse(me["authenticated"])
        self.assertTrue(me["setup_required"])
        from backend import auth
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        with self.assertRaises(ValueError):
            auth.set_password(conn, "admin", "short", True)
        auth.set_password(conn, "admin", "Correct-Horse-42", True)
        conn.commit()
        conn.close()
        self.assertEqual(client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"}).status_code, 401)
        response = client.post("/api/auth/login", json={"username": "admin", "password": "Correct-Horse-42"})
        self.assertEqual(response.status_code, 200)
        cookie = response.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertEqual(client.get("/api/dashboard").status_code, 200)
        audit = self.query("SELECT * FROM admin_audit_log WHERE action = 'admin.login' ORDER BY id")
        self.assertEqual([a["outcome"] for a in audit][-2:], ["failure", "success"])
        self.assertFalse([a for a in audit if "Correct-Horse-42" in (a["details"] or "") or "wrong-password" in (a["details"] or "")])
        stored = self.query("SELECT password_hash FROM admin_users WHERE username = 'admin'")[0]["password_hash"]
        self.assertNotIn("Correct-Horse-42", stored)
        client.post("/api/auth/logout")
        self.assertEqual(client.get("/api/dashboard").status_code, 401)

    def test_admin_api_refuses_remote_clients(self):
        client = self.app(require_auth=False).test_client()
        self.assertEqual(client.get("/api/dashboard", headers={"X-Forwarded-For": "192.168.1.11"}).status_code, 403)
        self.assertEqual(client.get("/api/dashboard", environ_base={"REMOTE_ADDR": "192.168.1.11"}).status_code, 403)
        self.assertEqual(client.get("/api/dashboard").status_code, 200)
        with mock.patch.dict(os.environ, {"CYBERTRAP_ADMIN_ALLOWED_IPS": "192.168.1.20"}):
            allowed = self.app(require_auth=False).test_client()
        self.assertEqual(allowed.get("/api/dashboard", headers={"X-Forwarded-For": "192.168.1.20"}).status_code, 200)

    def test_deception_overview_reports_and_events_filters(self):
        client = self.app(require_auth=False).test_client()
        overview = client.get("/api/deception/overview").get_json()
        by_id = {d["decoy_id"]: d for d in overview["decoys"]}
        self.assertEqual(by_id["DEC-HTTP-001"]["downloads"], 1)
        self.assertEqual(overview["honeytokens"][0]["triggers"], 1)
        self.assertEqual(overview["honeytokens"][0]["presentations"], 2)
        alerts = client.get("/api/deception/alerts?alert_type=honeytoken.triggered").get_json()
        self.assertEqual(alerts["total"], 1)
        self.assertEqual(client.get("/api/deception/alerts?alert_type=bad").status_code, 400)

        summary = client.get("/api/reports/summary").get_json()
        self.assertEqual(summary["totals"]["honeytoken_triggers"], 1)
        self.assertGreaterEqual(summary["totals"]["failed_logins"], 2)
        pdf = client.get("/api/reports/summary/export?format=pdf")
        self.assertEqual(pdf.mimetype, "application/pdf")
        self.assertTrue(pdf.data.startswith(b"%PDF"))
        csv_report = client.get("/api/reports/summary/export?format=csv")
        self.assertIn("honeytoken_triggers", csv_report.get_data(as_text=True))
        self.assertEqual(client.get("/api/reports/summary?from=nonsense").status_code, 400)

        failed = client.get("/api/events?category=failed_login").get_json()
        self.assertTrue(failed["items"])
        self.assertTrue(all(e["event_type"] in ("cowrie.login.failed", "http.login.failed") for e in failed["items"]))
        tokens = client.get("/api/events?category=honeytoken&q=127.0.0").get_json()
        self.assertEqual({e["event_type"] for e in tokens["items"]}, {"honeytoken.triggered"})
        self.assertEqual(client.get("/api/events?category=nope").status_code, 400)

        attacker = client.get("/api/attackers/ip:127.0.0.1").get_json()
        self.assertIn("observed", attacker["source_profile"])
        self.assertIn("Physical device", " ".join(attacker["source_profile"]["unavailable"]))
        self.assertIsNone(attacker["source_profile"]["observed"].get("geolocation"), "no geolocation for a non-public IP")
        self.assertTrue(attacker["attacker_risk"]["history"])

    def test_lab_controls_are_off_unless_enabled(self):
        client = self.app(require_auth=False).test_client()
        self.assertEqual(client.post("/api/lab/actions", json={"action": "stop", "target": "cowrie"}).status_code, 400)
        self.assertEqual(client.post("/api/lab/actions", json={"action": "rm", "target": "cowrie", "confirm": True}).status_code, 400)
        response = client.post("/api/lab/actions", json={"action": "stop", "target": "cowrie", "confirm": True})
        self.assertEqual(response.status_code, 403)

    def test_chatbot_new_questions(self):
        client = self.app(require_auth=False).test_client()
        ask = lambda q: client.post("/api/chatbot", json={"question": q}).get_json()["answer"]  # noqa: E731
        self.assertIn("127.0.0.1", ask("Which source IP generated the most events?"))
        self.assertIn("Yes", ask("Has any honeytoken been triggered?"))
        self.assertIn("database_backup.sql", ask("Which decoy files were accessed?"))
        self.assertIn("each type counted once", ask("What evidence contributed to this attacker's score? 127.0.0.1"))
        self.assertIn(SSH_SID, ask("Show the latest SSH activity"))


class ResetTests(unittest.TestCase):
    def test_reset_clears_attack_tables_and_keeps_admin_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "c.db"
            env = {**os.environ, "CYBERTRAP_DB": str(db), "CYBERTRAP_LOG_DIR": str(Path(tmp) / "logs")}
            run("backend.migrations", env)
            conn = sqlite3.connect(db)
            conn.execute("INSERT INTO sessions (session_id, source_ip, service, first_seen, last_seen) VALUES ('s', '1.2.3.4', 'SSH', 't', 't')")
            conn.execute("INSERT INTO events (event_key, session_id, event_type) VALUES ('k', 's', 'cowrie.login.failed')")
            conn.execute("INSERT INTO admin_users (username, password_hash, created_at) VALUES ('a', 'h', 't')")
            conn.execute("INSERT OR REPLACE INTO notification_state (source, last_rowid) VALUES ('ssh', 99)")
            conn.commit()
            conn.close()
            self.assertIn("sessions", subprocess.run([sys.executable, "-m", "backend.reset", "--plan"], cwd=ROOT, env=env,
                                                     capture_output=True, text=True).stdout)
            self.assertEqual(subprocess.run([sys.executable, "-m", "backend.reset", "--verify"], cwd=ROOT, env=env).returncode, 1)
            subprocess.run([sys.executable, "-m", "backend.reset", "--apply"], cwd=ROOT, env=env, check=True,
                           capture_output=True)
            self.assertEqual(subprocess.run([sys.executable, "-m", "backend.reset", "--verify"], cwd=ROOT, env=env,
                                            capture_output=True).returncode, 0)
            conn = sqlite3.connect(db)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM admin_users").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT last_rowid FROM notification_state WHERE source='ssh'").fetchone()[0], 0)
            self.assertTrue(conn.execute("SELECT * FROM admin_audit_log WHERE action='demo.reset'").fetchone())
            conn.close()

    def test_reset_script_dry_run_changes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs = Path(tmp) / "logs"
            logs.mkdir()
            (logs / "cowrie.json").write_text('{"x": 1}\n')
            (logs / "remote_access.env").write_text("LAN_IP=192.168.1.25\n")
            env = {**os.environ, "CYBERTRAP_DB": str(Path(tmp) / "c.db"), "CYBERTRAP_LOG_DIR": str(logs), "DOCKER": "false"}
            result = subprocess.run(["bash", "scripts/reset_demo_data.sh", "--dry-run"], cwd=ROOT, env=env,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Dry run", result.stdout)
            self.assertIn("cowrie.json", result.stdout)
            self.assertFalse([l for l in result.stdout.splitlines() if "bytes" in l and "remote_access.env" in l])
            self.assertEqual((logs / "cowrie.json").read_text(), '{"x": 1}\n')


class CowrieFilesystemTests(unittest.TestCase):
    def test_adds_decoys_with_embedded_content(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import cowrie_fs

        tree = ["/", 1, 0, 0, 4096, 0o40755, 0, [["root", 1, 0, 0, 4096, 0o40700, 0, [], None, None]], None, None]
        self.assertEqual(cowrie_fs.add_file(tree, "/root", "config.txt", b"api_key = X\n"), "added")
        self.assertEqual(cowrie_fs.add_file(tree, "/root", "config.txt", b"api_key = Y\n"), "updated")
        entry = tree[7][0][7][0]
        self.assertEqual(entry[0], "config.txt")
        self.assertEqual(entry[4], 12)
        self.assertEqual(entry[7], b"api_key = Y\n")
        with self.assertRaises(cowrie_fs.FsError):
            cowrie_fs.add_file(tree, "/home/missing", "x", b"")
        with self.assertRaises(cowrie_fs.FsError):
            cowrie_fs.add_file(tree, "/root", "../escape", b"")
        pickle.loads(pickle.dumps(tree, protocol=2))

    def test_userdb_only_accepts_documented_demo_credentials(self):
        lines = [l for l in (ROOT / "honeypot/cowrie/userdb.txt").read_text().splitlines() if l and not l.startswith("#")]
        self.assertEqual(lines, ["root:x:Corvane@2026", "backup:x:backup2026"])
        self.assertFalse([l for l in lines if l.endswith(":*")], "no wildcard accepts every password")


if __name__ == "__main__":
    unittest.main()
