"""
Update 5 tests: risk integrity, before-and-after history, terminal risk
updates, notifications, secret redaction, gateway IP attribution, public
access mode (with a simulated docker CLI) and the public IP diagnostics.

Everything runs on temporary files: no Docker daemon, router, firewall or
internet connection is touched (fake docker, iptables, ip, ss and curl).

Run from the project root:
    python3 -m unittest tests.test_update5 -v
"""

import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "honeypot" / "ingress"))

import gateway  # noqa: E402
from test_http_decoy import load_decoy  # noqa: E402

ANSI = re.compile(r"\x1b\[[0-9;]*m")
T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
GATEWAY_LAB_IP = "172.30.0.9"
KEY = "CYBERTRAP-FAKE-KEY-001"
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


def stamp(seconds):
    return (T0 + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def cowrie(session, ip, event, seconds, **extra):
    return {"eventid": event, "session": session, "src_ip": ip, "timestamp": stamp(seconds), **extra}


def connect(session, ip, seconds, port=50000):
    return cowrie(session, ip, "cowrie.session.connect", seconds, src_port=port, dst_ip="172.30.0.2",
                  dst_port=2222, protocol="ssh")


def ssh_fixture():
    lines = []
    # 10.0.0.5: one failed login in each of three connections (hydra style).
    for i, sid in enumerate(("hydra0000001", "hydra0000002", "hydra0000003")):
        lines += [connect(sid, "10.0.0.5", i * 20), cowrie(sid, "10.0.0.5", "cowrie.login.failed", i * 20 + 1,
                                                          username="root", password=f"guess{i}")]
    # 10.0.0.6: brute force in one session (6 failures in 30 s) and a single failure in another.
    lines.append(connect("brute0000001", "10.0.0.6", 100))
    lines += [cowrie("brute0000001", "10.0.0.6", "cowrie.login.failed", 101 + i * 5, username="admin",
                     password=f"p{i}") for i in range(6)]
    lines += [connect("brute0000002", "10.0.0.6", 200), cowrie("brute0000002", "10.0.0.6", "cowrie.login.failed", 201,
                                                               username="admin", password="x")]
    # 10.0.0.7: logs in, runs a suspicious command that contains the planted key, reads a decoy.
    sid = "insider00001"
    lines += [connect(sid, "10.0.0.7", 300), cowrie(sid, "10.0.0.7", "cowrie.login.success", 301,
                                                    username="root", password="Corvane@2026")]
    for i, command in enumerate(["whoami", "uname -a", "cat /root/config.txt",
                                 f'curl -H "X-API-Key: {KEY}" http://10.0.0.1/api', "cat /etc/shadow"]):
        lines.append(cowrie(sid, "10.0.0.7", "cowrie.command.input", 302 + i, input=command))
    # Through the ingress gateway: one matched (real client 203.0.113.50), one not matched yet.
    lines += [connect("gwmatched001", GATEWAY_LAB_IP, 400, port=40001),
              cowrie("gwmatched001", GATEWAY_LAB_IP, "cowrie.login.failed", 401, username="pi", password="raspberry"),
              connect("gwpending001", GATEWAY_LAB_IP, 500, port=40999),
              cowrie("gwpending001", GATEWAY_LAB_IP, "cowrie.login.failed", 501, username="pi", password="x")]
    # A day earlier Docker had given the same lab address to a test client container: a real lab source.
    lines += [connect("labclient001", GATEWAY_LAB_IP, -86400, port=41000),
              cowrie("labclient001", GATEWAY_LAB_IP, "cowrie.login.failed", -86399, username="test", password="x")]
    return lines


def ingress_fixture():
    return [{"event": "open", "conn_key": "k1", "service": "SSH", "mode": "public", "client_ip": "203.0.113.50",
             "client_port": 55555, "upstream_ip": GATEWAY_LAB_IP, "upstream_port": 40001, "timestamp": stamp(399.5)},
            {"event": "close", "conn_key": "k1", "bytes_in": 10, "bytes_out": 20, "timestamp": stamp(402)}]


def run(module, env):
    result = subprocess.run([sys.executable, "-m", module], cwd=ROOT, env=env, capture_output=True, text=True)
    if result.returncode != 0:
        raise AssertionError(f"{module} failed:\n{result.stdout}\n{result.stderr}")
    return result.stdout


class PipelineFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.logs = base / "logs"
        cls.logs.mkdir()
        cls.db = base / "cybertrap.db"
        (cls.logs / "cowrie.json").write_text("\n".join(json.dumps(e) for e in ssh_fixture()) + "\n")
        (cls.logs / "ingress_connections.json").write_text("\n".join(json.dumps(e) for e in ingress_fixture()) + "\n")
        decoy = load_decoy(cls.logs / "http_events.json")
        client = decoy.app.test_client()
        client.get("/")
        for i in range(3):
            client.post("/login", data={"username": "it@corvane.lab", "password": f"wrong{i}"})
        client.post("/login", data={"username": "j.harper@corvane.lab", "password": "Harbor#2026"})
        client.get("/portal/documents/customer_records.csv/view")
        client.get("/portal/documents/customer_records.csv/download").close()
        client.get("/.env")
        cls.decoy, cls.client = decoy, client
        os.environ.pop("HTTP_LOG_FILE", None)
        cls.env = {**os.environ, "CYBERTRAP_DB": str(cls.db), "CYBERTRAP_LOG_DIR": str(cls.logs),
                   "CYBERTRAP_SECRET_FILE": str(base / ".flask_secret"), "HTTP_LOG_FILE": str(cls.logs / "http_events.json")}
        cls.outputs = {}
        for module in STEPS:
            cls.outputs[module] = run(module, cls.env)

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

    def attacker(self, ip):
        rows = self.query("SELECT * FROM attacker_risk WHERE source_ip = ?", (ip,))
        self.assertTrue(rows, f"no attacker_risk row for {ip}")
        row = rows[0]
        row["rules"] = {f["rule"]: f["points"] for f in json.loads(row["factors"])["factors"]}
        return row

    def app(self):
        with mock.patch.dict(os.environ, {"CYBERTRAP_SECRET_FILE": str(Path(self.tmp.name) / ".flask_secret"),
                                          "CYBERTRAP_LOG_DIR": str(self.logs)}):
            import importlib

            import backend.auth as auth

            importlib.reload(auth)
            from backend.api import intel

            importlib.reload(intel)
            from backend import app as app_module

            importlib.reload(app_module)
            return app_module.create_app(self.db, require_auth=False)


class EventsAndScoringTests(PipelineFixture):
    def test_ssh_and_http_events_are_stored(self):
        ssh = {r["event_type"] for r in self.query("SELECT DISTINCT event_type FROM events")}
        self.assertTrue({"cowrie.login.failed", "cowrie.login.success", "cowrie.command.input"} <= ssh)
        http = {r["event_type"] for r in self.query("SELECT DISTINCT event_type FROM deception_events")}
        self.assertTrue({"http.login.failed", "http.login.accepted", "decoy.accessed", "decoy.downloaded",
                         "http.probe.suspicious"} <= http, http)
        raw = (self.logs / "http_events.json").read_text()
        self.assertNotIn("Harbor#2026", raw)
        self.assertNotIn("wrong0", raw)

    def test_duplicate_events_are_not_imported_twice(self):
        before = (self.query("SELECT COUNT(*) n FROM events")[0]["n"], self.query("SELECT COUNT(*) n FROM deception_events")[0]["n"])
        run("backend.collectors.collector", self.env)
        run("backend.deception.deception_engine", self.env)
        after = (self.query("SELECT COUNT(*) n FROM events")[0]["n"], self.query("SELECT COUNT(*) n FROM deception_events")[0]["n"])
        self.assertEqual(before, after)

    def test_repeated_failed_login_threshold_per_session(self):
        http = self.query("SELECT evidence FROM deception_assessments")
        rules = {e["rule"] for row in http for e in json.loads(row["evidence"] or "[]")}
        self.assertIn("http_failed_multiple", rules, "3 failed portal logins in one session")
        self.assertNotIn("http_failed_single", rules, "the +15 replaces the +5")
        single = self.query("SELECT evidence FROM risk_assessments WHERE session_id = 'hydra0000001'")[0]
        self.assertEqual([e["rule"] for e in json.loads(single["evidence"])], ["failed_single"])

    def test_cross_session_repeated_failures_use_the_same_threshold(self):
        hydra = self.attacker("10.0.0.5")
        self.assertEqual(hydra["rules"].get("failed_multiple"), 15, hydra["rules"])
        self.assertNotIn("failed_single", hydra["rules"])

    def test_failed_login_tiers_never_stack(self):
        brute = self.attacker("10.0.0.6")
        self.assertEqual(brute["rules"], {"failed_burst": 25}, "single +5 must not be added to the brute force +25")
        self.assertEqual(brute["risk_score"], 25)
        self.assertEqual(brute["risk_level"], "Medium")

    def test_scores_capped_and_classified(self):
        from backend.detection.risk_config import level_for

        for row in self.query("SELECT risk_score, risk_level FROM attacker_risk"):
            self.assertLessEqual(row["risk_score"], 100)
            self.assertEqual(level_for(row["risk_score"]), row["risk_level"])
        insider = self.attacker("10.0.0.7")
        self.assertIn("ssh_decoy_access", insider["rules"])
        self.assertIn("credential_access", insider["rules"])
        self.assertEqual(insider["risk_score"], min(100, sum(insider["rules"].values())))

    def test_gateway_attribution(self):
        matched = self.query("SELECT source_ip, gateway_ip FROM sessions WHERE session_id = 'gwmatched001'")[0]
        self.assertEqual((matched["source_ip"], matched["gateway_ip"]), ("203.0.113.50", GATEWAY_LAB_IP))
        self.assertTrue(self.query("SELECT 1 FROM attacker_risk WHERE source_ip = '203.0.113.50'"))
        reused = self.query("SELECT session_count, factors FROM attacker_risk WHERE source_ip = ?", (GATEWAY_LAB_IP,))
        self.assertEqual(reused[0]["session_count"], 1,
                         "only the earlier lab client is scored; the unmatched gateway session is not an attacker")
        self.assertNotIn("gwpending001", reused[0]["factors"])
        self.assertIn("waiting for gateway attribution", self.outputs["backend.detection.attacker_risk"])
        listing = self.app().test_client().get("/api/attackers").get_json()["items"]
        pending = [a for a in listing if a["kind"] == "pending_attribution"]
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["source_ip"], GATEWAY_LAB_IP)
        self.assertEqual(pending[0]["session_ids"], ["gwpending001"])
        self.assertEqual(pending[0]["id"], f"pending:{GATEWAY_LAB_IP}")


class HistoryNotificationTests(PipelineFixture):
    def test_before_and_after_history_and_terminal_update(self):
        first = self.query("SELECT * FROM attacker_risk_history WHERE source_ip = '127.0.0.1' ORDER BY id")
        self.assertTrue(first)
        self.assertIsNone(first[0]["previous_score"])
        self.assertTrue(first[0]["explanation"].startswith("First assessment"))
        before = self.attacker("127.0.0.1")["risk_score"]

        # The attacker now uses the planted key: one new stored event.
        self.client.get("/api/v1/integrations/status", headers={"X-API-Key": KEY})
        for module in STEPS[2:]:
            out = run(module, self.env)
        latest = self.query("SELECT * FROM attacker_risk_history WHERE source_ip = '127.0.0.1' ORDER BY id DESC")[0]
        self.assertEqual(latest["previous_score"], before)
        self.assertEqual(latest["score_change"], latest["risk_score"] - before)
        self.assertEqual(latest["trigger_rule"], "honeytoken")
        self.assertEqual(latest["trigger_event_type"], "honeytoken.triggered")
        self.assertTrue(latest["trigger_session_id"].startswith("HTTP_"))
        self.assertIn("fake API key", latest["explanation"])
        self.assertEqual(json.loads(latest["rules_added"])[0], {"rule": "honeytoken", "points": 30})
        updates = (self.logs / "risk_updates.log").read_text()
        self.assertIn("[CYBERTRAP RISK UPDATE]", updates)
        self.assertIn("Event:          honeytoken.triggered", updates)
        self.assertNotIn(KEY, updates)
        self.assertNotIn("Harbor#2026", updates)
        # Unchanged evidence: no new history row, no new terminal block.
        size = (self.logs / "risk_updates.log").stat().st_size
        rows = len(self.query("SELECT * FROM attacker_risk_history"))
        run("backend.detection.attacker_risk", self.env)
        self.assertEqual(len(self.query("SELECT * FROM attacker_risk_history")), rows)
        self.assertEqual((self.logs / "risk_updates.log").stat().st_size, size)
        alert = self.query("SELECT * FROM notifications WHERE event_type = 'honeytoken.triggered'")
        self.assertEqual(len(alert), 1)
        self.assertIsNotNone(json.loads(alert[0]["details"]).get("risk_score"))

    def test_notifications_for_important_events_only(self):
        notes = self.query("SELECT * FROM notifications")
        titles = {n["title"] for n in notes}
        self.assertIn("Repeated failed logins", titles)
        self.assertIn("Suspicious SSH command", titles)
        self.assertIn("Suspicious HTTP request", titles)
        self.assertIn("HTTP decoy accessed", titles)
        self.assertIn("HTTP decoy downloaded", titles)
        self.assertNotIn("New SSH connection", titles)
        self.assertNotIn("SSH login failed", titles)
        repeated = [n for n in notes if n["title"] == "Repeated failed logins"]
        self.assertEqual(len({n["source_ip"] for n in repeated}), len(repeated), "one per attacker and tier")
        for note in notes:
            self.assertNotIn(KEY, note["details"] or "")
            self.assertNotEqual(note["source_ip"], GATEWAY_LAB_IP + "x")
        gw = [n for n in notes if n["session_id"] == "gwmatched001"]
        self.assertTrue(all(n["source_ip"] == "203.0.113.50" for n in gw))
        count = len(notes)
        run("backend.notifications", self.env)
        self.assertEqual(len(self.query("SELECT * FROM notifications")), count, "no duplicates on re-run")

    def test_notification_read_status_and_api_redaction(self):
        client = self.app().test_client()
        listing = client.get("/api/notifications").get_json()
        target = listing["items"][-1]
        unread = listing["unread"]
        self.assertEqual(client.post("/api/notifications/read", json={"ids": [target["id"]]}).get_json()["updated"], 1)
        after = client.get("/api/notifications").get_json()
        self.assertEqual(after["unread"], unread - 1)
        self.assertTrue(next(i for i in after["items"] if i["id"] == target["id"])["read"])
        session = client.get("/api/sessions/insider00001").get_json()
        self.assertNotIn(KEY, json.dumps(session))
        self.assertIn("[HT-001 redacted]", json.dumps(session))
        events = client.get("/api/events?q=insider00001&limit=200").get_json()
        self.assertNotIn(KEY, json.dumps(events))
        changes = client.get("/api/risk/changes").get_json()["items"]
        self.assertTrue(changes and all("explanation" in c for c in changes))
        report = client.get("/api/reports/summary/export?format=csv")
        self.assertEqual(report.status_code, 200)
        text = report.get_data(as_text=True)
        self.assertIn("risk_changes", text)
        self.assertIn("deception", text)
        self.assertNotIn(KEY, text)
        dashboard = client.get("/api/dashboard").get_json()["stats"]
        for key in ("decoy_accesses", "decoy_downloads", "critical_risk_sessions", "high_only_sessions"):
            self.assertIn(key, dashboard)


class GatewayModeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / "ingress.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_lan_allowlist(self):
        gw = gateway.Gateway(gateway.parse_allowed("192.168.1.11"), {}, self.log)
        self.assertEqual(gw.mode, "lan")
        self.assertIsNone(gw.admit("192.168.1.11"))
        self.assertEqual(gw.admit("8.8.8.8"), "not in ALLOWED_CLIENTS")

    def test_public_mode_admits_internet_clients_with_limits(self):
        gw = gateway.Gateway(None, {}, self.log, max_per_client=2, max_new_per_minute=3, max_total=4,
                             denied=gateway.parse_denied("198.51.100.0/24"))
        self.assertEqual(gw.mode, "public")
        self.assertIsNone(gw.admit("203.0.113.7"))
        self.assertEqual(gw.admit("198.51.100.4"), "in DENY_CLIENTS")
        gw.active["203.0.113.7"] = 2
        self.assertEqual(gw.admit("203.0.113.7"), "too many concurrent connections")
        gw.active["203.0.113.8"] = 2
        self.assertEqual(gw.admit("203.0.113.9"), "gateway connection limit reached")
        gw.active.clear()
        for _ in range(3):
            self.assertIsNone(gw.admit("203.0.113.10"))
        self.assertEqual(gw.admit("203.0.113.10"), "too many new connections per minute")
        self.assertEqual(gw.admit("not-an-ip"), "not in ALLOWED_CLIENTS")
        with self.assertRaises(ValueError):
            gateway.check_upstreams_private({"HTTP": ("8.8.8.8", 80)})


FAKE_TOOL = """#!/usr/bin/env bash
echo "$(basename "$0") $*" >> "{log}"
{body}
"""


@unittest.skipUnless(shutil.which("bash"), "bash is required")
class RemoteAccessScriptTests(unittest.TestCase):
    LAN = "192.168.1.25"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.state = base / "state"
        self.bin = base / "bin"
        self.bin.mkdir()
        self.docker = base / "docker"
        shutil.copy(ROOT / "tests" / "fixtures" / "fake_docker.sh", self.docker)
        self.docker.chmod(0o755)
        self.calls = base / "tools.log"
        self.tool("iptables", "exit 0")
        for name, value in (("net/cybertrap_lab", "true\n"),):
            (self.state / "net").mkdir(parents=True, exist_ok=True)
            (self.state / name).write_text(value)
        for name in ("cybertrap_cowrie", "cybertrap_http"):
            folder = self.state / "ctr" / name
            folder.mkdir(parents=True)
            (folder / "running").write_text("true\n")
            (folder / "networks").write_text("cybertrap_lab \n")
            (folder / "ports").write_text("")

    def tearDown(self):
        self.tmp.cleanup()

    def tool(self, name, body):
        path = self.bin / name
        path.write_text(FAKE_TOOL.format(log=self.calls, body=body))
        path.chmod(0o755)
        return path

    def run_script(self, *args, stdin="", script="remote_access.sh", extra=None):
        env = {**os.environ, "DOCKER": str(self.docker), "FD_STATE": str(self.state),
               "CYBERTRAP_LOG_DIR": str(self.state / "logs"), "REMOTE_CONFIG": str(self.state / "remote.env"),
               "IPTABLES": str(self.bin / "iptables"), "CYBERTRAP_LOCAL_IPS": f"127.0.0.1 {self.LAN}",
               "CYBERTRAP_LAN_IFACE": "wlo1",
               "PATH": f"{self.bin}:{os.environ['PATH']}", **(extra or {})}
        result = subprocess.run(["bash", str(ROOT / "scripts" / script), *args], cwd=ROOT, env=env,
                                input=stdin, capture_output=True, text=True, timeout=60)
        return result.returncode, ANSI.sub("", result.stdout + result.stderr)

    def docker_calls(self):
        log = self.state / "calls.log"
        return log.read_text().splitlines() if log.exists() else []

    def config(self):
        path = self.state / "remote.env"
        return dict(line.split("=", 1) for line in path.read_text().splitlines()) if path.exists() else {}

    def test_public_mode_needs_typed_confirmation(self):
        code, out = self.run_script("enable-public", "--lan-ip", self.LAN, stdin="yes\n")
        self.assertNotEqual(code, 0)
        self.assertIn("Not confirmed", out)
        self.assertFalse([c for c in self.docker_calls() if " create " in c + " "])
        self.assertFalse(self.config())

    def test_enable_and_disable_public_mode(self):
        code, out = self.run_script("enable-public", "--lan-ip", self.LAN, stdin="PUBLIC\n")
        self.assertEqual(code, 0, out)
        create = next(c for c in self.docker_calls() if c.startswith("docker create"))
        self.assertIn("ACCESS_MODE=public", create)
        self.assertIn(f"-p {self.LAN}:2222:2222 -p {self.LAN}:8080:8080", create)
        self.assertNotIn("0.0.0.0", create)
        self.assertNotIn("5173", create)
        self.assertNotIn("5000", create)
        self.assertIn("MAX_TOTAL_CONN=", create)
        ports = (self.state / "ctr" / "cybertrap_ingress" / "ports").read_text().split()
        self.assertEqual(sorted(p.split("|")[1] for p in ports), ["2222", "8080"])
        self.assertEqual(self.config()["MODE"], "public")
        # LAN mode cannot be switched on while public mode is active.
        code, out = self.run_script("enable", "--lan-ip", self.LAN, "--client", "192.168.1.11")
        self.assertNotEqual(code, 0)
        self.assertIn("disable-public", out)
        code, out = self.run_script("status")
        self.assertIn("Mode: PUBLIC", out)
        code, out = self.run_script("disable-public")
        self.assertEqual(code, 0, out)
        self.assertFalse((self.state / "ctr" / "cybertrap_ingress").exists())
        self.assertFalse(self.config())
        self.assertIn("port forwarding", out)
        # Lab network and honeypots are never removed.
        self.assertFalse([c for c in self.docker_calls() if "network rm" in c or "rm -f cybertrap_cowrie" in c])

    def test_lan_mode_still_works_and_disable_public_leaves_it(self):
        code, out = self.run_script("enable", "--lan-ip", self.LAN, "--client", "192.168.1.11")
        self.assertEqual(code, 0, out)
        create = next(c for c in self.docker_calls() if c.startswith("docker create"))
        self.assertIn("ACCESS_MODE=lan", create)
        self.assertIn("ALLOWED_CLIENTS=192.168.1.11", create)
        self.assertEqual(self.config()["MODE"], "lan")
        self.assertTrue(any("DOCKER-USER" in line for line in self.calls.read_text().splitlines()), "LAN firewall rules")
        code, out = self.run_script("disable-public")
        self.assertEqual(code, 0)
        self.assertIn("Public mode is not enabled", out)
        self.assertTrue((self.state / "ctr" / "cybertrap_ingress").exists(), "LAN gateway untouched")

    def test_public_mode_refuses_public_or_foreign_addresses(self):
        for address in ("0.0.0.0", "8.8.8.8", "192.168.1.99"):
            code, out = self.run_script("enable-public", "--lan-ip", address, "--yes")
            self.assertNotEqual(code, 0, address)
        self.assertFalse([c for c in self.docker_calls() if " create " in c + " "])

    def test_public_mode_refuses_when_dashboard_is_exposed(self):
        self.tool("ss", 'echo "LISTEN 0 511 0.0.0.0:5173 0.0.0.0:*"')
        code, out = self.run_script("enable-public", "--lan-ip", self.LAN, "--yes")
        self.assertNotEqual(code, 0)
        self.assertIn("Administrator service", out)
        self.assertFalse([c for c in self.docker_calls() if " create " in c + " "])

    def test_public_ip_diagnostics(self):
        self.tool("ip", """case "$*" in
  "-o -4 addr show") printf '1: lo    inet 127.0.0.1/8 scope host lo\\n2: wlo1    inet 192.168.1.25/24 brd x\\n3: docker0    inet 172.17.0.1/16 x\\n';;
  "route show default") echo "default via 192.168.1.1 dev wlo1 proto dhcp";;
  "-o -4 addr show dev wlo1") echo "2: wlo1    inet 192.168.1.25/24 brd x";;
esac""")
        self.tool("curl", 'echo "100.72.14.9"')
        code, out = self.run_script(script="public_ip_check.sh", extra={"IP_CMD": str(self.bin / "ip"),
                                                                         "CURL": str(self.bin / "curl")})
        self.assertEqual(code, 0, out)
        self.assertIn("CGNAT", out)
        data = json.loads((self.state / "logs" / "public_ip.json").read_text())
        self.assertEqual(data["public_ip"], "100.72.14.9")
        self.assertEqual(data["public_ip_class"], "cgnat-shared")
        self.assertEqual(data["lan_ip"], "192.168.1.25")
        self.assertEqual(data["router"], "192.168.1.1")
        self.assertFalse(data["reachable_verified"])
        self.tool("curl", 'echo "81.2.69.160"')  # test value for a publicly routable address
        code, out = self.run_script(script="public_ip_check.sh", extra={"IP_CMD": str(self.bin / "ip"),
                                                                         "CURL": str(self.bin / "curl")})
        data = json.loads((self.state / "logs" / "public_ip.json").read_text())
        self.assertEqual(data["public_ip_class"], "public")
        self.assertIn("WAN IPv4", out)
        self.assertNotIn("reachable from the internet", out.replace("does NOT mean", ""))
        code, out = self.run_script("--offline", script="public_ip_check.sh", extra={"IP_CMD": str(self.bin / "ip"),
                                                                                     "CURL": str(self.bin / "curl")})
        self.assertEqual(json.loads((self.state / "logs" / "public_ip.json").read_text())["public_ip"], None)


@unittest.skipUnless(shutil.which("bash"), "bash is required")
class LivePipelineControlTests(unittest.TestCase):
    """start / status / stop of scripts/live_pipeline.sh with a stub analysis step."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.project = Path(self.tmp.name) / "CyberTrap"
        (self.project / "scripts").mkdir(parents=True)
        for name in ("live_pipeline.sh", "common.sh"):
            shutil.copy(ROOT / "scripts" / name, self.project / "scripts" / name)
        runner = self.project / "run_pipeline.sh"
        runner.write_text("#!/usr/bin/env bash\necho RESULT stub run\n"
                          "printf '[CYBERTRAP RISK UPDATE]\\n  !!! WARNING: 10.0.0.9 reached HIGH risk.\\n\\n' >> logs/risk_updates.log\n")
        runner.chmod(0o755)

    def tearDown(self):
        subprocess.run(["bash", "scripts/live_pipeline.sh", "stop"], cwd=self.project, capture_output=True,
                       env={**os.environ, "DOCKER": "true"}, timeout=60)
        self.tmp.cleanup()

    def sh(self, *args):
        result = subprocess.run(["bash", "scripts/live_pipeline.sh", *args], cwd=self.project, capture_output=True,
                                text=True, env={**os.environ, "DOCKER": "true", "INTERVAL": "2"}, timeout=60)
        return result.returncode, ANSI.sub("", result.stdout + result.stderr)

    def test_start_status_logs_stop(self):
        code, out = self.sh("status")
        self.assertIn("NOT running", out)
        code, out = self.sh("start", "--no-export")
        self.assertEqual(code, 0, out)
        deadline = time.time() + 20
        status = {}
        while time.time() < deadline:
            try:
                status = json.loads((self.project / "logs" / "live_pipeline.status").read_text())
            except (OSError, ValueError):
                status = {}
            if status.get("last_run_at"):
                break
            time.sleep(0.5)
        self.assertTrue(status.get("last_run_at"), status)
        code, out = self.sh("status")
        self.assertIn("RUNNING", out)
        code, out = self.sh("start")
        self.assertIn("Already running", out)
        code, out = self.sh("logs")
        self.assertIn("analysed: RESULT stub run", out)
        code, out = self.sh("stop")
        self.assertEqual(code, 0, out)
        self.assertIn("stopped", out)
        self.assertEqual(json.loads((self.project / "logs" / "live_pipeline.status").read_text())["state"], "stopped")
        code, out = self.sh("status")
        self.assertIn("NOT running", out)


if __name__ == "__main__":
    unittest.main()
