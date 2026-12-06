"""
Multiple-attacker simulation and second-laptop access scripts.

Uses the simulated docker CLI (tests/fixtures/fake_docker.sh) and a fake
iptables, so no real container, network or firewall rule is touched.

Run from the project root:
    python3 -m unittest tests.test_simulation -v
"""

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FAKE = ROOT / "tests" / "fixtures" / "fake_docker.sh"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
sys.path.insert(0, str(ROOT / "honeypot" / "client"))

import simulate_attack  # noqa: E402


class ProfileTests(unittest.TestCase):
    def write(self, data):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(data, handle)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_shipped_profiles_are_valid(self):
        profiles, order, limits = simulate_attack.load_profiles()
        self.assertEqual(order, ["normal", "bruteforce", "reconnaissance", "file_discovery", "http", "honeytoken"])
        self.assertEqual(profiles["reconnaissance"]["commands"],
                         ["whoami", "id", "uname -a", "pwd", "ls", "cat /etc/passwd", "ps", "netstat"])
        self.assertEqual(profiles["file_discovery"]["commands"],
                         ["find /home -type f", "cat /etc/passwd", "ls -la", "cat admin_passwords.txt", "cat /root/config.txt"])
        # Successful SSH logins use the documented Cowrie demo credentials only.
        userdb = (Path(__file__).resolve().parents[1] / "honeypot/cowrie/userdb.txt").read_text()
        for name in ("normal", "reconnaissance", "file_discovery"):
            user, password = profiles[name]["login"]
            self.assertIn(f"{user}:x:{password}", userdb)
        honeytoken = [p for _, p, _ in profiles["honeytoken"]["requests"]]
        self.assertEqual(honeytoken[-1], "/api/v1/integrations/status")
        self.assertEqual([p for _, p, _ in profiles["http"]["requests"]], ["/", "/robots.txt", "/admin", "/.env"])
        self.assertLessEqual(len(profiles["bruteforce"]["failures"]), 10)
        banners = {p.get("banner") for p in profiles.values() if p["service"] == "ssh"}
        self.assertEqual(len(banners), 4, "each SSH attacker uses its own client banner")

    def test_hard_limits_cannot_be_raised(self):
        path = self.write({
            "limits": {"max_login_attempts": 500, "min_attempt_interval_seconds": 0.01, "max_commands": 999},
            "profiles": {"flood": {"service": "ssh", "banner": "SSH-2.0-x",
                                   "failures": [["root", str(i)] for i in range(50)], "max_attempts": 50,
                                   "attempt_interval": 0, "login": ["root", "x"],
                                   "commands": ["ls"] * 100}},
        })
        profiles, _, limits = simulate_attack.load_profiles(path)
        self.assertEqual(limits["max_login_attempts"], 10)
        self.assertEqual(limits["min_attempt_interval_seconds"], 0.5)
        flood = profiles["flood"]
        self.assertLessEqual(len(flood["failures"]) + 1, 10)
        self.assertEqual(flood["attempt_interval"], 0.5)
        self.assertEqual(len(flood["commands"]), 25)

    def test_invalid_profiles_rejected(self):
        bad_requests = self.write({"profiles": {"x": {"service": "http", "requests": [["DELETE", "/"]]}}})
        with self.assertRaises(ValueError):
            simulate_attack.load_profiles(bad_requests)
        bad_command = self.write({"profiles": {"x": {"service": "ssh", "commands": ["ls\nrm -rf /"]}}})
        with self.assertRaises(ValueError):
            simulate_attack.load_profiles(bad_command)

    def test_public_targets_refused(self):
        with self.assertRaises(SystemExit):
            simulate_attack.ensure_lab_target("8.8.8.8")
        self.assertEqual(simulate_attack.ensure_lab_target("127.0.0.1"), "127.0.0.1")


@unittest.skipUnless(shutil.which("bash"), "bash is required")
class ScriptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.state = base / "state"
        self.logs = base / "logs"
        self.docker = base / "docker"
        self.iptables = base / "iptables"
        shutil.copy(FAKE, self.docker)
        self.docker.chmod(self.docker.stat().st_mode | stat.S_IXUSR)
        self.iptables.write_text(f'#!/usr/bin/env bash\necho "iptables $*" >> "{base}/iptables.log"\nexit 0\n')
        self.iptables.chmod(0o755)
        self.base = base
        (self.state / "net").mkdir(parents=True)
        (self.state / "net" / "cybertrap_lab").write_text("true\n")
        for name in ("cybertrap_cowrie", "cybertrap_http"):
            folder = self.state / "ctr" / name
            folder.mkdir(parents=True)
            (folder / "running").write_text("true\n")
            (folder / "networks").write_text("cybertrap_lab \n")
            (folder / "ports").write_text("")

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, script, *args):
        env = {**os.environ, "DOCKER": str(self.docker), "FD_STATE": str(self.state),
               "CYBERTRAP_LOG_DIR": str(self.logs), "REMOTE_CONFIG": str(self.base / "remote.env"),
               "IPTABLES": str(self.iptables), "CYBERTRAP_LOCAL_IPS": "192.168.1.10",
               "CYBERTRAP_LAN_IFACE": "wlp2s0"}
        result = subprocess.run(["bash", str(ROOT / "scripts" / script), *args], cwd=ROOT, env=env,
                                capture_output=True, text=True, timeout=120)
        return result.returncode, ANSI.sub("", result.stdout + result.stderr)

    def calls(self):
        log = self.state / "calls.log"
        return log.read_text().splitlines() if log.exists() else []

    def manifest(self):
        path = self.logs / "lab_manifest.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    # ------------------------------------------------ simulate_attackers.sh

    def test_four_attackers_get_ids_profiles_and_distinct_ips(self):
        code, output = self.run_script("simulate_attackers.sh", "--count", "4")
        self.assertEqual(code, 0, output)
        runs = [c for c in self.calls() if " run --rm " in c]
        self.assertEqual(len(runs), 4)
        self.assertTrue(all("--network cybertrap_lab" in c for c in runs))
        profiles = [re.search(r"--profile (\S+)", c).group(1) for c in runs]
        self.assertEqual(profiles, ["normal", "bruteforce", "reconnaissance", "file_discovery"])
        attackers = [r for r in self.manifest() if r["type"] == "attacker"]
        self.assertEqual(len({r["attacker_id"] for r in attackers}), 4)
        self.assertEqual(len({r["source_ip"] for r in attackers}), 4)
        statuses = [r.get("status") for r in self.manifest() if r["type"] == "run"]
        self.assertEqual(statuses, ["running", "completed"])
        self.assertIn("Distinct source IPs reported by the attackers: 4 of 4", output)

    def test_single_profile_and_validation(self):
        code, _ = self.run_script("simulate_attackers.sh", "--profile", "http", "--count", "2")
        self.assertEqual(code, 0)
        runs = [c for c in self.calls() if " run --rm " in c]
        self.assertEqual([re.search(r"--profile (\S+)", c).group(1) for c in runs], ["http", "http"])
        code, output = self.run_script("simulate_attackers.sh", "--profile", "ddos")
        self.assertEqual(code, 1)
        self.assertIn("Unknown profile", output)
        code, output = self.run_script("simulate_attackers.sh", "--count", "50")
        self.assertEqual(code, 1)
        self.assertIn("between 1 and 12", output)

    def test_attackers_refuse_non_isolated_lab(self):
        (self.state / "net" / "cybertrap_lab").write_text("false\n")
        code, output = self.run_script("simulate_attackers.sh")
        self.assertEqual(code, 1)
        self.assertIn("Lab isolation check failed", output)
        self.assertFalse([c for c in self.calls() if " run " in c + " "])

    # ------------------------------------------------ remote_access.sh

    def test_remote_access_refuses_unsafe_addresses(self):
        for lan in ("0.0.0.0", "8.8.8.8", "127.0.0.1"):
            code, output = self.run_script("remote_access.sh", "enable", "--lan-ip", lan, "--client", "192.168.1.20")
            self.assertEqual(code, 1, lan)
            self.assertIn("not a private LAN IPv4 address", output)
        code, output = self.run_script("remote_access.sh", "enable", "--lan-ip", "192.168.1.55", "--client", "192.168.1.20")
        self.assertIn("not assigned to this machine", output)
        code, output = self.run_script("remote_access.sh", "enable", "--lan-ip", "192.168.1.10", "--client", "203.0.113.9")
        self.assertIn("must be the private LAN IPv4", output)
        self.assertFalse([c for c in self.calls() if " create --name " in c])

    def test_remote_access_enable_status_disable(self):
        code, output = self.run_script("remote_access.sh", "enable", "--lan-ip", "192.168.1.10", "--client", "192.168.1.20")
        self.assertEqual(code, 0, output)
        gateway = self.state / "ctr" / "cybertrap_ingress"
        self.assertEqual(gateway.joinpath("ports").read_text().split(),
                         ["192.168.1.10|2222|2222/tcp", "192.168.1.10|8080|8080/tcp"])
        self.assertEqual(gateway.joinpath("networks").read_text().split(), ["cybertrap_ingress", "cybertrap_lab"])
        create = next(c for c in self.calls() if " create --name " in c)
        self.assertIn("ALLOWED_CLIENTS=192.168.1.20", create)
        self.assertIn("--cap-drop ALL", create)
        self.assertIn("--read-only", create)
        # The honeypots themselves stay untouched and internal.
        for name in ("cybertrap_cowrie", "cybertrap_http"):
            self.assertEqual((self.state / "ctr" / name / "networks").read_text().split(), ["cybertrap_lab"])
        self.assertEqual((self.state / "net" / "cybertrap_lab").read_text().strip(), "true")
        rules = (self.base / "iptables.log").read_text()
        self.assertEqual(rules.count("-j DROP"), 2)
        self.assertIn("! -s 192.168.1.20", rules)
        remote = [r for r in self.manifest() if r["type"] == "attacker"]
        self.assertEqual(remote[0]["source_ip"], "192.168.1.20")

        code, output = self.run_script("lab_setup.sh", "--status")
        self.assertEqual(code, 0, output)
        self.assertIn("follows the approved design", output)

        # Tampering: the gateway publishing on all interfaces is a security failure.
        gateway.joinpath("ports").write_text("0.0.0.0|2222|2222/tcp ")
        code, output = self.run_script("simulate_attackers.sh", "--count", "1")
        self.assertEqual(code, 1)
        self.assertIn("not on the approved LAN IP", output)

        code, output = self.run_script("remote_access.sh", "disable")
        self.assertEqual(code, 0, output)
        self.assertFalse(gateway.exists())
        self.assertTrue((self.state / "ctr" / "cybertrap_cowrie").exists(), "honeypots are never removed")
        self.assertFalse((self.base / "remote.env").exists())


if __name__ == "__main__":
    unittest.main()
