"""
Lab isolation gate tests for scripts/lab_setup.sh and scripts/simulate_attack.sh.

A simulated docker CLI (tests/fixtures/fake_docker.sh) records every command,
so these tests never touch a real Docker daemon. They check that:
  * a fresh lab is created on an --internal network;
  * an existing non-internal network is rejected, and nothing is deleted,
    created or started;
  * --status reports SECURITY problems and exits 1;
  * containers on extra non-internal networks or with ports published on
    public interfaces are rejected; loopback-only publishing is allowed;
  * the attack simulator refuses to run on a non-isolated lab.

Run from the project root:
    python3 -m unittest tests.test_lab_isolation -v
"""

import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FAKE = ROOT / "tests" / "fixtures" / "fake_docker.sh"
NETWORK = "cybertrap_lab"
COWRIE = "cybertrap_cowrie"
HTTP = "cybertrap_http"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
CHANGES = (" network create", " network rm", " rm ", " run ", " start ", " pull ", " build ")


@unittest.skipUnless(shutil.which("bash"), "bash is required for the lab script tests")
class LabIsolationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.state = base / "state"
        self.docker = base / "docker"
        shutil.copy(FAKE, self.docker)
        self.docker.chmod(self.docker.stat().st_mode | stat.S_IXUSR)

    def tearDown(self):
        self.tmp.cleanup()

    # ------------------------------------------------------------ helpers
    def network(self, name, internal):
        (self.state / "net").mkdir(parents=True, exist_ok=True)
        (self.state / "net" / name).write_text("true\n" if internal else "false\n")

    def container(self, name, networks, ports=""):
        folder = self.state / "ctr" / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "running").write_text("true\n")
        (folder / "networks").write_text(" ".join(networks) + " \n")
        (folder / "ports").write_text(ports)

    def image(self, name):
        (self.state / "img").mkdir(parents=True, exist_ok=True)
        (self.state / "img" / name).touch()

    def run_script(self, script, *args):
        env = {**os.environ, "DOCKER": str(self.docker), "FD_STATE": str(self.state),
               "CYBERTRAP_LOG_DIR": str(self.state / "logs"), "REMOTE_CONFIG": str(self.state / "remote.env")}
        result = subprocess.run(
            ["bash", str(ROOT / "scripts" / script), *args],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
        )
        return result.returncode, ANSI.sub("", result.stdout + result.stderr)

    def calls(self):
        log = self.state / "calls.log"
        return log.read_text().splitlines() if log.exists() else []

    def changing_calls(self):
        return [c for c in self.calls() if any(word in c + " " for word in CHANGES)]

    def isolated_lab(self):
        self.network(NETWORK, internal=True)
        self.container(COWRIE, [NETWORK])
        self.container(HTTP, [NETWORK])
        self.image("cybertrap_http_image")
        self.image("cybertrap_client")

    # -------------------------------------------------------------- tests
    def test_fresh_lab_uses_internal_network(self):
        code, output = self.run_script("lab_setup.sh")
        self.assertEqual(code, 0, output)
        self.assertIn(f"docker network create --internal {NETWORK}", self.calls())
        self.assertIn("Lab ready and isolated", output)
        self.assertNotIn("SECURITY", output)

    def test_existing_non_internal_network_is_rejected_without_changes(self):
        self.network(NETWORK, internal=False)
        code, output = self.run_script("lab_setup.sh")
        self.assertEqual(code, 1)
        self.assertIn("not internal", output)
        self.assertEqual(self.changing_calls(), [], "no network or container may be created, started or deleted")
        self.assertTrue((self.state / "net" / NETWORK).exists(), "existing network must not be deleted")

    def test_status_reports_security_problem(self):
        self.network(NETWORK, internal=False)
        code, output = self.run_script("lab_setup.sh", "--status")
        self.assertEqual(code, 1)
        self.assertIn("[SECURITY]", output)
        self.assertEqual(self.changing_calls(), [])

    def test_status_ok_for_isolated_lab(self):
        self.isolated_lab()
        code, output = self.run_script("lab_setup.sh", "--status")
        self.assertEqual(code, 0, output)
        self.assertIn(f"{COWRIE} is isolated", output)
        self.assertIn(f"{HTTP} is isolated", output)

    def test_container_on_extra_bridge_network_is_rejected(self):
        self.isolated_lab()
        self.network("bridge", internal=False)
        self.container(HTTP, [NETWORK, "bridge"])
        code, output = self.run_script("lab_setup.sh")
        self.assertEqual(code, 1)
        self.assertIn("non-internal network 'bridge'", output)
        self.assertEqual(self.changing_calls(), [])
        self.assertTrue((self.state / "ctr" / HTTP).exists(), "existing container must not be deleted")

    def test_public_port_binding_is_rejected(self):
        self.isolated_lab()
        self.container(COWRIE, [NETWORK], ports="0.0.0.0|2222|2222/tcp ")
        code, output = self.run_script("lab_setup.sh", "--status")
        self.assertEqual(code, 1)
        self.assertIn("publishes 2222/tcp on all host interfaces", output)

    def test_loopback_port_binding_is_allowed(self):
        self.isolated_lab()
        self.container(COWRIE, [NETWORK], ports="127.0.0.1|2222|2222/tcp ")
        code, output = self.run_script("lab_setup.sh", "--status")
        self.assertEqual(code, 0, output)

    def test_simulator_refuses_non_isolated_lab(self):
        self.isolated_lab()
        self.network(NETWORK, internal=False)
        code, output = self.run_script("simulate_attack.sh", "all")
        self.assertEqual(code, 1)
        self.assertIn("Lab isolation check failed", output)
        self.assertFalse(any(" run " in c + " " for c in self.calls()), "no attack client may be started")


if __name__ == "__main__":
    unittest.main()
