"""
LAN ingress gateway (honeypot/ingress/gateway.py): allowlist, byte-for-byte
forwarding, connection log used for source-IP preservation, rate limits.

Runs entirely on the loopback interface. 127.0.0.2 acts as a non-approved
client (Linux routes all of 127.0.0.0/8 to loopback).

Run from the project root:
    python3 -m unittest tests.test_ingress_gateway -v
"""

import asyncio
import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "honeypot" / "ingress"))

import gateway  # noqa: E402


def loopback_alias_available():
    try:
        probe = socket.socket()
        probe.bind(("127.0.0.2", 0))
        probe.close()
        return True
    except OSError:
        return False


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / "ingress.json"

    def tearDown(self):
        self.tmp.cleanup()

    def records(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_allowlist_parsing(self):
        self.assertEqual([str(n) for n in gateway.parse_allowed("192.168.1.20, 10.0.0.0/30")],
                         ["192.168.1.20/32", "10.0.0.0/30"])
        for bad in ("", "0.0.0.0/0", "192.168.0.0/16", "not-an-ip"):
            with self.assertRaises(ValueError):
                gateway.parse_allowed(bad)
        with self.assertRaises(ValueError):
            gateway.check_upstreams_private({"SSH": ("8.8.8.8", 22)})

    def test_rate_limits(self):
        gw = gateway.Gateway(gateway.parse_allowed("127.0.0.1"), {}, self.log, max_per_client=1, max_new_per_minute=2)
        self.assertIsNone(gw.admit("127.0.0.1"))
        gw.active["127.0.0.1"] = 1
        self.assertEqual(gw.admit("127.0.0.1"), "too many concurrent connections")
        gw.active["127.0.0.1"] = 0
        self.assertIsNone(gw.admit("127.0.0.1"))
        self.assertEqual(gw.admit("127.0.0.1"), "too many new connections per minute")
        self.assertEqual(gw.admit("10.9.9.9"), "not in ALLOWED_CLIENTS")
        self.assertIsNone(gateway.Gateway(gateway.parse_allowed("127.0.0.1"), {}, self.log).admit("::ffff:127.0.0.1"))

    def test_forwarding_and_connection_log(self):
        asyncio.run(self._forwarding())

    async def _forwarding(self):
        seen = {}

        async def upstream(reader, writer):
            seen["peer"] = writer.get_extra_info("peername")
            writer.write(b"SSH-2.0-Fake_Cowrie\r\n")
            data = await reader.read(100)
            writer.write(b"echo:" + data)
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(upstream, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        gw = gateway.Gateway(gateway.parse_allowed("127.0.0.1"), {"SSH": ("127.0.0.1", port)}, self.log)
        servers = await gw.serve({"SSH": 0}, host="127.0.0.1")
        gw_port = servers[0].sockets[0].getsockname()[1]

        reader, writer = await asyncio.open_connection("127.0.0.1", gw_port)
        client_port = writer.get_extra_info("sockname")[1]
        banner = await reader.readline()
        writer.write(b"hello")
        await writer.drain()
        reply = await reader.read(100)
        writer.close()
        await asyncio.sleep(0.2)

        self.assertEqual(banner, b"SSH-2.0-Fake_Cowrie\r\n")
        self.assertEqual(reply, b"echo:hello")
        records = self.records()
        opened = next(r for r in records if r["event"] == "open")
        self.assertEqual((opened["client_ip"], opened["client_port"]), ("127.0.0.1", client_port))
        # The honeypot saw the gateway's own socket: this pair is what the collector matches.
        self.assertEqual((opened["upstream_ip"], opened["upstream_port"]), seen["peer"][:2])
        closed = next(r for r in records if r["event"] == "close")
        self.assertEqual(closed["conn_key"], opened["conn_key"])
        self.assertEqual(closed["bytes_in"], 5)
        self.assertNotIn("hello", self.log.read_text(), "traffic content is never logged")

        if loopback_alias_available():
            sock = socket.socket()
            sock.bind(("127.0.0.2", 0))
            sock.setblocking(False)
            await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", gw_port))
            other_reader, other_writer = await asyncio.open_connection(sock=sock)
            data = await asyncio.wait_for(other_reader.read(100), timeout=2)
            other_writer.close()
            await asyncio.sleep(0.1)
            self.assertEqual(data, b"", "non-approved client is disconnected without reaching the honeypot")
            rejected = [r for r in self.records() if r["event"] == "rejected"]
            self.assertEqual(rejected[-1]["client_ip"], "127.0.0.2")

        for s in servers:
            s.close()
        server.close()


if __name__ == "__main__":
    unittest.main()
