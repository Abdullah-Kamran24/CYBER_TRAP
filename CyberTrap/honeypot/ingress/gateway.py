#!/usr/bin/env python3
"""
CyberTrap ingress gateway: the ONLY published entry point to the honeypots.

The honeypots stay on the INTERNAL Docker network cybertrap_lab. This small
TCP forwarder is the only component a client can reach. Two modes
(ACCESS_MODE):

  lan     (default) accepts connections only from ALLOWED_CLIENTS (the
          approved demo laptop); everything else is closed and logged as
          "rejected".
  public  accepts any internet client (no VPN, account or allowlist needed),
          still subject to the per-client and total connection limits below.
          Enabled only by `scripts/remote_access.sh enable-public`.

In both modes it:

* limits concurrent and new connections per client, and concurrent
  connections in total (MAX_TOTAL_CONN);
* forwards only to the two fixed upstreams (Cowrie and the HTTP decoy), which
  must resolve to private lab addresses; it never proxies anywhere else;
* forwards bytes unchanged to Cowrie (SSH) or the HTTP decoy; it never parses,
  stores or alters the traffic (passwords and token values are never seen
  by this log);
* writes one JSON line per connection event to LOG_FILE so CyberTrap can map
  each honeypot session back to the real client address:
      {"event": "open", "conn_key", "service", "client_ip", "client_port",
       "upstream_ip", "upstream_port", "timestamp"}
      {"event": "close", "conn_key", "bytes_in", "bytes_out", "timestamp"}
      {"event": "rejected", "service", "client_ip", "reason", "timestamp"}

Environment:
    ACCESS_MODE            lan (default) or public
    ALLOWED_CLIENTS        lan mode only, required, e.g. "192.168.1.20" (comma separated)
    DENY_CLIENTS           optional, addresses/ranges always refused (both modes)
    MAX_TOTAL_CONN         default 200 (all clients together)
    SSH_LISTEN_PORT        default 2222
    HTTP_LISTEN_PORT       default 8080
    SSH_UPSTREAM           default cybertrap_cowrie:2222
    HTTP_UPSTREAM          default cybertrap_http:8080
    LOG_FILE               default /var/log/cybertrap/ingress.json
    MAX_CONN_PER_CLIENT    default 20
    MAX_NEW_PER_MINUTE     default 120
    IDLE_TIMEOUT           seconds, default 900
"""

import asyncio
import ipaddress
import json
import os
import signal
import socket
import sys
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

BUFFER = 65536


def now():
    return datetime.now(timezone.utc).isoformat()


def parse_allowed(value):
    networks = []
    for item in (value or "").split(","):
        item = item.strip()
        if not item:
            continue
        network = ipaddress.ip_network(item, strict=False)
        if network.num_addresses > 256:
            raise ValueError(f"{item}: allow single demo devices or a range of at most 256 addresses")
        networks.append(network)
    if not networks:
        raise ValueError("ALLOWED_CLIENTS is empty: refusing to accept any client")
    return networks


def parse_denied(value):
    """Optional block list (any size); empty means nothing is blocked."""
    return [ipaddress.ip_network(item.strip(), strict=False) for item in (value or "").split(",") if item.strip()]


def parse_upstream(value):
    host, _, port = value.rpartition(":")
    if not host or not port.isdigit():
        raise ValueError(f"invalid upstream {value!r}, expected host:port")
    return host, int(port)


class Gateway:
    """allowed=None means public mode: every client is admitted, subject to the limits."""

    def __init__(self, allowed, upstreams, log_file, max_per_client=20, max_new_per_minute=120, idle_timeout=900,
                 max_total=200, denied=None):
        self.allowed = allowed
        self.denied = denied or []
        self.max_total = max_total
        self.upstreams = upstreams  # service -> (host, port)
        self.log_file = Path(log_file)
        self.max_per_client = max_per_client
        self.max_new_per_minute = max_new_per_minute
        self.idle_timeout = idle_timeout
        self.active = defaultdict(int)
        self.recent = defaultdict(deque)

    def log(self, record):
        record["timestamp"] = now()
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        with self.log_file.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")

    @property
    def mode(self):
        return "public" if self.allowed is None else "lan"

    @staticmethod
    def _address(ip):
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped
        return address

    def is_allowed(self, ip):
        address = self._address(ip)
        if address is None:
            return False
        if self.allowed is None:  # public mode
            return True
        return any(address in network for network in self.allowed)

    def admit(self, ip):
        """Returns None if the client may connect, otherwise the rejection reason."""
        address = self._address(ip)
        if address is not None and any(address in network for network in self.denied):
            return "in DENY_CLIENTS"
        if not self.is_allowed(ip):
            return "not in ALLOWED_CLIENTS"
        if sum(self.active.values()) >= self.max_total:
            return "gateway connection limit reached"
        if self.active[ip] >= self.max_per_client:
            return "too many concurrent connections"
        window = self.recent[ip]
        limit = time.monotonic() - 60
        while window and window[0] < limit:
            window.popleft()
        if len(window) >= self.max_new_per_minute:
            return "too many new connections per minute"
        window.append(time.monotonic())
        if len(self.recent) > 10000:
            # Public mode: forget idle clients so memory stays bounded.
            for key in [k for k, v in self.recent.items() if not v or v[-1] < limit]:
                self.recent.pop(key, None)
                if not self.active.get(key):
                    self.active.pop(key, None)
        return None

    async def pipe(self, reader, writer, counter, key):
        try:
            while True:
                data = await asyncio.wait_for(reader.read(BUFFER), timeout=self.idle_timeout)
                if not data:
                    break
                counter[key] += len(data)
                writer.write(data)
                await writer.drain()
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except (ConnectionError, OSError):
                pass

    async def handle(self, service, client_reader, client_writer):
        peer = client_writer.get_extra_info("peername") or ("?", 0)
        client_ip, client_port = peer[0], peer[1]
        reason = self.admit(client_ip)
        if reason:
            self.log({"event": "rejected", "service": service, "client_ip": client_ip, "reason": reason})
            client_writer.close()
            return
        host, port = self.upstreams[service]
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=10)
        except (OSError, asyncio.TimeoutError) as error:
            self.log({"event": "rejected", "service": service, "client_ip": client_ip,
                      "reason": f"upstream unavailable ({type(error).__name__})"})
            client_writer.close()
            return
        local = upstream_writer.get_extra_info("sockname") or ("?", 0)
        key = uuid.uuid4().hex
        self.active[client_ip] += 1
        self.log({"event": "open", "conn_key": key, "service": service, "mode": self.mode, "client_ip": client_ip,
                  "client_port": client_port, "upstream_ip": local[0], "upstream_port": local[1]})
        counter = {"in": 0, "out": 0}
        try:
            await asyncio.gather(
                self.pipe(client_reader, upstream_writer, counter, "in"),
                self.pipe(upstream_reader, client_writer, counter, "out"),
            )
        finally:
            self.active[client_ip] -= 1
            self.log({"event": "close", "conn_key": key, "bytes_in": counter["in"], "bytes_out": counter["out"]})

    async def serve(self, ports, host="0.0.0.0"):
        servers = []
        for service, port in ports.items():
            servers.append(await asyncio.start_server(
                lambda r, w, s=service: self.handle(s, r, w), host=host, port=port, reuse_address=True,
            ))
        return servers


def check_upstreams_private(upstreams):
    """The gateway may only forward into the lab, never to a public address."""
    for service, (host, port) in upstreams.items():
        for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
            if ipaddress.ip_address(info[4][0]).is_global:
                raise ValueError(f"{service} upstream {host} resolves to a public address")


async def main():
    mode = os.environ.get("ACCESS_MODE", "lan").strip().lower()
    try:
        if mode == "public":
            allowed = None
        elif mode == "lan":
            allowed = parse_allowed(os.environ.get("ALLOWED_CLIENTS"))
        else:
            raise ValueError(f"ACCESS_MODE must be lan or public, not {mode!r}")
        denied = parse_denied(os.environ.get("DENY_CLIENTS"))
        upstreams = {
            "SSH": parse_upstream(os.environ.get("SSH_UPSTREAM", "cybertrap_cowrie:2222")),
            "HTTP": parse_upstream(os.environ.get("HTTP_UPSTREAM", "cybertrap_http:8080")),
        }
        check_upstreams_private(upstreams)
    except (ValueError, OSError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        sys.exit(2)
    gateway = Gateway(
        allowed, upstreams, os.environ.get("LOG_FILE", "/var/log/cybertrap/ingress.json"),
        int(os.environ.get("MAX_CONN_PER_CLIENT", "20")),
        int(os.environ.get("MAX_NEW_PER_MINUTE", "120")),
        int(os.environ.get("IDLE_TIMEOUT", "900")),
        int(os.environ.get("MAX_TOTAL_CONN", "200")),
        denied,
    )
    ports = {"SSH": int(os.environ.get("SSH_LISTEN_PORT", "2222")),
             "HTTP": int(os.environ.get("HTTP_LISTEN_PORT", "8080"))}
    servers = await gateway.serve(ports, os.environ.get("LISTEN_HOST", "0.0.0.0"))
    print(f"[OK] CyberTrap ingress gateway: SSH {ports['SSH']} -> {upstreams['SSH']}, "
          f"HTTP {ports['HTTP']} -> {upstreams['HTTP']}; mode {gateway.mode}; allowed clients: "
          + ("any (public mode, rate limited)" if allowed is None else ", ".join(map(str, allowed))), flush=True)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    for server in servers:
        server.close()


if __name__ == "__main__":
    asyncio.run(main())
