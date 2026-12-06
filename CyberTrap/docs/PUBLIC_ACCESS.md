# Public internet access to the honeypots (optional)

Public mode lets **ordinary internet users** reach the two honeypots. They need no VPN, no
Tailscale, no CyberTrap account, no approved device and no domain name. They connect to the
**public IPv4 address** of Laptop 1's internet connection:

```text
HTTP portal:  http://YOUR_PUBLIC_IP:8080
SSH:          ssh -p 2222 root@YOUR_PUBLIC_IP
```

`YOUR_PUBLIC_IP` is a placeholder. Use the address that `./scripts/remote_access.sh public-ip`
shows. CyberTrap never makes one up.

Public mode is **off** until the administrator runs `enable-public` and types `PUBLIC`.
LAN mode (one approved laptop) is unchanged and still the default for demonstrations.

## What becomes public, and what never does

| Service | Port | Public mode |
|---|---:|---|
| HTTP honeypot (fake Corvane portal) | 8080 | reachable (through the ingress gateway) |
| Cowrie SSH honeypot (fake shell) | 2222 | reachable (through the ingress gateway) |
| React dashboard | 5173 | **private** (127.0.0.1 only; Vite refuses other addresses) |
| Flask backend | 5000 | **private** (127.0.0.1 only; API rejects non-loopback clients) |
| SQLite database | file | **private** (never served) |
| Real Ubuntu SSH | 22 | **private** (never published or forwarded by CyberTrap) |
| Docker management | socket | **private** |

* Cowrie and the HTTP portal stay on the **internal** Docker network `cybertrap_lab`
  (no route to the internet). Only the `cybertrap_ingress` gateway publishes ports, and only
  8080 and 2222, and only on Laptop 1's **LAN IP**. It never uses `0.0.0.0`. The router forwards
  the public ports to that LAN IP.
* The gateway forwards bytes to two fixed upstreams (Cowrie and the portal), which must be
  private lab addresses. It is not a proxy to anywhere else.
* Limits in public mode: 10 concurrent and 30 new connections per minute per client, and 200
  concurrent connections in total. Idle connections close after 10 minutes. Change them with
  `PUBLIC_MAX_*` variables (see `RUN_WEBSITE.md`). `enable-public` refuses to run when the
  dashboard or backend listens on a network address.
* Attacker commands run only inside Cowrie's emulated shell. Nothing runs on Ubuntu.

## Source IP attribution

The gateway records `client IP:port → its own lab socket` for every connection. The collector
matches Cowrie's and the portal's `src_port` to that record and stores the **real client IP**.
The gateway's Docker address is kept separately in `gateway_ip`. HTTP headers such as
`X-Forwarded-For` are never trusted. Until a session is matched (usually the next pipeline
round), the dashboard shows it as **Pending attribution**, and it is not scored as an attacker.

With router port forwarding (DNAT), the router keeps the external source address, so internet
attackers keep their real IP. Two exceptions:

* A test from inside your own Wi-Fi to the public IP (*hairpin NAT*) usually shows the router's
  or Laptop 1's LAN address.
* A connection made on Laptop 1 itself to its own LAN IP shows a Docker bridge address.

## Workflow every time Laptop 1 joins a network (no DDNS)

1. Connect Laptop 1 to the network.
2. Run the check (read-only):

   ```bash
   cd ~/Downloads/CyberT/CyberTrap
   ./scripts/remote_access.sh public-ip
   ```

   It shows the local IPv4 addresses, the active interface, the router (default gateway) and the
   public IPv4. It also says whether each address is private, CGNAT-shared (100.64.0.0/10) or
   publicly routable, and saves the result to `logs/public_ip.json`. Lab Management and Settings
   in the dashboard show it. The same address is printed by `curl -4 https://api.ipify.org; echo`.
3. Compare it with the router's **WAN IPv4** (router status page, usually `http://<router IP>`):
   * **Same address:** no CGNAT. Router port forwarding can work.
   * **Different address**, or a 100.64.x.x / 10.x / 172.16–31.x / 192.168.x address on the
     router WAN: **CGNAT or double NAT**. Forwarding on your router will not make the honeypots
     reachable (see "If you are behind CGNAT").
4. Enable public mode (Laptop 1):

   ```bash
   ./scripts/remote_access.sh enable-public            # detects the LAN IP; or: --lan-ip 192.168.1.25
   ```

   Type `PUBLIC` when asked. Success:
   `[OK] PUBLIC mode ENABLED on <LAN IP> (honeypot ports 8080 and 2222 only)`.
5. Router port forwarding (manual, in the router's web page). CyberTrap never changes router
   settings.

   | External port | Protocol | Internal IP | Internal port |
   |---:|---|---|---:|
   | 8080 | TCP | Laptop 1 LAN IP | 8080 |
   | 2222 | TCP | Laptop 1 LAN IP | 2222 |

   **Never forward** 5173, 5000, 22, or any database or Docker port.
6. Test from a **genuinely external** network: a phone on mobile data with Wi-Fi **off**, or a
   friend's connection. Open `http://<PUBLIC_IP>:8080` and try `ssh -p 2222 root@<PUBLIC_IP>`.
   A test from the same Wi-Fi does not prove public access. Only call the honeypot "publicly
   reachable" after this test succeeds.
7. Share `http://<PUBLIC_IP>:8080` and `ssh -p 2222 <user>@<PUBLIC_IP>` with the testers.
8. When Laptop 1 changes networks, the public IP changes. Repeat steps 2–7 and share the new
   address. Without a domain or DDNS there is no permanent name.
9. Turn it off after testing:

   ```bash
   ./scripts/remote_access.sh disable-public
   ```

   Then delete the two forwarding rules on the router.

## If you are behind CGNAT

The ISP shares one public address between many customers, so incoming connections cannot be
forwarded to you. CyberTrap does **not** install or configure any of these alternatives for you:

* **A small VPS with its own public IPv4.** Run the honeypots (Docker lab) there, or a forwarder
  for TCP 8080 and 2222 only.
* **A tunnel service that exposes only TCP 8080 and 2222.** Never expose 5173, 5000 or 22. Check
  what source IP the tunnel passes on: many tunnels replace the attacker IP with their own.

University and office networks usually block incoming connections completely.

## Optional future domain

A domain is not needed. If you buy one later, create an `A` record pointing to the public IP
(update it when the IP changes), then use `http://<your domain>:8080`. Nothing in CyberTrap needs
to change.

## Checks

```bash
./scripts/remote_access.sh status      # mode, published ports (LAN IP only), firewall rules
./scripts/check_remote_access.sh       # admin ports private, gateway design, stored client IPs
```

Status of this feature: the scripts, gateway limits and attribution are implemented and tested
with a simulated Docker CLI. **A real public exposure has not been tested.** It depends on your
router, your ISP (CGNAT) and an external network, and must be checked by you with step 6.
