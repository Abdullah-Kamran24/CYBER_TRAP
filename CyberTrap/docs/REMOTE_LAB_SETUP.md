# Second laptop (same Wi-Fi/router) — controlled LAN ingress

> Update 5: this LAN mode is unchanged. For optional access by internet users (public IP, no VPN),
> see `docs/PUBLIC_ACCESS.md`. Only one mode can be active at a time.

Configuration confirmed for this project: **both laptops are on the same Wi-Fi/router**,
Laptop 1 runs Ubuntu with CyberTrap, Laptop 2 runs Ubuntu and only needs `ssh` and `curl`.

## Design

```mermaid
flowchart LR
    L2["Laptop 2<br/>192.168.1.20 (approved)"] -- "LAN: :2222 / :8080" --> FW{"Laptop 1 firewall<br/>iptables DOCKER-USER<br/>allow only Laptop 2"}
    FW --> G["cybertrap_ingress<br/>published ONLY on Laptop 1's LAN IP<br/>allowlist + rate limits<br/>logs client IP:port ↔ lab socket"]
    subgraph LAB["cybertrap_lab (Internal=true, unchanged)"]
        C["cybertrap_cowrie :2222"]
        H["cybertrap_http :8080"]
    end
    G -- "TCP, bytes unchanged" --> C
    G --> H
    G -. "ingress.json" .-> X["export_logs.sh → collector<br/>source_ip = real client"]
```

* The honeypots stay on the **internal** network; `Internal=true` is never changed and the honeypots get no route to the LAN or the internet.
* Only the gateway container is reachable, only on Laptop 1's LAN IP (never `0.0.0.0`), only from the approved client (two independent allowlists: host firewall and the gateway itself), with per-client connection limits.
* The gateway's own network `cybertrap_ingress` is created with outbound NAT disabled and container-to-container traffic disabled, and the gateway runs read-only, with all capabilities dropped and a memory/process limit.
* **Source-IP preservation:** a TCP forwarder makes Cowrie and the decoy see the gateway's address. The gateway therefore logs `client_ip:client_port → upstream_ip:upstream_port` for every connection. Cowrie logs `src_port`, the decoy logs `src_port`, and `backend/collectors/ingress.py` maps each session back to the real client IP (the gateway address is kept in `gateway_ip`). Only the gateway's own log is trusted; HTTP headers such as `X-Forwarded-For` are never used.
* Docker-published ports bypass `ufw`, so the firewall rules go into the `DOCKER-USER` chain (Docker's documented place for user rules).

## One-time preparation (Laptop 1)

```bash
cd /home/karnex/Downloads/CyberT/CyberTrap
./scripts/lab_setup.sh --recreate-http   # once: rebuild the HTTP decoy so it logs src_port (exports logs first)
ip -4 addr                               # note Laptop 1's Wi-Fi address, e.g. 192.168.1.10
```

On Laptop 2: `ip -4 addr` → note its Wi-Fi address, e.g. `192.168.1.20`.
Make sure both start with the same network prefix (for example `192.168.1.`).

## Enable for the demonstration (Laptop 1)

```bash
./scripts/remote_access.sh enable --lan-ip 192.168.1.10 --client 192.168.1.20
./scripts/remote_access.sh status
./scripts/check_remote_access.sh
```

`enable` refuses: a wildcard, public, loopback or not-local `--lan-ip`; a public client;
a lab that fails the isolation check; an existing gateway with a different configuration.
It asks for `sudo` once to add the firewall rules (use `--no-firewall` to rely on the
gateway allowlist only). It also records "Laptop 2" as a lab attacker so its sessions are
labelled in the dashboard.

Keep the live pipeline running in its own terminal so Laptop 2's activity appears without
refreshing:

```bash
source venv/bin/activate
./scripts/live_pipeline.sh start        # background; check with: ./scripts/live_pipeline.sh status
```

## On Laptop 2 (Ubuntu)

Optional reachability check (copy `scripts/remote_client_check.sh` to Laptop 2):

```bash
bash remote_client_check.sh 192.168.1.10
```

SSH (Cowrie's emulated shell; commands never run on a real system):

```bash
ssh -p 2222 root@192.168.1.10
# password: anything except root / 123456 / passwords containing "honeypot" (e.g. lab-demo)
whoami
pwd
ls
uname -a
id
cat /etc/passwd
exit
```

To show failed logins, try `root` with password `123456` first (Cowrie rejects it).

HTTP decoy:

```bash
curl http://192.168.1.10:8080/
curl http://192.168.1.10:8080/robots.txt
curl http://192.168.1.10:8080/admin
curl http://192.168.1.10:8080/.env
```

## Verify the recorded source IP (Laptop 1)

```bash
./scripts/check_remote_access.sh          # step 9 lists sessions stored with source IP 192.168.1.20
```

In the dashboard: Attackers → "Laptop 2", Sessions (source `192.168.1.20`, "via gateway"),
Lab Topology (Laptop 2 → LAN ingress gateway → honeypots), Live Monitoring.

## Disable after the demonstration

```bash
./scripts/remote_access.sh disable
```

Exports the logs, removes only the `cybertrap_ingress` container and the CyberTrap firewall
rules, and closes the "Laptop 2" record. The honeypots, the lab network and every stored
record stay unchanged. The empty `cybertrap_ingress` network is kept; remove it with
`sudo docker network rm cybertrap_ingress` if you like.

## Troubleshooting

| Symptom | Check |
|---|---|
| `ssh: connect … Connection refused` | `./scripts/remote_access.sh status`; is the gateway running? Did you use Laptop 1's LAN IP? |
| Connection closes immediately | Laptop 2's address differs from `--client` (DHCP changed it). Disable, then enable with the new IP. Rejections are logged as `rejected` in the gateway log. |
| Works from Laptop 2 but the dashboard shows nothing | Is `./scripts/live_pipeline.sh` running? Run `./scripts/check_remote_access.sh` step 9. |
| Sessions show the gateway IP instead of 192.168.1.20 | The HTTP decoy image is old (run `./scripts/lab_setup.sh --recreate-http`), or the gateway log was not exported yet. |
| Router has "client isolation" / guest Wi-Fi | Devices on guest networks cannot reach each other; use the main Wi-Fi. |

## If the laptops were on different networks (not your current setup)

Do not publish the honeypots to the internet. Install **Tailscale** on both laptops, sign in
to the same tailnet, and run `./scripts/remote_access.sh enable --lan-ip <Laptop 1 100.x IP>
--client <Laptop 2 100.x IP>` (the script accepts the 100.64.0.0/10 VPN range). Restrict the
tailnet with an ACL so only Laptop 2 can reach Laptop 1. Remove with `remote_access.sh
disable` and `tailscale down`. This variant was not tested here.
