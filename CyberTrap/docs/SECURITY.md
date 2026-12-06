# CyberTrap security design

CyberTrap is a laboratory system. Every control below exists so that a demonstration can
never harm the host, the LAN, the internet or real people.

## Network isolation

| Control | Where | How it is enforced |
|---|---|---|
| Honeypots only on an internal network | `scripts/lab_setup.sh`, `scripts/common.sh` | `cybertrap_lab` is created with `--internal`; an existing non-internal network is refused (never deleted automatically). |
| No honeypot ports on public interfaces | `container_problems()` | Setup, simulators and remote access stop if Cowrie or the decoy is on another non-internal network or publishes ports outside loopback. |
| Second laptop only through an approved gateway | `scripts/remote_access.sh`, `honeypot/ingress/` | Published only on Laptop 1's LAN IP; allowlist in the host firewall (DOCKER-USER) **and** in the gateway; per-client connection limits; no outbound NAT; read-only container, all capabilities dropped. `ingress_problems()` re-checks the design on every run. |
| Targets limited to the lab | `honeypot/client/simulate_attack.py`, `gateway.py` | The simulator refuses targets that resolve to public addresses; the gateway refuses public upstreams. |
| Isolation status visible | `logs/lab_status.json` → Lab Management, Dashboard | Written by the scripts; the API never runs Docker. |

## Controlled attack simulation

* Brute force is bounded in code: at most 10 login attempts per attacker, at least 0.5 s apart, credentials from a fixed synthetic list; a profile file can lower but never raise these limits.
* Commands are typed into Cowrie's emulated shell and never executed on a real host. Profile commands must be printable ASCII (no hidden newlines).
* At most 12 simulated attackers per run; containers are removed when they finish (and on Ctrl+C).

## Data protection

* Passwords submitted to Cowrie, the fake admin console and token values are never stored or exported.
* All decoy documents and the honeytoken are synthetic.
* Source IPs behind the gateway come only from the gateway's own log; client-supplied headers (`X-Forwarded-For`) are never trusted.
* Lab attacker IDs are simulation identities. Shared IPs, similar behaviour and matching fingerprints are always presented as leads, never as proof of the same person.
* Synthetic map data is shown only in a separate, labelled view and never mixed with real records.
* No credentials, tokens or GeoIP keys are stored in the repository; the GeoLite2 `.mmdb` files are local data.

## Administrator / attacker separation

| Service | Who reaches it | Address |
|---|---|---|
| Administrator dashboard (Vite) | administrator machine only | `127.0.0.1:5173` (a Vite plugin refuses `--host` / non-loopback binds unless `CYBERTRAP_DASHBOARD_HOST` is set on purpose) |
| Administrator API (Flask) | administrator machine only | `127.0.0.1:5000`; requests whose client address (socket peer or the proxy's `X-Forwarded-For` hop) is not loopback or listed in `CYBERTRAP_ADMIN_ALLOWED_IPS` get `403` |
| HTTP honeypot (fake company portal) | approved attacker laptop | `<LAN_IP>:8080` via `cybertrap_ingress` → `cybertrap_http:8080` |
| SSH honeypot (Cowrie) | approved attacker laptop | `<LAN_IP>:2222` via `cybertrap_ingress` → `cybertrap_cowrie:2222` (never the real Ubuntu sshd) |

The honeypot pages no longer mention CyberTrap, so the attacker sees a separate,
realistic company website. `scripts/check_remote_access.sh` fails if 5000/5173/4173
listen on a non-loopback address or answer on the LAN IP; `remote_client_check.sh`
(on Laptop 2) checks the same from the attacker side.

## Administrator authentication and audit

* No default credentials: the first account is created on the administrator machine with
  `python3 -m backend.auth create-admin --username admin` (password ≥ 10 characters, salted hash).
* Session cookie `cybertrap_admin`: HttpOnly, SameSite=Strict, 8 h lifetime, Secure with
  `CYBERTRAP_COOKIE_SECURE=1`. Signing key from `CYBERTRAP_SECRET_KEY` or `database/.flask_secret` (mode 600, created once, never served).
* Every `/api` route except `/api/auth/*` needs a signed-in administrator; login is rate limited (10/min).
* `admin_audit_log` records sign-in (success/failure), sign-out, report downloads, notification
  management, lab actions (including refused ones) and demo resets. Passwords and secrets are never written to it.
* Administrator login is completely separate from the honeypot portal login.

## Honeypot credentials, decoys and honeytoken

* HTTP portal: passwords are compared in memory as SHA-256 with the configured demo hash and
  discarded; only the username, result and `password_supplied` flag are logged.
* Cowrie: only the demo credentials in `honeypot/cowrie/userdb.txt` open the emulated shell; all other attempts fail and are logged.
* Decoy files are fabricated and live inside the honeypots (HTTP `decoy_files/`, Cowrie fake filesystem). No host path is mounted or built from input.
* Honeytoken HT-001 is a synthetic key. It triggers only when presented to `/api/v1/integrations/status`; the value is never logged, only its ID.

## API and website

* Flask binds to `127.0.0.1` and reads SQLite read-only (`mode=ro`, `query_only`). The only writes are login state, notification read/clear flags, audit records and — only with `CYBERTRAP_LAB_CONTROL=1` — `docker start|stop` of the three fixed CyberTrap container names (never delete; no command text from the browser).
* Parameterised SQL; validated IDs, enums, timestamps and lengths; `LIKE` wildcards escaped.
* No CORS headers; cross-origin POSTs refused; rate limits on chatbot, exports and streams; `no-store`, `nosniff`, `no-referrer` headers.
* CSV exports prefix cells that could start a spreadsheet formula.
* The chatbot is deterministic and local: fixed read-only queries, refuses imperative requests, no external AI service.
* The website renders attacker-controlled strings as plain text (no `dangerouslySetInnerHTML`; enforced by ESLint).

## Public mode (Update 5)

* Off by default. `./scripts/remote_access.sh enable-public` needs a typed `PUBLIC` confirmation. It refuses when the dashboard or backend listens on a network address, and when the lab fails the isolation check.
* Only the ingress gateway publishes ports, only 8080 and 2222, and only on the LAN IP. The router forwards them; it is configured by hand and CyberTrap never touches it. Ports 5173, 5000, 22, the database and Docker stay private.
* Gateway limits stay on: per-client concurrent and new-connection limits, a total connection limit, idle timeout, optional `DENY_CLIENTS`. Upstreams are fixed and must be private lab addresses.
* Attribution: only the gateway's own connection log is trusted (never `X-Forwarded-For`). The gateway's Docker address is never scored as an attacker; unmatched sessions are shown as *Pending attribution*.
* Secrets: planted token values are masked (`[HT-001 redacted]`) in notifications, API responses, reports, risk evidence and terminal output. Passwords are never stored or printed.
* Details and the manual external test: `docs/PUBLIC_ACCESS.md`.

## Residual risks (documented, not hidden)

* The gateway is the one component reachable from the LAN (or, in public mode, the internet) while remote access is enabled; disable it after the demonstration.
* In public mode anyone can reach the honeypots. Cowrie and the portal are emulations on an internal network, but a vulnerability in Cowrie, Flask or the gateway would be exposed. Keep public sessions short and supervised.
* Host firewall rules need `sudo`; with `--no-firewall` only the gateway allowlist protects the ports.
* Changes made outside the scripts (custom iptables, containers started by hand) are not seen by the isolation checks; re-run `./scripts/lab_setup.sh --status` after manual changes.
* Rate limits are in memory per Flask process; they are a demonstration safeguard, not a production defence.
