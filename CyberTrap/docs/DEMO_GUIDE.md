# CyberTrap — demonstration guide

Two laptops on the same Wi-Fi/router:

* **Administrator laptop (Laptop 1, Ubuntu)** runs everything: Docker lab, Flask
  backend, live pipeline and the private dashboard on `http://127.0.0.1:5173`.
* **Approved attacker laptop (Laptop 2)** reaches ONLY the honeypots through the
  ingress gateway: SSH `<LAN_IP>:2222` (Cowrie) and HTTP `<LAN_IP>:8080`
  (fake Corvane Logistics portal). It can never open the dashboard or the API.

The values below were in `logs/remote_access.env` when this guide was written
(`LAN_IP=192.168.1.25`, `CLIENT_IP=192.168.1.11`). Always use the values that
`./scripts/remote_access.sh status` prints on your machine.

## Before the demonstration (once)

```bash
cd /home/karnex/Downloads/CyberT/CyberTrap
source venv/bin/activate
chmod +x run_pipeline.sh scripts/*.sh scripts/*.py

python3 -m backend.migrations                               # schema v9 (adds tables only, keeps data)
python3 -m backend.auth create-admin --username admin       # first dashboard account (asks for a password, min. 10 chars)

./scripts/lab_setup.sh --recreate-http                      # rebuild the HTTP honeypot with the new portal (exports logs first)
./scripts/cowrie_configure.sh --dry-run                     # shows what will change in Cowrie
./scripts/cowrie_configure.sh                               # demo credentials + SSH decoy files (backup first, then restart)
./scripts/cowrie_configure.sh --show                        # prints the user database Cowrie now uses
```

## Start (four terminals on Laptop 1)

```bash
# 1 Lab status and isolation
./scripts/lab_setup.sh
# 2 Administrator API (127.0.0.1:5000 only)
source venv/bin/activate && python3 -m backend.app
#   optional: allow Start/Stop buttons in Lab Management
#   CYBERTRAP_LAB_CONTROL=1 python3 -m backend.app
# 3 Live collection (export + analysis every 5 s)
source venv/bin/activate && ./scripts/live_pipeline.sh start   # then: ./scripts/live_pipeline.sh status
# 4 Dashboard (127.0.0.1:5173 only; never add --host)
cd frontend && npm run dev
```

Open `http://127.0.0.1:5173`, sign in. The top bar shows **API ready** and **Live**.

## Start from a clean dataset

```bash
./scripts/reset_demo_data.sh --dry-run    # shows every table and log file that would be emptied
./scripts/reset_demo_data.sh              # type RESET; backup in backups/demo_reset_<time>/
```

## Allow the attacker laptop

```bash
./scripts/remote_access.sh enable --lan-ip 192.168.1.25 --client 192.168.1.11
./scripts/check_remote_access.sh          # also checks that 5173/5000 are NOT reachable on the LAN IP
```

## HTTP demonstration (Laptop 2 browser: `http://192.168.1.25:8080/`)

1. The **Corvane Logistics – Operations Portal** sign-in page appears (no CyberTrap branding).
2. Sign in with any wrong password → *“The email address or password is incorrect.”*
   Dashboard: notification **Portal login failed** (username shown, password never stored).
3. Sign in with the demo account **`j.harper@corvane.lab` / `Harbor#2026`** → document portal.
4. **View** `database_backup.sql`, **Download** `customer_records.csv` → notifications
   **HTTP decoy accessed / downloaded** with the exact file name; Deception Events lists them.
5. Session risk updates (Sessions → the HTTP session → Explainable session risk).

## SSH demonstration (Laptop 2 terminal)

```bash
ssh -p 2222 root@192.168.1.25          # wrong password → fails and is logged
ssh -p 2222 root@192.168.1.25          # password Corvane@2026 → Cowrie's simulated terminal
whoami
pwd
ls
cat admin_passwords.txt                # fake content; notification "SSH decoy accessed"
cat config.txt                         # contains the fake API key of honeytoken HT-001
exit
```

## Honeytoken demonstration

On Laptop 2, take the `api_key` value from `config.txt` (SSH) or from the
`api_credentials` table in `database_backup.sql` (HTTP), then present it:

```bash
curl -H "X-API-Key: CYBERTRAP-FAKE-KEY-001" http://192.168.1.25:8080/api/v1/integrations/status
```

Dashboard: **Honeytoken triggered — Token HT-001 — Source 192.168.1.11** (critical).
Viewing or downloading the file alone never triggers the token. Sending the same
request again within 10 minutes raises the alert's repeat count; it does not add
a second alert or extra risk points.

## What to show on the dashboard

* **Dashboard**: events, sessions, unique IPs, failed logins, high/critical sessions,
  honeytoken triggers, ML anomalies, recent alerts and attackers.
* **Live Monitoring**: quick filters (SSH, HTTP, High risk, Critical, Failed logins,
  Suspicious requests, Decoy access, Honeytoken triggers) and search by IP or session.
* **Attackers → 192.168.1.11**: observed facts, inferred characteristics, unavailable
  information, observed-attacker risk with every factor and its points, timeline.
* **Sessions → a session**: timeline with filters and Play / Pause / Step replay,
  explainable risk with history, deception activity.
* **Investigation Chatbot**: “Has any honeytoken been triggered?”, “Which decoy files were accessed?”.
* **Reports**: summary for a date range, PDF and CSV.
* **Settings**: administrator audit log (sign-ins, report downloads, notification clearing).

## Afterwards

```bash
./scripts/remote_access.sh disable
# Ctrl+C in the live pipeline, Flask and Vite terminals
```
