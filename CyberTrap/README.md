# CyberTrap — intelligent honeypot platform (university project)

CyberTrap runs two isolated honeypots and analyses what attackers do in them:

* **Cowrie SSH honeypot** (port 2222): a fake Linux shell with planted decoy files.
* **HTTP honeypot** (port 8080): a fictional company portal ("Corvane Logistics") with decoy
  documents and a planted fake API key (honeytoken HT-001).

```
Attacker ──► ingress gateway (8080/2222 only) ──► Cowrie / HTTP portal (internal Docker network)
                                                          │ JSON logs
                                    export_logs.sh ◄──────┘
                                          │
                  live_pipeline.sh → run_pipeline.sh: collect → de-duplicate → SQLite
                                          → rules + ML + deception → session and attacker risk
                                          → before-and-after risk history → notifications
                                          │
                   Flask API (127.0.0.1:5000) ──► React dashboard (127.0.0.1:5173, admin login)
```

* The dashboard, backend, database and real SSH are **private**. Only the gateway publishes the
  two honeypot ports: to one approved laptop (LAN mode) or, if you enable it, to the internet
  (public mode).
* Every risk score is explainable. Each rule counts once, scores are capped at 100, and the levels
  are 0–20 Low, 21–40 Medium, 41–70 High, 71–100 Critical. Every change is stored with its
  previous score, the rule that changed it and the event behind it.

## Start here

| Document | What it is for |
|---|---|
| `RUN_WEBSITE.md` | Step-by-step installation, start, test and stop (Laptop 1 / Laptop 2) |
| `UPDATE5_NOTES.md` | What Update 5 changed, risk rules, test results, rollback |
| `docs/PUBLIC_ACCESS.md` | Optional public access: public IP, CGNAT, router forwarding |
| `docs/REMOTE_LAB_SETUP.md` | LAN mode with a second laptop |
| `docs/SECURITY.md` | Security design and residual risks |
| `docs/DEMO_GUIDE.md` | Classroom demonstration script |
| `UPDATE4_NOTES.md` | Previous update (portal, decoys, admin login, reset) |

Quick start on Laptop 1 (after the one-time setup in `RUN_WEBSITE.md`):

```bash
cd ~/Downloads/CyberT/CyberTrap
./scripts/lab_setup.sh                                   # honeypots
source venv/bin/activate && python3 -m backend.app       # terminal 2: API
cd frontend && npm run dev                               # terminal 3: dashboard → http://127.0.0.1:5173
./scripts/live_pipeline.sh start                         # live collection (status / logs / stop)
```

All demo credentials (portal account, SSH logins, honeytoken) are fictional. Never use real
credentials in the honeypots.
