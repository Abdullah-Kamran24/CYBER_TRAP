# CyberTrap testing guide

## 1. Backend tests (Python, no Docker needed)

```bash
cd /home/karnex/Downloads/CyberT/CyberTrap
source venv/bin/activate
python3 -m unittest discover -s tests -v
```

| File | What it proves |
|---|---|
| `tests/test_phase8.py` | API query layer and chatbot on a minimal schema; SQL injection attempt returns nothing |
| `tests/test_behavior.py` | Similarity scoring: identical, different and insufficient-evidence profiles |
| `tests/test_http_decoy.py` | HTTP decoy (Flask test client): consistent event format, gradual unlocking, probe escalation, denied documents, unknown paths captured, passwords and token values never logged, decoy files synthetic |
| `tests/test_correlation.py` | SSH↔HTTP correlation needs the same IP **and** activity within 24 h: an HTTP decoy visit 1 h after an SSH session is linked in both directions, a session 30 h later is not (API, rule engine, deception engine); responses carry `related.correlation`; chatbot calls it a *possible correlation*, never proof of the same attacker |
| `tests/test_ml_detector.py` | No stale ML results: a missing model removes all old `ml_results` rows and combined risk equals the rule score (`ml_points` NULL); incomplete or unreadable feature vectors are not scored; a model that raises while scoring falls back to the rule score; a later run without a model removes earlier results; ML explanations stay labelled synthetic |
| `tests/test_lab_isolation.py` | Lab isolation gate with a simulated docker CLI (`tests/fixtures/fake_docker.sh`, no real Docker): fresh lab created with `--internal`; an existing non-internal network is rejected and nothing is created, started or deleted; `--status` prints `[SECURITY]` and exits 1; a container on an extra bridge network or with a port on `0.0.0.0` is rejected; loopback-only ports are allowed; the simulator refuses a non-isolated lab |
| `tests/test_ip_geolocation.py` | Missing, unreadable or corrupt GeoLite2 databases give a clear status (`City database missing`, `… invalid (InvalidDatabaseError)`), one warning per database per run, and never stop the pipeline; private IPs are never looked up. The unreadable-file test is skipped when run as root (root can read any file) |
| `tests/test_lab_api.py` | On fixture logs + a lab manifest + a gateway log: migrations recorded and idempotent; manifest imported, invalid lines skipped; sessions linked by IP **and** time window (same IP outside the window stays unlinked; two overlapping attackers stay unlinked); the gateway log restores the real client IP and a re-import does not undo it; every new endpoint (attackers, sessions search/filters/validation, session events/related, compare verdicts, HTTP chain, topology, playback events, map diagnostics, ML status, overview, fingerprints, exports); CSV formula guard; cross-origin POST refused; rate limit 429; live stream detects new events and risk changes, sends no ML message without an ML row, resumes from `Last-Event-ID`; new chatbot questions (today vs no data, latest brute force, failed logins by IP, honeytoken attacker, HTTP recon, compare, similar fingerprints, suspicious commands, ML triggers, lab attackers) answer only from stored rows |
| `tests/test_live_collection.py` | Migrations on an old database keep every record; incremental reading: unchanged file is not re-read, appended lines are read, an incomplete last line waits, a merge_logs-style rewrite continues from the saved offset, rotation/truncation re-reads without duplicates; missing file is reported, not fatal |
| `tests/test_simulation.py` | Shipped profiles match the requested command lists; hard limits (10 attempts, 0.5 s, 25 commands) cannot be raised by a profile file; invalid profiles rejected; public targets refused; `simulate_attackers.sh --count 4` starts 4 containers on the lab network with distinct IDs, profiles and source IPs and writes run start/end records; profile/count validation; refusal on a non-isolated lab; `remote_access.sh` refuses wildcard/public/loopback/foreign LAN IPs and public clients, publishes only on the LAN IP, joins only the lab + ingress networks, adds DROP rules for everyone but the client, records Laptop 2, a tampered gateway (0.0.0.0) stops the simulators, `disable` removes only the gateway |
| `tests/test_ingress_gateway.py` | Gateway allowlist parsing (no empty or wide ranges), public upstreams refused, per-client limits, byte-for-byte forwarding, connection log pairs (client ↔ lab socket) match what the honeypot sees, traffic content never logged, non-approved client (127.0.0.2) disconnected |
| `tests/test_pipeline_integration.py` | Full pipeline on fixture logs in a temporary database: sessions/events stored, re-runs create no duplicates, no passwords stored, fingerprints and behaviour profiles for every session, similarity between the two attacks, ordered attack chain, private IP not geolocated, normal = Low / brute force = Medium / attack = Critical with evidence, ML labelled synthetic, decoy evidence, API endpoints, chatbot answers match the database |

The integration test uses `tests/fixtures/cowrie_sample.json` and `tests/fixtures/http_sample.json`
(synthetic logs in the exact format the honeypots write) and never touches `database/cybertrap.db`.

## 2. Frontend unit tests (Vitest)

```bash
cd ~/CyberTrap/frontend
npm install          # first time only
npm run lint
npm run test
```

Covers API error handling, formatting, risk helpers, live-stream message validation,
reconnect backoff and resume cursor (`src/tests/live.test.ts`), playback timing, topology
layout, old paths still resolving, theme preference validation, per-rule evidence parsing, risk colours for
map markers, the synthetic map dataset (documentation-range IPs only, always labelled), the map's
IP-type breakdown (`src/tests/geo.test.ts`: *Private / non-public* counts addresses by `ip_type`,
not public addresses that lack a GeoIP estimate), and components rendering attacker strings as
plain text.

## 3. Browser end-to-end tests (Playwright, mocked API)

```bash
cd ~/CyberTrap/frontend
npx playwright install chromium   # first time only
npm run test:e2e
```

All `/api` requests are answered by fixtures in `e2e/fixtures.ts`, so Flask is not needed and the
real database is never modified. Covers every page, filters, investigation, evidence display,
synthetic map view, decoy activity, chatbot, report download, offline/503 errors, keyboard
navigation and mobile layouts. Newer scenarios: every sidebar page heading, attackers page
and profile, lab topology selection, a live stream message appearing on Live Monitoring
without refresh, session comparison wording, CSV/JSON export buttons, Lab Management
isolation status, Global Threat Intelligence default topology view and labelled synthetic
preview (no street tiles). Includes checks that related SSH/HTTP activity is shown as a
*possible correlation (same source IP)* with the 24-hour note, and that the Behavioral
Fingerprinting page warns that high similarity does not prove the same attacker.

## 4. End-to-end attack simulation (real lab)

```bash
cd /home/karnex/Downloads/CyberT/CyberTrap
./scripts/lab_setup.sh
./scripts/demo_end_to_end.sh all          # single client
./scripts/demo_end_to_end.sh attackers    # six attackers; ends with the source-IP verification report
```

Expected: the final table shows positive changes for `sessions`, `events`, `attack_chains`,
`behavior_profiles`, `session_similarities`, `http_sessions`, `deception_events` and the risk
tables, followed by *"records increased - capture pipeline works."* Run `./run_pipeline.sh`
again: every change is 0 (no duplicates).

Phase completion checks:

Isolation check on the real lab (should print `[OK] … is isolated` for both honeypots and exit 0):

```bash
./scripts/lab_setup.sh --status; echo "exit code $?"
sudo docker network inspect -f '{{.Internal}}' cybertrap_lab     # must print true
```

| Phase | Check |
|---|---|
| 1 | `python3 scripts/db_status.py` lists `cowrie.login.failed`, `cowrie.command.input` and HTTP event types |
| 2 | `python3 -m backend.intelligence.investigation --list`, then an SSH session ID: fingerprint, patterns, chain |
| 2 | `session_similarities` has rows after the `suspicious` and `suspicious_variant` scenarios |
| 3 | Risk Analysis page: `normal` session Low, `suspicious` session Critical, evidence listed |
| 4 | Smart Decoys page: `admin_panel_backup.txt` download, linked investigation shows it in risk evidence |
| 5 | Global Threat Map: real view empty for private IPs; Synthetic demo view labelled |
| 6 | Chatbot answers match `python3 -m backend.intelligence.investigation SESSION_ID` |

## 5. Screenshots of each major feature

With the pipeline run, Flask on port 5000 and nothing else on port 5173:

```bash
cd ~/CyberTrap/frontend
npm run screenshots
```

PNG files are written to `docs/screenshots/` (one per page, plus the synthetic map view, the
highest-risk investigation and a chatbot answer).

## 6. Results recorded in the build environment

The build environment had no Docker daemon and no npm registry access. These ran there for
this round (multi-attacker lab, LAN ingress, live stream, migrations, redesign):

| Check | Result |
|---|---|
| `python3 -m unittest discover -s tests -v` (geoip2 installed) | **100 run: 99 passed, 1 skipped** (unreadable-GeoLite2 test skips only as root; it passed as a normal user earlier) |
| `./run_pipeline.sh` and `--quiet` on fixture logs with a manifest and a gateway log | Completed; 5 sessions linked to lab attackers; brute-force session resolved to 192.168.1.20 via the gateway |
| `./scripts/live_pipeline.sh --no-export` (one cycle) | Ran the pipeline, wrote `logs/live_pipeline.status`, stopped cleanly on SIGTERM |
| `simulate_attackers.sh`, `remote_access.sh`, `lab_setup.sh --status` with the simulated docker CLI | As in `test_simulation.py` (4 distinct attackers; unsafe IPs refused; gateway only on the LAN IP) |
| HTTP profile `honeytoken` against the real decoy app (local) | 9 requests logged with `src_port`; manifest line printed with the source IP used |
| Frontend strict type-check (approximate library stubs) | 0 errors (app, unit tests, e2e specs) |
| Frontend pure unit tests (46, Vitest-compatible runner) | All passed |
| Offline esbuild + Tailwind build of the real source | Built (51 files) |
| Playwright, mocked API (27) | All passed |
| Playwright page screenshots against the live API (19) | All passed; no console errors on 24 routes checked at 1440×900 |

Not executed there (run them on Ubuntu): `npm run lint`, `npm run test` (real Vitest + jsdom
component tests), `npm run build` with the real Vite toolchain, Docker scripts against real
containers, real Cowrie SSH sessions from the attacker containers, the second laptop over
Wi-Fi, and the iptables rules.

### Checklist for the real lab (Ubuntu)

```bash
./scripts/lab_setup.sh --status; echo "exit $?"                        # 0, all [OK]
./scripts/simulate_attackers.sh --count 6 --analyse                      # report: 6 of 6 distinct, OK rows
./scripts/remote_access.sh enable --lan-ip <L1> --client <L2>            # then use Laptop 2
./scripts/check_remote_access.sh                                         # step 9 lists Laptop 2 sessions
./scripts/remote_access.sh disable
cd frontend && npm run lint && npm run test && npm run build && npm run test:e2e
```
