# CyberTrap implementation status (update 3)

Status words: **Done** = implemented and verified by tests or by running it here.
**Done, needs on-site check** = implemented and tested with simulators, but the real Docker
daemon, Wi-Fi or npm toolchain were not available in the build environment. **Partial** =
implemented with a stated limitation.

## Final acceptance criteria

| Requirement | Status | Evidence |
|---|---|---|
| Existing code preserved | Done | Only additive changes; earlier 60 tests still pass inside the 100-test suite; old paths (`/map`, `/devices`, `/ai`, `/decoys`, `/honeypots`) redirect; earlier scenarios of `simulate_attack.py` unchanged |
| Docker isolation | Done, needs on-site check | Isolation gate tests (simulated Docker); `lab_setup.sh --status` writes the status shown in the UI |
| SSH honeypot | Done, needs on-site check | Cowrie unchanged; collector tested on Cowrie-format fixtures |
| HTTP honeypot | Done | Decoy app tests; now also logs `src_port`. Rebuild once: `./scripts/lab_setup.sh --recreate-http` |
| Multiple attackers | Done, needs on-site check | `simulate_attackers.sh` tests (4 containers, distinct IDs/profiles/IPs); HTTP profile run against the real decoy app locally |
| Distinct source IPs | Done, needs on-site check | Each client reports its own socket address; `verify_lab_run.py` compares reported vs recorded IPs; concurrent containers get distinct Docker IPs |
| Second laptop | Done, needs on-site check | Gateway forwarding/allowlist tested on loopback; `remote_access.sh` tested with simulated Docker + iptables; source-IP restoration tested end to end on fixtures |
| Controlled brute force | Done | Hard limits tested (10 attempts, ≥0.5 s); bounded profile; Cowrie failed-login records via fixtures |
| Live monitoring | Done | SSE stream tests (new events, risk changes, resume); browser test shows a streamed event without refresh; `live_pipeline.sh` cycle run here |
| Database integration | Done | 5 versioned, non-destructive migrations; old-database migration test keeps every record |
| Device fingerprinting | Done | Exact / partial / different / insufficient levels; SSH and HTTP User-Agent groups |
| GeoIP | Done | Explicit categories (`/api/map/summary`); private/LAN IPs never located; error statuses tested |
| Attack-chain reconstruction | Done | SSH chains (existing) + HTTP chains from stored events with a final "Risk assessment updated" step; chronological order tested |
| Behavioural fingerprinting | Done | Stored similarities + on-demand comparison of any two sessions with components and evidence |
| AI/ML detection | Done | Model status endpoint and panel; results rebuilt every run; ML can no longer decide Critical (tested) |
| Explainable risk | Done | Per-rule evidence (existing), ML cap reason recorded, scoring explanation on the Risk page |
| Deception engine | Done | Decoy/honeytoken events, categories (file discovery, file access, honeytoken, credential access, admin probing) |
| Lab topology | Done | `/api/topology` from stored sessions + lab status file; Lab Topology page, details on click, playback |
| Geographic intelligence | Done | Genuine public IPs only; time/risk/category filters; diagnostics; synthetic preview separate and labelled; street tiles removed |
| Chatbot | Done | 10 new database-wide questions tested against stored rows; zero vs unknown distinguished |
| Reports | Done | CSV/JSON exports for sessions, events, risks, attackers, deception, ML (formula-injection guard); per-session JSON + print to PDF |
| Frontend | Done, needs on-site check | Soft light theme, new sidebar, 4 new pages; type-check, 46 unit tests, 27 mocked E2E, 19 live screenshots pass; `npm run lint/test/build` to run on Ubuntu |
| Documentation | Done | SOURCE_AUDIT, ARCHITECTURE, DATABASE_DESIGN, API_DOCUMENTATION, REMOTE_LAB_SETUP, TESTING, DEMO_GUIDE, SECURITY, IMPLEMENTATION_STATUS, RUN_WEBSITE |
| Tests | Done | 100 backend tests (99 pass, 1 skipped as root only) |

## Phase reports

### Phase 1 — Audit and baseline
* Inspected: every backend, script, honeypot, frontend page/component/hook and test file (see `SOURCE_AUDIT.md`).
* Created: `docs/SOURCE_AUDIT.md`. Baseline: 60 tests, 59 passed, 1 skipped.

### Phase 2 — Multi-attacker lab
* Created: `honeypot/client/attacker_profiles.json`, `scripts/simulate_attackers.sh`, `scripts/lab_manifest_tool.py`, `scripts/verify_lab_run.py`.
* Modified: `honeypot/client/simulate_attack.py` (profiles, hard limits, manifest line), `honeypot/dockerfile.client`, `scripts/demo_end_to_end.sh` (`attackers` mode).
* Options: `--profile normal|bruteforce|reconnaissance|file_discovery|http|honeytoken|all`, `--count 1..12`, `--run-name`, `--engine`, `--sequential`, `--analyse`, `--list`.

### Phase 3 — Second laptop (same Wi-Fi, confirmed)
* Created: `honeypot/ingress/gateway.py`, `honeypot/ingress/Dockerfile`, `scripts/remote_access.sh`, `scripts/check_remote_access.sh`, `scripts/remote_client_check.sh`, `backend/collectors/ingress.py`, `docs/REMOTE_LAB_SETUP.md`.
* Modified: `scripts/common.sh` (ingress checks, status file), `scripts/lab_setup.sh`, `scripts/export_logs.sh`, `honeypot/http_decoy/app.py` (`src_port`).

### Phase 4 — Collection and database
* Created: `backend/migrations.py`, `backend/collectors/log_reader.py`, `backend/collectors/lab_manifest.py`, `scripts/live_pipeline.sh`.
* Modified: `backend/collectors/collector.py`, `backend/deception/deception_engine.py`, `scripts/merge_logs.py` (no rewrite when nothing is new), `run_pipeline.sh` (migrations, manifest step, `--quiet`).
* Migrations: `schema_migrations`, `lab_runs`, `lab_attackers`, nullable `lab_attacker_id` + `gateway_ip` on `sessions`/`http_sessions`, `ingress_connections`, `ingest_state`, time indexes. No existing data is changed.

### Phase 5–6 — Intelligence, risk, API, streaming
* Created: `backend/api/intel.py`, `backend/streaming/event_stream.py`, `docs/API_DOCUMENTATION.md`.
* Modified: `backend/app.py` (new endpoints, validation, origin check, rate limits, threaded), `backend/api/queries.py` (`lab_attacker`, `http_chain` on investigations), `backend/detection/ml_detector.py` (Critical cap), `backend/chatbot/query_handler.py` (new questions).

### Phase 7 — Frontend
* Created: pages `Attackers`, `AttackerDetail`, `Sessions`, `LabTopology`, `AttackPlayback`; components `topology/TopologyGraph`, `topology/TopologyDetails`, `monitoring/LiveEventFeed`, `attackers/AttackerCard`, `intelligence/SessionCompare`, `intelligence/FingerprintGroups`, `intelligence/ModelStatusPanel`, `ExportPanel`; `hooks/useLiveEvents.ts`; types `attacker.ts`, `topology.ts`, `events.ts`; `utils/playback.ts`; `version.ts`.
* Modified: theme (`index.css`), layout (sidebar, top bar with live status and notifications, routes), Overview, Monitoring, GlobalMap (three views), Behavior, Devices, AIDetection, RiskAnalysis, Decoys, Honeypots (Lab Management), Reports, Settings (theme, stream, GeoIP, model, version), SessionDetail, Chatbot, colours of shared components.
* Reused instead of duplicated: `Devices.tsx` (Fingerprints), `AIDetection.tsx` (ML Detection), `Decoys.tsx` (Deception), `Honeypots.tsx` (Lab Management), `api/client.ts` + `api/endpoints.ts` (services), existing `PageHeader`, `EmptyState`, `ErrorState`, `FilterBar`, `RiskBadge`, `DataTable`.

### Phase 8 — Tests
* Created: `tests/test_lab_api.py`, `test_live_collection.py`, `test_simulation.py`, `test_ingress_gateway.py`, `frontend/src/tests/live.test.ts`. Modified: `test_ml_detector.py`, `fixtures/fake_docker.sh`, `test_lab_isolation.py`, e2e specs and fixtures.

### Phase 9 — Documentation
* Created: `docs/DEMO_GUIDE.md`, `docs/SECURITY.md`, `docs/IMPLEMENTATION_STATUS.md`. Updated: `ARCHITECTURE.md`, `DATABASE_DESIGN.md`, `TESTING.md`, `FINAL_REPORT.md`, `RUN_WEBSITE.md`.

## Known limitations

* Not run here: real Docker, real Cowrie sessions from the new client containers, the second laptop over Wi-Fi, iptables, `npm run lint`, `npm run test` (jsdom component tests), `npm run build`. Checklist in `TESTING.md` §6.
* Cowrie's default user database accepted every root password except a few; update 4 installs `honeypot/cowrie/userdb.txt` (demo credentials only) with `scripts/cowrie_configure.sh`.
* Live updates have a delay of about the `live_pipeline.sh` interval (default 5 s) because Cowrie's log is copied out with `docker cp` (the container has no log volume).
* Start/stop of containers in the browser exists since update 4 but is off unless the backend runs with `CYBERTRAP_LAB_CONTROL=1`.
* Only SSH sources are geolocated; HTTP sources are classified (private/public) but not looked up.
* Update 5 (public mode, CGNAT diagnostics, before-and-after risk history, terminal risk updates, pipeline start/status/stop, important-only notifications, secret masking): see `UPDATE5_NOTES.md`. Real public exposure, real Docker and the second laptop still need a manual test.
* Update 4 (honeypot portal, decoys, honeytoken, notifications, admin authentication, demo reset): see `UPDATE4_NOTES.md` for the file list and the honest test status.
