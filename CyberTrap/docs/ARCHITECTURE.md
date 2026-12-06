# CyberTrap architecture

CyberTrap is a laboratory honeypot and investigation system. Everything runs on one
Ubuntu machine. The honeypots sit on an isolated Docker network, and the analysis
backend and website listen on `127.0.0.1` only.

## System diagram

```mermaid
flowchart LR
    subgraph SRC["Attacker sources"]
        A["Simulated attackers A–L<br/>one container each<br/>simulate_attackers.sh"]
        L2["Laptop 2 (approved, same Wi-Fi)"]
    end
    L2 -- "LAN :2222 / :8080<br/>firewall allowlist" --> GW["cybertrap_ingress<br/>LAN IP only · allowlist<br/>connection log"]
    subgraph LAB["Docker network cybertrap_lab (Internal=true, no internet)"]
        S["Cowrie SSH honeypot<br/>cybertrap_cowrie :2222"]
        H["Adaptive HTTP decoy<br/>cybertrap_http :8080"]
    end
    A -- "SSH logins + commands" --> S
    A -- "HTTP recon, decoys, honeytoken" --> H
    GW --> S
    GW --> H
    A -. "CYBERTRAP_MANIFEST<br/>(own source IP)" .-> MF[("logs/lab_manifest.jsonl")]

    S -- "cowrie.json" --> X["export_logs.sh<br/>(live_pipeline.sh every 5 s)"]
    H -- "http_events.json" --> X
    GW -- "ingress.json" --> X
    X --> LOGS[("logs/")]

    subgraph PIPE["run_pipeline.sh"]
        M0["Migrations"] --> P1["Collector (incremental)<br/>+ ingress source-IP resolution"]
        P1 --> P4["Deception engine"] --> LM["Lab manifest<br/>attacker ↔ session links"]
        LM --> P2a["Fingerprint + GeoLite2"] --> P2b["Attack chains"] --> P2c["Behaviour + similarity"]
        P2c --> P3a["Rule engine"] --> P3b["ML detector + combined risk"]
    end
    LOGS --> PIPE
    MF --> LM
    PIPE --> DB[("SQLite<br/>database/cybertrap.db")]
    DB --> API["Flask API (read-only)<br/>127.0.0.1:5000<br/>REST + /api/stream (SSE)"]
    API --> V["Vite proxy /api"] --> W["React console<br/>localhost:5173<br/>soft light theme"]
```

## Components

| Layer | Component | Files | Responsibility |
|---|---|---|---|
| Lab | Attacker clients | `honeypot/dockerfile.client`, `honeypot/client/simulate_attack.py`, `honeypot/client/attacker_profiles.json`, `scripts/simulate_attackers.sh` | Profiles normal, bruteforce, reconnaissance, file_discovery, http, honeytoken (plus the legacy scenarios). One container per attacker, own source IP, own banner/User-Agent, bounded brute force, manifest line per attacker. Refuses public targets. |
| Lab | LAN ingress | `honeypot/ingress/gateway.py`, `scripts/remote_access.sh`, `scripts/check_remote_access.sh` | Second-laptop access: published on the LAN IP only, double allowlist, connection log for source-IP preservation. |
| Lab | SSH honeypot | Cowrie container | Emulated shell; logs connections, client banner, HASSH, logins, commands, downloads. |
| Lab | HTTP decoy | `honeypot/http_decoy/app.py` | Logs every request. Adapts: probing raises the deception level faster and unlocks synthetic documents and a honeytoken. Never stores passwords or token values. |
| Collection | Log export | `scripts/export_logs.sh`, `scripts/merge_logs.py` | Copies logs out of the containers, keeps history across restarts, skips partial lines. |
| Phase 1 | Collector | `backend/collectors/collector.py`, `log_reader.py`, `ingress.py`, `lab_manifest.py`, `backend/migrations.py` | Versioned migrations; incremental, rotation-safe import of Cowrie events with deterministic keys; real client IP from the ingress log; lab attacker ↔ session links. |
| Live | Live pipeline + stream | `scripts/live_pipeline.sh`, `backend/streaming/event_stream.py`, `frontend/src/hooks/useLiveEvents.ts` | Export + analysis every 5 s in its own process; SSE stream of new events and changed risk/chain/ML/attacker values; browser reconnects and resumes. |
| Phase 4 | Deception engine | `backend/deception/*` | Imports HTTP events; explainable decoy risk with per-rule evidence. |
| Phase 2 | Intelligence | `backend/intelligence/*` | Client fingerprint, IP classification and GeoLite2 estimate, attack chains, behaviour patterns, session similarity. |
| Phase 3 | Detection | `backend/detection/*` | Rule-based risk with evidence and possible SSH/HTTP correlation (same source IP within 24 h); Isolation Forest anomaly flag; combined risk. |
| Shared | Correlation settings | `backend/correlation.py` | One place for the 24-hour window and the "possible correlation, not identity" note used by the API, rule engine, deception engine and chatbot. |
| Phase 6 | Chatbot | `backend/chatbot/query_handler.py` | Deterministic intent matcher over stored evidence. |
| API | Flask | `backend/app.py`, `backend/api/queries.py`, `backend/api/intel.py` | Read-only SQLite connection; 35 REST routes plus the SSE stream (see API_DOCUMENTATION.md); origin check and rate limits. |
| UI | React console | `frontend/` | 16 sidebar pages + session, attacker and playback views; soft light theme (dark optional); live updates; topology, comparison, exports. |

## Pipeline order and why

0. **Migrations**: add any missing tables/columns (never destructive).
1. **Collector**: SSH events must exist before anything else; sessions that came through the ingress gateway get the real client IP.
2. **Deception engine**: HTTP events are imported before the rule engine so SSH risk can correlate with decoy activity from the same source IP within 24 hours.
2b. **Lab manifest**: imports runs/attackers and links sessions by reported source IP + active window (after source-IP resolution, before analysis).
3. **Intelligence engine**: fingerprint and geolocation for each SSH session.
4. **Attack chain**: ordered stages per session.
5. **Behaviour engine**: features and patterns (needs chains) and pairwise similarity.
6. **Rule engine**: risk with evidence (needs events and decoy data).
7. **ML detector**: scores behaviour profiles and writes the final combined risk. `ml_results` and `combined_risk` are rebuilt from scratch in one transaction on every run, so a missing or incompatible model, an incomplete feature vector or a scoring error leaves **no** ML row for that session (never an old one); combined risk then equals the rule score with `ml_points` NULL.

Every step recomputes from stored data, so running the pipeline twice gives the same result.

## Risk model

| Source | Rules (points) |
|---|---|
| SSH rules | decoy login 20 · ≥5 failed logins within 60 s 30 (else ≥3 failed 15) · ≥3 usernames 15 · ≥2 discovery commands 15 · credential file read 20 · tool download 25 · execution/persistence 20 · defense evasion 15 · privilege escalation 15 · same IP downloaded HTTP decoys 15 · same IP used honeytoken 25 |
| ML | +15 when the Isolation Forest flags the session (synthetic training baseline). An ML flag can never by itself make a session Critical: if rule evidence alone is below 80, the combined score is held at 79 (High) and the reason is recorded. |
| HTTP rules | decoy download 15 · multiple decoys 20 · administrative decoy 15 · locked/unknown decoy 15 · path probing 15 · fake admin login 20 · level 3 reached 10 · honeytoken 60 · same IP logged into SSH 10 |

The two "same IP" rules fire only for activity within 24 hours of the session and are labelled *Possible correlation*; the first evidence line always states that this is IP-based correlation, not verified attacker identity.

Totals are capped at 100. Levels: Low 0–29, Medium 30–59, High 60–79, Critical 80–100.
Scores are experimental investigation priorities, not probabilities.

## Cross-service correlation

SSH sessions and HTTP decoy sessions are linked only when **both** hold:

* the same source IP address, and
* their activity periods are within 24 hours of each other (in either direction): `http.first_seen <= ssh.last_seen + 24 h` and `http.last_seen >= ssh.first_seen - 24 h`.

The window is computed at query time with SQLite `julianday()`, so no schema change was needed.
The investigation API adds `related.correlation = {basis, window_hours, note}` next to the
existing `ssh_sessions` / `http_events` lists (existing fields unchanged). The website, rule
engine, deception engine and chatbot all describe these links as *possible correlations*: a
shared IP can be NAT, a shared lab client or a proxy.

## Lab isolation gate

`scripts/lab_setup.sh`, `scripts/simulate_attack.sh`, `scripts/simulate_attackers.sh` and `scripts/remote_access.sh` call `require_isolation` (in
`scripts/common.sh`) before starting anything:

* the lab network must exist with `Internal=true` (`docker network inspect -f '{{.Internal}}'`);
* each honeypot container must be attached to the lab network and to no non-internal network;
* no honeypot port may be published on a non-loopback host interface (`127.0.0.1`/`::1` only);
* if the ingress gateway exists, it may only be on `cybertrap_lab` + `cybertrap_ingress` and publish 2222/8080 on the approved LAN IP (`ingress_problems`).

If a check fails the script prints `[SECURITY]` lines with the fix commands and exits 1. It
never deletes or modifies an existing network or container. `./scripts/lab_setup.sh --status`
shows the same checks and exits 1 when anything is not isolated.

## Security boundaries

* Honeypots run on an internal Docker network with no route to the internet; setup and the simulator refuse to run when the network or a container is not isolated; the simulator refuses public targets.
* The Flask API opens SQLite read-only and binds to `127.0.0.1`; the website proxies through Vite. The second laptop reaches only the ingress gateway, never the API or website.
* No endpoint runs commands, controls containers or retrains the model.
* Passwords, honeytoken values and other secrets are never stored or displayed.
* All decoy files and tokens are synthetic. The ML model is trained on synthetic data and labelled as such everywhere.
* Device fingerprints describe client software; geolocation is approximate network geography. Neither identifies a person.

## Multiple attackers and source IPs

`simulate_attackers.sh` starts one short-lived client container per attacker on the internal
network at the same time (one second apart), so Docker gives each its own address. Each
client reports the address its own socket used in a `CYBERTRAP_MANIFEST` line. Sessions are
linked to an attacker only when Cowrie/the decoy recorded that same address inside the
attacker's active window; `scripts/verify_lab_run.py` prints and saves the comparison
(reported vs recorded IP) to `reports/lab_run_<id>.md`. With `--sequential`, Docker may reuse
an address; the time window still separates the attackers, and the report says so.

See also: SECURITY.md, REMOTE_LAB_SETUP.md, API_DOCUMENTATION.md, DATABASE_DESIGN.md.
