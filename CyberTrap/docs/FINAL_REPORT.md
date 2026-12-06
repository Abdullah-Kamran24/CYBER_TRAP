# CyberTrap: an adaptive honeypot and attack investigation system

*Final project report (draft for submission). Replace the bracketed items with your own details.*

**Student:** [name] · **Supervisor:** [name] · **Course:** Information Security · **Date:** [date]

---

## Abstract

CyberTrap is a laboratory system that lures simulated attackers into decoy services, records
everything they do, and turns those records into explainable investigations. An SSH honeypot
(Cowrie) and a purpose-built adaptive HTTP decoy run on an isolated Docker network. A Python
pipeline collects their logs into SQLite, reconstructs each attack as an ordered chain, builds
technical client fingerprints and behaviour profiles, compares sessions for similarity, scores
risk with transparent rules backed by stored evidence, and adds an Isolation Forest anomaly
signal. A React investigation console and a database-driven chatbot let an examiner follow any
attack from the first connection to the final risk decision. Every score is explained by the
events that produced it, and every synthetic element (decoys, honeytoken, ML training data,
demo map points) is labelled as synthetic.

## 1. Introduction

Honeypots attract unauthorised activity to systems that have no legitimate users, so any
interaction is worth investigating. Raw honeypot logs, however, are hard to interpret. CyberTrap's
aim is to make that interpretation explicit: what happened, in what order, what it resembles, how
risky it is and *why*.

### Objectives

1. Capture SSH login attempts, commands and HTTP requests reliably and without duplicates.
2. Turn raw events into investigations: fingerprint, location estimate, attack chain, behaviour.
3. Explain risk with rules and evidence, supported (not replaced) by machine learning.
4. Adapt the decoy to the visitor's behaviour and link decoy activity to investigations.
5. Present everything in a web console with a global threat map and an investigation chatbot.
6. Test the system end to end with a controlled, reproducible attack simulation.

### Scope and ethics

The system is used only inside an isolated laboratory network with a controlled test client.
The simulator refuses public targets. No real credentials or university data exist in any decoy.
Passwords and token values submitted to the honeypots are never stored. Fingerprints describe
client software and geolocation is approximate network geography: neither identifies a person.

## 2. System design

See `docs/ARCHITECTURE.md` (component diagram) and `docs/DATABASE_DESIGN.md` (14-table schema
and ER diagram).

* **Lab layer:** Cowrie SSH (port 2222), adaptive HTTP decoy (port 8080) and a test client on the
  internal Docker network `cybertrap_lab`.
* **Collection:** `export_logs.sh` copies logs from the containers, merges them into `logs/`
  (history survives container restarts) and skips partially written lines.
* **Analysis pipeline:** collector → deception engine → intelligence → attack chain → behaviour
  and similarity → rule engine → ML detector (`run_pipeline.sh`).
* **Presentation:** read-only Flask API on `127.0.0.1:5000`; React console on `127.0.0.1:5173`.

## 3. Implementation

### 3.1 Reliable capture (Phase 1)
Each Cowrie event receives a deterministic SHA-256 key built from its session, type, time and
content; inserts use `INSERT OR IGNORE`, so the pipeline can run any number of times. Rotated
Cowrie logs are imported, kex algorithms and terminal size are kept in a `details` column, and
login passwords are discarded at import. The HTTP decoy writes one JSON object per request in a
fixed format (key, session, IP, type, user agent, time, details).

### 3.2 Attacker intelligence (Phase 2)
* **Fingerprint:** client family and banner, HASSH, negotiated key-exchange, host-key,
  encryption and MAC algorithms, terminal size. Operating system, device and MAC address are
  always reported as unknown because SSH metadata cannot reveal them.
* **Geolocation:** IPs are classified (public, private, loopback, CGNAT, documentation…); only
  public IPs are looked up in GeoLite2, with the accuracy radius stored.
* **Attack chain:** every event is classified into stages (connection, authentication,
  identity/system/network/process/file discovery, credential access, tool download, execution
  preparation, persistence, defense evasion, privilege escalation) and ordered in time.
* **Behaviour:** nine numeric features plus readable patterns (for example *rapid repeated login
  attempts*, *discovery commands: whoami, id, uname*).
* **Similarity:** weighted comparison of features (40 %), command sequence (30 %), activity
  sequence (20 %) and usernames (10 %), with weights renormalised when evidence is missing.

### 3.3 Explainable risk and AI (Phase 3)
The rule engine assigns points per rule and stores, for each fired rule, the exact events that
triggered it. Cross-service rules raise SSH risk when the same source IP downloaded HTTP decoys
or used the honeytoken within 24 hours of the session; these are reported as *possible
correlations*, because a shared IP address does not prove the same attacker. The Isolation Forest, trained on synthetic sessions, adds 15 points when
it flags a session, and its explanation names the features furthest from the training median.
The combined score is capped at 100 and mapped to Low/Medium/High/Critical.
ML results are rebuilt on every run: if the model is missing or incompatible, or a session's
feature vector is incomplete, no ML result is kept for it and the combined score falls back to
the rule score, so an old anomaly flag can never be shown as current.

### 3.4 Adaptive deception (Phase 4)
The HTTP decoy counts interactions; suspicious actions (probing `/admin` or `/.env`, a fake admin
login, requesting locked documents) count triple, so probing visitors reach the advanced level
sooner. Higher levels reveal more synthetic documents (including an administrative backup file)
and a honeytoken form. The deception engine scores each HTTP session with evidence, and the
investigation page shows HTTP and SSH activity from the same address within 24 hours as
*possibly related activity*, with a note that this is IP-based correlation, not identity.

### 3.5 Website and global threat map (Phase 5)
Thirteen pages and a shared investigation page display only API data. The map plots only public
IPs with GeoLite2 coordinates, colours markers by session risk and labels locations as
approximate. A separate *Synthetic demo* view, using reserved documentation IP ranges, shows how
public sources would appear without ever mixing with real records.

### 3.6 Investigation chatbot (Phase 6)
A deterministic intent matcher answers questions such as *Which session has the highest risk?*,
*What commands did this attacker execute?*, *Why was this session classified as suspicious?*,
*Did this session access any decoy files?* and *What happened first?* using the same query layer
as the investigation page, and returns the stored records as evidence. It refuses imperative
requests and cannot run commands or arbitrary SQL.

### 3.7 Multiple attackers, second laptop and live monitoring (update 3)
`simulate_attackers.sh` runs up to twelve simulated attackers at once, one container each, so
every attacker has its own source IP, banner or User-Agent, profile (normal, bruteforce,
reconnaissance, file discovery, HTTP reconnaissance, honeytoken) and lab attacker ID. Each
reports the address its socket used; sessions are linked to it only when the honeypot recorded
that address inside the attacker's active window, and a verification report compares both.
A second laptop on the same Wi-Fi reaches the honeypots only through an allowlisted gateway
published on the LAN IP; the honeypot network stays internal, and the gateway's connection log
restores the laptop's real IP in every session. A live pipeline exports and analyses logs every
five seconds and a Server-Sent Events stream pushes new events and changed risk, attack-chain
and ML values to the redesigned light-theme console (topology, playback, session comparison,
attackers, exports). An ML anomaly can no longer by itself raise a session to Critical.

## 4. Testing and results

See `docs/TESTING.md`. Summary:

| Level | Tests |
|---|---|
| Backend unit + integration | 100 tests: everything below plus lab manifest linking, ingress source-IP resolution, migrations, incremental collection, all new endpoints, live stream, multi-attacker and remote-access scripts (simulated Docker), ingress gateway, ML Critical cap, new chatbot questions |
| Frontend unit | 46 tests: API layer, formatting, risk and evidence helpers, synthetic dataset rules, map IP-type breakdown, live-stream parsing and reconnection, playback timing, topology layout, navigation aliases, theme preference |
| Browser E2E | 27 Playwright scenarios with a mocked API (including a live stream message), plus a 19-page screenshot run against the live API |
| End-to-end lab run | `scripts/demo_end_to_end.sh` proves new activity increases database records |

**Results from the lab run:** [paste the `db_status.py --compare` table and screenshots from
`docs/screenshots/` here].

Representative outcome on the fixture scenarios: the *normal* session scored Low (20, decoy
login only), the *brute force* session Medium (30), and both *suspicious* sessions Critical
(rule total 185, capped at 100) with ML anomaly flags; the two suspicious sessions were 84.6 %
similar with matching technical fingerprints.

## 5. Limitations

* Results come from a controlled lab with a scripted client; they do not measure performance
  against real attackers.
* The ML model is trained and evaluated on synthetic data; its metrics are not real-world accuracy.
* Lab IPs are private, so the real map is empty; geolocation is only an estimate when used.
* SSH↔HTTP correlation uses only the source IP and a fixed 24-hour window. It can link
  unrelated users behind the same address (NAT, proxies, the shared lab client) and miss one
  attacker who changes address or waits longer than 24 hours. It is shown as a possible
  correlation, never as attribution.
* Behavioural similarity measures how alike two recorded sessions look; scripted tools make
  different people look the same, so high similarity is a lead, not proof.
* The isolation gate checks Docker's `Internal` flag, attached networks and published ports.
  It cannot detect host-level changes made outside Docker (for example custom iptables rules or
  a container started later by hand without the scripts); re-run `./scripts/lab_setup.sh --status`
  after any manual change.
* Without the GeoLite2 files (licensed separately from MaxMind) public IPs are stored with the
  status *City database missing* and are not mapped.
* Cowrie is an emulated shell; commands are recorded, not executed.
* The console has no authentication and is intended for `127.0.0.1` only.
* Distinct source IPs depend on the attackers running at the same time; with `--sequential`
  Docker may reuse an address and only the time window separates attackers.
* Cowrie's default user database rejects only a few root passwords, so the brute-force
  profile uses `root` for every failed attempt (other usernames would be accepted).
* The second-laptop path was verified with a simulated Docker CLI and a local gateway test,
  not over real Wi-Fi in the build environment; run `./scripts/check_remote_access.sh` on site.

## 6. Future work

* Train the anomaly model on a larger set of controlled-lab sessions and compare with the synthetic baseline.
* Mount the Cowrie log directory as a volume so live collection does not need `docker cp`.
* Additional decoy services (for example FTP or a database banner).
* Authentication and role separation if the console is ever exposed beyond localhost.

## 7. Conclusion

CyberTrap demonstrates the complete path from an attacker action to an explained conclusion:
a command typed by the test client becomes a stored event, is classified, scored with visible
evidence, correlated with decoy activity and can be questioned through the console and chatbot.

## Appendices

* A. Demonstration script: `docs/DEMONSTRATION_SCRIPT.md`
* B. Architecture: `docs/ARCHITECTURE.md`
* C. Database design: `docs/DATABASE_DESIGN.md`
* D. Testing guide and results: `docs/TESTING.md`
* E. Run guide: `RUN_WEBSITE.md`
