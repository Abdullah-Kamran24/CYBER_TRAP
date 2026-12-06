# CyberTrap API

Flask, `http://127.0.0.1:5000` (never exposed to the LAN). The React console uses
it through the Vite proxy at `/api`. Start: `python3 -m backend.app`.

**Authentication:** every route except `/api/auth/*` requires an administrator session
(`401 {"error": "Authentication required"}` otherwise). Requests from a client that is not
loopback (or listed in `CYBERTRAP_ADMIN_ALLOWED_IPS`) get `403`.

## Conventions

* JSON responses; timestamps are ISO-8601 UTC strings; missing values are `null` (never `0`).
* Paged lists: `?limit=1..200&offset=0..1000000` → `{"items": [...], "total": n, "limit": l, "offset": o}`.
* Errors: `{"error": "message"}` with `400` (invalid input), `404` (not found), `429` (rate limit), `503` (database missing / schema incomplete, or too many live streams).
* All SQL is parameterised; IDs in the URL are validated (`[A-Za-z0-9_.:-]`, ≤128 characters).
* No CORS headers are sent, so other websites cannot read responses. POST requests with a foreign `Origin` are refused with `403` (allowed: `http://localhost:5173`, `http://127.0.0.1:5173`, or `CYBERTRAP_ALLOWED_ORIGINS`).
* Rate limits per client address: chatbot 30/min, exports 20/min, stream connections 120/min, at most 20 open streams.
* Headers: `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.

## Endpoints

| Method & path | Purpose | Parameters |
|---|---|---|
| `GET /api/health` | Schema readiness, model file present (`503` if tables missing) | |
| `GET /api/dashboard` | Statistics, sessions by service and risk, recent sessions | |
| `GET /api/overview` | Dashboard plus critical/high counts, active connections, successful logins, decoy accesses, attack categories, hourly activity, latest events, lab status | |
| `GET /api/sessions` | SSH + HTTP sessions with risk, ML flag, lab attacker, gateway, duration, event count, client | paging, `service=SSH|HTTP`, `risk_level=Low|Medium|High|Critical|Unassessed`, `q` (ID/IP/attacker search, ≤64 chars), `attacker` (lab attacker ID), `session_id` |
| `GET /api/sessions/{id}` | Full investigation (session, risk, device, geolocation, chain, behaviour, ml, deception, timeline, related, `lab_attacker`, `http_chain`) | |
| `GET /api/sessions/{id}/events` | Events of one session | paging (limit ≤1000) |
| `GET /api/sessions/{id}/related` | Same-IP activity within 24 h, similar sessions, same fingerprint, same lab attacker, with the relation note | |
| `GET /api/events` | SSH + HTTP events | paging, `service`, `session_id`, `event_type` |
| `GET /api/attackers` | Lab attackers and source-IP groups with counts and highest risk | `kind=lab_attacker|source_ip_group` |
| `GET /api/attackers/{id}` | Attacker profile: sessions, commands, logins, stages, HTTP activity, fingerprints | `id` = lab attacker ID or `ip:<address>` |
| `GET /api/lab/runs` | Simulation runs (newest 50) | |
| `GET /api/lab/status` | Last lab status file and live-pipeline status (the API never runs Docker) | |
| `GET /api/attack-chains` | Stored SSH attack chains | paging |
| `GET /api/attack-chains/http` | HTTP chain summaries computed from decoy events | paging |
| `GET /api/behavior` | Stored pairwise similarities | paging |
| `GET /api/compare?a=&b=` | Comparison of any two sessions: fingerprint level, commands, authentication, timing, services, IP relation, behaviour, evidence, verdict | two different session IDs |
| `GET /api/devices` | SSH device fingerprints | paging |
| `GET /api/fingerprints` | SSH fingerprint groups and HTTP User-Agent groups with match confidence | |
| `GET /api/geolocation` | GeoLite2 records | paging |
| `GET /api/map` | Public IPs with valid coordinates only | paging, `risk_level`, `since`, `country_code` |
| `GET /api/map/summary` | GeoIP diagnostics with explicit categories | |
| `GET /api/topology` | Lab nodes (attackers, gateway, honeypots, pipeline) and edges from stored sessions | `since` |
| `GET /api/topology/events` | Chronological events for playback | `session_id` or `attacker`, `since`, `until`, `limit` ≤2000 |
| `GET /api/risk`, `GET /api/risks` | Unified SSH + HTTP risk with reasons and per-rule evidence | paging, `service`, `session_id` |
| `GET /api/ml/results` | Stored ML results | paging |
| `GET /api/ml/evaluation` | Evaluation file (synthetic data) | |
| `GET /api/ml/status` | Model name/version, file state, scored and unscored sessions, latest prediction, limitations | |
| `GET /api/deception` | Decoy statistics | |
| `GET /api/deception/events` | All HTTP decoy events | paging, `session_id`, `event_type` |
| `GET /api/honeytokens` | Honeytoken triggers (token values are never stored) | paging |
| `POST /api/chatbot` | `{"question": "...", "session_id": "optional"}` → `{"answer", "evidence", "session_id"?}` | question 1–500 chars |
| `GET /api/reports` | Available exports | |
| `GET /api/reports/export` | CSV or JSON download | `type=sessions|events|risks|attackers|deception|ml`, `format=csv|json` |
| `GET /api/reports/{id}` | JSON investigation report (attachment) | |
| `GET /api/stream` | Live updates (Server-Sent Events) | `Last-Event-ID` header or `cursor=<ssh_id>:<http_rowid>` |

## Live stream (`/api/stream`)

`Content-Type: text/event-stream`. First a `hello` event, then `cybertrap` events:

```
id: 412:96
event: cybertrap
data: {"kind":"ssh.command","label":"Shell command","service":"SSH","session_id":"a1b2c3d4e5f6",
       "source_ip":"172.20.0.5","command":"whoami","event_time":"2026-11-30T10:00:03+00:00","event_key":"412"}
```

Kinds: `ssh.connection`, `ssh.login.failed`, `ssh.login.success`, `ssh.command`, `ssh.client`,
`ssh.session.closed`, `ssh.event`, `http.request`, `http.probe`, `http.decoy`,
`http.honeytoken`, `http.admin_login`, `http.event`, `risk.updated` (score changed),
`chain.updated`, `ml.updated` (only once an ML result row exists), `attacker.linked`.
Keep-alive comments every 5 s; the connection rotates after 10 minutes (`bye` event) and the
browser resumes from the last id, so nothing is missed.

## Examples

```bash
curl -s http://127.0.0.1:5000/api/health
curl -s "http://127.0.0.1:5000/api/sessions?service=SSH&risk_level=Critical&limit=5"
curl -s "http://127.0.0.1:5000/api/compare?a=b2c3d4e5f6a1&b=c3d4e5f6a1b2"
curl -s http://127.0.0.1:5000/api/attackers
curl -N http://127.0.0.1:5000/api/stream
curl -s -X POST -H 'Content-Type: application/json' -d '{"question":"Which session has the highest risk?"}' http://127.0.0.1:5000/api/chatbot
curl -OJ "http://127.0.0.1:5000/api/reports/export?type=events&format=csv"
```


## Administrator, notifications, deception, reports (update 4)

| Method & path | Purpose | Parameters / body |
|---|---|---|
| `POST /api/auth/login` | Sign in; sets the HttpOnly session cookie | `{"username", "password"}`; `401` on failure; 10/min |
| `POST /api/auth/logout` | Sign out | |
| `GET /api/auth/me` | `{authenticated, username, setup_required, setup_command}` | public |
| `GET /api/audit` | Administrator audit log, newest first | paging (limit ≤500) |
| `GET /api/notifications` | Visible notifications (newest first) and unread count | `limit` ≤200, `unread=1` |
| `POST /api/notifications/read` | Mark read | `{"ids": [1,2]}` or `{"all": true}` |
| `POST /api/notifications/clear` | Hide the notification history (events are not changed) | |
| `GET /api/deception/overview` | Decoy and honeytoken definitions with access/download/trigger counts | |
| `GET /api/deception/alerts` | De-duplicated decoy and honeytoken alerts | paging, `alert_type=decoy.accessed|decoy.downloaded|honeytoken.triggered`, `protocol=SSH|HTTP`, `source_ip` |
| `GET /api/risk/config` | Thresholds (0-20 Low, 21-40 Medium, 41-70 High, 71-100 Critical) and weights | |
| `GET /api/reports/summary` | Summary report from stored records | `from`, `to` (ISO timestamps) |
| `GET /api/reports/summary/export` | Summary as `pdf` or `csv` attachment (audited) | `format`, `from`, `to` |
| `POST /api/lab/actions` | `start`/`stop` a CyberTrap container or `refresh` status (needs `CYBERTRAP_LAB_CONTROL=1`; audited) | `{"action", "target": "cowrie|http|ingress", "confirm": true}` |

Update 5 (additive):

| Endpoint | Purpose | Parameters |
|---|---|---|
| `GET /api/risk/changes` | Latest before-and-after attacker risk changes: previous and new score and level, change, rule, event type, session, explanation | `limit` (1–100, default 20) |

* `GET /api/risk/config` adds `failed_logins` (thresholds 3 / 5 within 60 s and the plain-language rule) and `rules` (event type and reason per rule).
* `GET /api/attackers/{id}` and `GET /api/sessions/{id}`: history rows add `previous_score`, `previous_level`, `score_change`, `trigger_rule`, `trigger_reason`, `trigger_event_type`, `trigger_session_id`, `trigger_event_time`, `rules_added`, `rules_removed`, `explanation`.
* `GET /api/attackers` items add `failed_logins`. The new kind `pending_attribution` (id `pending:<gateway IP>`) is used for gateway traffic whose client IP is not matched yet.
* `GET /api/dashboard` adds `decoy_accesses`, `decoy_downloads`, `high_only_sessions`, `critical_risk_sessions`, `ssh_sessions`.
* `GET /api/lab/status` adds `remote_access` (mode lan/public/disabled, LAN IP), `public_ip` (last `public_ip_check.sh` result) and `pending_attribution`. `live_pipeline` adds `pid`, `runs`, `failures`, `last_error` and `stale`.
* `GET /api/deception/alerts` items add `risk_points`, `session_risk_score` and `session_risk_level`.
* `GET /api/reports/summary` adds `deception` (each decoy/honeytoken alert with session risk), `risk_changes`, and `top_sessions[].rules`. The CSV export has `deception` and `risk_changes` sections.
* Planted token values are masked in every response (`[HT-001 redacted]`).

Changed endpoints (additive fields only):

* `GET /api/events` adds `category=failed_login|suspicious|decoy|honeytoken`, `risk_level=High|Critical|High+`, `q` (source IP or session ID); items include `risk_level`, `risk_score`, `stage`.
* `GET /api/attackers` items include `attacker_risk_score`, `attacker_risk_level`, `protocols`.
* `GET /api/attackers/{id}` adds `source_profile` (observed / inferred / unavailable), `attacker_risk` (factors, context, history), `deception_alerts`, `timeline`.
* `GET /api/sessions/{id}` adds `deception_alerts` and `risk_history`.
* `GET /api/overview` adds `recent_alerts`, `recent_attackers`, `events_by_protocol`, `stats.decoy_alerts`; `GET /api/dashboard` adds `failed_logins_ssh` / `failed_logins_http` (`failed_logins` now counts both).
* `GET /api/lab/status` adds `database`, `backend`, `last_collection`, `controls_enabled`.
* `GET /api/stream` sends `notification` messages; the SSE id is now `ssh:http:notification` (two-part ids are still accepted; ids beyond the stored maximum are clamped).
