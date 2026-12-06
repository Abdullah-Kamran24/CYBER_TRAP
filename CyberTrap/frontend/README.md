# CyberTrap investigation console (Phase 9 frontend)

React + TypeScript + Vite console for the CyberTrap laboratory. It reads the existing
read-only Flask API (`backend/app.py`) through the Vite `/api` proxy. It never touches
SQLite directly, never runs commands and never shows invented data.

```
React console 127.0.0.1:5173 ──/api──▶ Vite proxy ──▶ Flask 127.0.0.1:5000 ──▶ SQLite (14 tables)
```

## Requirements

| Tool | Version |
|---|---|
| Node.js | 20.19+ or 22.12+ (LTS). Check with `node --version` |
| npm | 10+ |
| Flask backend | Phase 8, running on 127.0.0.1:5000 |

If Node.js is missing, install a current LTS from https://nodejs.org/ or with nvm
(`nvm install --lts`). The Ubuntu `apt` package is usually too old for Vite 7.

## First-time setup

```bash
cd ~/CyberTrap/frontend
npm install                 # creates node_modules and package-lock.json (commit the lockfile)
```

Do not use `--force` or `--legacy-peer-deps`; all versions in `package.json` are mutually compatible
(React 19, React Router 7, TanStack Query 5, Recharts 3, React Leaflet 5, Tailwind CSS 4, Vite 7).

## Running the whole system (four terminals)

```bash
# Terminal A: honeypot containers (existing containers only)
sudo docker ps
sudo docker start cybertrap_cowrie cybertrap_http

# Terminal B: export the latest logs first, then process them
cd ~/CyberTrap && source venv/bin/activate
./run_pipeline.sh

# Terminal C: Flask API
cd ~/CyberTrap && source venv/bin/activate
python3 -m backend.app          # http://127.0.0.1:5000/api/health

# Terminal D: this console
cd ~/CyberTrap/frontend
npm run dev                     # open http://127.0.0.1:5173
```

Stop servers with Ctrl+C. After the pipeline finishes, the console picks up new records on its
next refresh (every 10 s by default; change it in Settings).

## Scripts

| Command | What it does |
|---|---|
| `npm run dev` | Development server on 127.0.0.1:5173 with `/api` proxy |
| `npm run build` | Type-check (`tsc -b`) and build `dist/` |
| `npm run preview` | Serve the production build on 127.0.0.1:4173 (also proxies `/api`) |
| `npm run lint` | ESLint (blocks `dangerouslySetInnerHTML` and `eval`) |
| `npm run test` | Vitest unit and component tests (jsdom) |
| `npx playwright install chromium` | One-time browser download for E2E tests |
| `npm run test:e2e` | Playwright E2E tests. Starts `npm run dev` itself; every `/api` call is mocked with fixtures, so Flask is not needed and the real DB is never touched |

Never start Vite with `--host 0.0.0.0`. Both servers bind to 127.0.0.1 only.

## Pages

| # | Route | Page | API |
|---|---|---|---|
| 01 | `/` | Overview: 8 metric cards, priority gauge, service donut, risk bars, recent sessions, mini world map, readiness | `/dashboard`, `/health`, `/geolocation` |
| 02 | `/monitoring` | Live Monitoring: events/sessions tabs, server-side filters and pagination, pause/refresh | `/events`, `/sessions` |
| 03 | `/devices` | Device Intelligence: fingerprints, detail panel, geolocation table | `/devices`, `/geolocation`, `/sessions/:id` |
| 04 | `/map` | Global Threat Map: risk-coloured markers, offline vector heatmap, optional OpenStreetMap street view, separate labelled synthetic demo view, country focus, table fallback | `/map`, `/geolocation`, `/ml/results` |
| 05 | `/attack-chains` | Attack Chains: reconstructed SSH sessions and stage sequences | `/attack-chains` |
| 06 | `/behavior` | Behavioral Fingerprinting: stored similarity pairs and 4-component breakdown | `/behavior` |
| 07 | `/ai` | AI Anomaly Detection: evaluation metrics, confusion matrix, signed score chart, predictions | `/ml/results`, `/ml/evaluation`, `/health` |
| 08 | `/risks` | Risk Analysis: expandable explanations, rule vs ML points, cap notes | `/risks` |
| 09 | `/honeypots` | Honeypot Management: read-only service cards, data path, copyable commands | `/dashboard`, `/sessions` |
| 10 | `/decoys` | Smart Decoys: file requests, adaptive levels, configured documents, filterable decoy activity, honeytoken events | `/deception`, `/deception/events`, `/honeytokens` |
| 11 | `/chatbot` | Security Chatbot: database intent assistant with evidence tables | `POST /chatbot`, `/sessions` |
| 12 | `/reports` | Reports: preview, JSON download, print / save as PDF | `/sessions/:id`, `/reports/:id` |
| 13 | `/settings` | Settings: refresh interval, pause, UTC/local time, sidebar, readiness, model info | `/health`, `/ml/evaluation` |
| – | `/sessions/:id` | Shared session investigation (overview, timeline, device/geo, behaviour, ML/risk, deception) | `/sessions/:id` |

All 18 API contracts are wrapped in `src/api/endpoints.ts` and typed in `src/types/api.ts`
(`GET /api/deception/events` lists every HTTP decoy event; `/api/map` rows carry the session's
`risk_level` for risk-coloured markers; risks and investigations include per-rule `evidence`).

## Global Threat Map

* **Vector (offline, default)**: world outline from Natural Earth 1:110m (`world-atlas`, bundled
  in the build). Countries are shaded by geolocated session count, markers sit at estimated
  coordinates with dashed accuracy circles, and selecting a country or marker opens its sessions.
  It makes no network requests.
* **Street tiles (opt-in)**: React Leaflet with OpenStreetMap tiles. Loaded only after you press
  *Load street tiles*. Tile requests contain only z/x/y tile coordinates, never source IPs.
* Lab traffic comes from private Docker addresses (172.20.0.x). These have no public geography,
  so an empty map with an explanation is the **expected** result. The console never fabricates
  coordinates. The map fills automatically if a public source IP is ever geolocated by the pipeline.

## Data honesty rules built into the UI

* Missing values show *Not available* / *Unassessed*, never 0 or Low.
* Evaluation fractions are multiplied by 100; similarity values are already percentages.
* Decision scores are shown signed (negative = unusual) and never as probabilities.
* Risk scores are displayed as stored; the console never recalculates them.
* Container status is always *Not verified by API*; health only means the schema exists.
* Commands, usernames and details are rendered as plain React text (`<img onerror>` stays text).
* Only four non-sensitive UI preferences are stored in `localStorage`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Top bar says *API offline* | Start Flask: `python3 -m backend.app` from `~/CyberTrap` with the venv active |
| *Received HTML instead of JSON* | Start Vite from `frontend/` so `vite.config.ts` (with the `/api` proxy) is used |
| *Schema incomplete* / HTTP 503 | Run `./run_pipeline.sh`; check `/api/health` for missing tables |
| AI page: evaluation unavailable (404) | `python3 ml/train_model.py`, then rerun the pipeline |
| Map is empty | Expected for private lab IPs |
| Port 5173 already in use | Find the process with `ss -ltnp | grep 5173`; do not kill unrelated services |
| `npm install` peer-dependency error | Use Node 20.19+/22.12+ and a clean install (`rm -rf node_modules package-lock.json && npm install`) |

See `../docs/PHASE9_IMPLEMENTATION_REPORT.md` for the API mapping, deviations from the spec,
test results and known limitations.
