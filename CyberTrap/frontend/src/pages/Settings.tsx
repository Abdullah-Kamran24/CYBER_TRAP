import { useState } from 'react'
import { Database, Globe2, Radio, RotateCcw, Scale, ScrollText, SlidersHorizontal } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import Panel from '../components/Panel'
import StatusBadge from '../components/StatusBadge'
import KeyValuePanel from '../components/KeyValuePanel'
import CommandBlock from '../components/CommandBlock'
import ErrorState from '../components/ErrorState'
import LoadingSkeleton from '../components/LoadingSkeleton'
import { useAuditLog, useHealth, useLabStatus, useMapSummary, useMlEvaluation, useMlStatus, useRiskConfig } from '../hooks/useApi'
import { pipelineState } from '../components/monitoring/PipelineRiskPanel'
import { useAuth } from '../hooks/useAuth'
import DataTable from '../components/DataTable'
import Pagination from '../components/Pagination'
import QueryView from '../components/QueryView'
import EmptyState from '../components/EmptyState'
import RiskBadge from '../components/RiskBadge'
import type { AuditEntry } from '../types/api'
import { useLiveEvents } from '../hooks/useLiveEvents'
import Timestamp from '../components/Timestamp'
import { APP_VERSION } from '../version'
import { DEFAULT_PREFERENCES, usePreferences, type Preferences } from '../hooks/usePreferences'

const REQUIRED_TABLES = [
  'sessions', 'events', 'risk_assessments', 'device_fingerprints', 'geolocations', 'attack_chains', 'attack_chain_events',
  'behavior_profiles', 'session_similarities', 'ml_results', 'combined_risk', 'http_sessions', 'deception_events', 'deception_assessments',
]

function Toggle({ id, label, description, checked, onChange }: { id: string; label: string; description: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="flex items-start justify-between gap-4 py-3">
      <div>
        <label htmlFor={id} className="text-[13.5px] font-medium text-fg">
          {label}
        </label>
        <p className="text-xs text-muted">{description}</p>
      </div>
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={() => onChange(!checked)}
        className={`relative h-6 w-11 shrink-0 rounded-full border transition-colors ${checked ? 'border-accent/60 bg-accent/30' : 'border-line bg-surface'}`}
      >
        <span className={`absolute top-0.5 h-[18px] w-[18px] rounded-full bg-fg transition-transform ${checked ? 'translate-x-[22px]' : 'translate-x-0.5'}`} />
      </button>
    </div>
  )
}

function AuditLog() {
  const [offset, setOffset] = useState(0)
  const [limit, setLimit] = useState(25)
  const audit = useAuditLog({ limit, offset })
  return (
    <Panel
      className="mt-4 md:mt-6"
      title={<span className="flex items-center gap-2"><ScrollText size={15} aria-hidden="true" /> Administrator audit log</span>}
      description="Sign-ins, sign-outs, report downloads, notification management, lab actions and demo resets. Separate from honeypot attack events; passwords are never recorded."
      actions={<button type="button" className="btn btn-sm" onClick={() => void audit.refetch()}>Refresh</button>}
    >
      <QueryView query={audit}>
        {(page) => (
          <>
            <DataTable<AuditEntry>
              caption="Administrator actions, newest first"
              rows={page.items}
              rowKey={(e) => String(e.id)}
              empty={<EmptyState compact title="No administrator actions recorded yet" />}
              columns={[
                { key: 'time', header: 'Time', render: (e) => <Timestamp value={e.occurred_at} /> },
                { key: 'user', header: 'Administrator', render: (e) => <span className="font-mono text-xs">{e.username ?? '—'}</span> },
                { key: 'action', header: 'Action', render: (e) => <span className="font-mono text-xs text-fg">{e.action}</span> },
                { key: 'outcome', header: 'Outcome', render: (e) => <StatusBadge state={e.outcome === 'success' ? 'ok' : e.outcome === 'refused' ? 'warn' : 'down'} label={e.outcome} /> },
                { key: 'ip', header: 'Client', render: (e) => <span className="font-mono text-xs">{e.client_ip ?? '—'}</span> },
                { key: 'details', header: 'Details', render: (e) => <span className="block max-w-[340px] truncate font-mono text-[11px] text-muted">{Object.keys(e.details ?? {}).length ? JSON.stringify(e.details) : '—'}</span> },
              ]}
            />
            {page.total > 0 && <Pagination total={page.total} limit={limit} offset={offset} onChange={setOffset} onLimitChange={(l) => { setLimit(l); setOffset(0) }} label="entries" />}
          </>
        )}
      </QueryView>
    </Panel>
  )
}

function RiskSettings() {
  const config = useRiskConfig()
  return (
    <Panel title={<span className="flex items-center gap-2"><Scale size={15} aria-hidden="true" /> Risk thresholds and weights</span>}
      description="Configured in backend/detection/risk_config.py (override with CYBERTRAP_RISK_CONFIG). Read-only here.">
      <div className="p-4 md:p-5">
        <QueryView query={config} compact>
          {(data) => (
            <div className="space-y-4">
              <ul className="flex flex-wrap gap-2">
                {data.thresholds.map((t) => (
                  <li key={t.level} className="flex items-center gap-2 rounded-lg border border-line-soft px-2.5 py-1.5 text-xs">
                    <RiskBadge level={t.level} /> <span className="font-mono text-fg-soft">{t.min}–{t.max}</span>
                  </li>
                ))}
              </ul>
              <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs sm:grid-cols-3">
                {Object.entries(data.weights).filter(([, v]) => v > 0).map(([rule, points]) => (
                  <div key={rule} className="flex justify-between gap-2 border-b border-line-soft py-1">
                    <dt className="truncate text-muted">{rule.replace(/_/g, ' ')}</dt>
                    <dd className="font-mono text-fg-soft">+{points}</dd>
                  </div>
                ))}
              </dl>
              {data.failed_logins && (
                <p className="rounded-lg border border-line-soft px-3 py-2 text-[12px] text-fg-soft">
                  <span className="font-medium text-fg">Failed logins:</span> {data.failed_logins.explanation}
                </p>
              )}
              <p className="text-[11.5px] text-faint">{data.note} Observed-attacker window: {data.attacker_window_days} days.</p>
            </div>
          )}
        </QueryView>
      </div>
    </Panel>
  )
}

/** System health without secrets: API, database schema, pipeline, remote access mode. */
function SystemHealth() {
  const lab = useLabStatus()
  const data = lab.data
  const live = pipelineState(data?.live_pipeline)
  const remote = data?.remote_access
  return (
    <Panel title="System health" description="Read from the API and the status files written by the lab scripts. No secrets are shown.">
      <div className="p-4 md:p-5">
        <QueryView query={lab} compact>
          {() => (
            <KeyValuePanel
              items={[
                { label: 'Backend API', value: <StatusBadge state="ok" label="Answering (127.0.0.1 only)" /> },
                { label: 'Database', value: data?.database ? `${data.database.status}, schema version ${data.database.migration_version ?? '—'}` : null },
                { label: 'Last stored event', value: data?.database?.last_event ? <Timestamp value={data.database.last_event} /> : null },
                { label: 'Live pipeline', value: <StatusBadge state={live.state} label={live.label} /> },
                { label: 'Last analysis', value: data?.last_collection ? <Timestamp value={data.last_collection} relative /> : null },
                { label: 'Sessions waiting for gateway IP', value: data?.pending_attribution ?? null },
                { label: 'Remote access', value: remote?.enabled ? `${remote.mode.toUpperCase()} on ${remote.lan_ip ?? '—'} (ports 8080, 2222 only)` : 'Disabled (lab only)' },
                { label: 'Public IP (last check)', value: data?.public_ip ? `${data.public_ip.public_ip ?? 'not detected'} · ${data.public_ip.public_ip_class}` : 'Not checked (./scripts/remote_access.sh public-ip)' },
              ]}
            />
          )}
        </QueryView>
      </div>
    </Panel>
  )
}

export default function Settings() {
  const { preferences, update, reset } = usePreferences()
  const health = useHealth()
  const evaluation = useMlEvaluation()
  const missing = new Set(health.data?.missing_tables ?? [])
  const live = useLiveEvents()
  const geo = useMapSummary()
  const ml = useMlStatus()
  const auth = useAuth()

  return (
    <div>
      <PageHeader
        eyebrow="System"
        title="Settings"
        description="Interface and alert preferences (stored in this browser only), risk configuration, the administrator audit log and the status of the backend, live stream, GeoIP databases and model."
      />

      <div className="grid grid-cols-1 gap-4 md:gap-6 lg:grid-cols-2">
        <Panel
          title={
            <span className="flex items-center gap-2">
              <SlidersHorizontal size={15} aria-hidden="true" /> Interface preferences
            </span>
          }
          actions={
            <button type="button" className="btn btn-sm" onClick={reset}>
              <RotateCcw size={13} aria-hidden="true" /> Reset UI preferences
            </button>
          }
        >
          <div className="divide-y divide-line-soft px-4 md:px-5">
            <div className="py-3">
              <p id="refresh-label" className="text-[13.5px] font-medium text-fg">
                Refresh interval
              </p>
              <p className="mb-2 text-xs text-muted">How often dashboard, sessions, events, risks, decoys and health are re-fetched while the tab is visible.</p>
              <div role="radiogroup" aria-labelledby="refresh-label" className="flex gap-2">
                {([5, 10, 30] as Preferences['refreshSeconds'][]).map((s) => (
                  <button key={s} type="button" role="radio" aria-checked={preferences.refreshSeconds === s} className={`btn btn-sm ${preferences.refreshSeconds === s ? 'btn-primary' : ''}`} onClick={() => update({ refreshSeconds: s })}>
                    {s} seconds
                  </button>
                ))}
              </div>
            </div>
            <Toggle id="pref-pause" label="Pause automatic refresh" description="Stop polling; use Refresh to update manually." checked={preferences.pollingPaused} onChange={(v) => update({ pollingPaused: v })} />
            <div className="py-3">
              <p id="tz-label" className="text-[13.5px] font-medium text-fg">
                Time display
              </p>
              <p className="mb-2 text-xs text-muted">Stored timestamps are UTC. Choose how they are shown.</p>
              <div role="radiogroup" aria-labelledby="tz-label" className="flex gap-2">
                {(['local', 'utc'] as const).map((tz) => (
                  <button key={tz} type="button" role="radio" aria-checked={preferences.timeZone === tz} className={`btn btn-sm ${preferences.timeZone === tz ? 'btn-primary' : ''}`} onClick={() => update({ timeZone: tz })}>
                    {tz === 'utc' ? 'UTC' : 'Local time'}
                  </button>
                ))}
              </div>
            </div>
            <Toggle id="pref-sound" label="Sound alert for new notifications" description="Off by default. Plays a short tone when a new notification arrives." checked={preferences.soundEnabled} onChange={(v) => update({ soundEnabled: v })} />
            <Toggle id="pref-sidebar" label="Collapse sidebar" description="Show icons only on desktop widths." checked={preferences.sidebarCollapsed} onChange={(v) => update({ sidebarCollapsed: v })} />
            <div className="py-3">
              <p id="theme-label" className="text-[13.5px] font-medium text-fg">
                Theme
              </p>
              <p className="mb-2 text-xs text-muted">Dark SOC theme by default; a light theme is available.</p>
              <div role="radiogroup" aria-labelledby="theme-label" className="flex gap-2">
                {(['dark', 'light'] as const).map((theme) => (
                  <button key={theme} type="button" role="radio" aria-checked={preferences.theme === theme} className={`btn btn-sm ${preferences.theme === theme ? 'btn-primary' : ''}`} onClick={() => update({ theme })}>
                    {theme === 'light' ? 'Light' : 'Dark (SOC)'}
                  </button>
                ))}
              </div>
            </div>
            <p className="py-3 text-[11.5px] text-faint">
              Defaults: {DEFAULT_PREFERENCES.refreshSeconds}s refresh, polling and live stream on, local time, expanded sidebar, dark theme, sound off. Only these values are saved.
            </p>
          </div>
        </Panel>

        <Panel
          title={
            <span className="flex items-center gap-2">
              <Database size={15} aria-hidden="true" /> Database readiness
            </span>
          }
          description="From GET /api/health. Checks table existence only, not row counts or container uptime."
        >
          <div className="p-4 md:p-5">
            {health.isPending ? (
              <LoadingSkeleton variant="block" height={200} />
            ) : health.isError || !health.data ? (
              <ErrorState compact error={health.error} onRetry={() => void health.refetch()} />
            ) : (
              <div className="space-y-4">
                <div className="flex flex-wrap gap-2">
                  <StatusBadge state={health.data.status === 'ready' ? 'ok' : 'warn'} label={health.data.status === 'ready' ? 'Schema ready' : 'Schema incomplete'} />
                  <StatusBadge state={health.data.model_file_exists ? 'ok' : 'warn'} label={health.data.model_file_exists ? 'Model file present' : 'Model file missing'} />
                  <StatusBadge state="info" label={`Mode: ${health.data.mode}`} />
                </div>
                <ul className="grid grid-cols-1 gap-1.5 sm:grid-cols-2" aria-label="Required tables">
                  {REQUIRED_TABLES.map((t) => (
                    <li key={t} className="flex items-center gap-2 text-xs">
                      <span className={`h-1.5 w-1.5 rounded-full ${missing.has(t) ? 'bg-risk-critical' : 'bg-risk-low'}`} aria-hidden="true" />
                      <span className="mono text-fg-soft">{t}</span>
                      <span className="sr-only">{missing.has(t) ? 'missing' : 'present'}</span>
                      {missing.has(t) && <span className="text-risk-critical">missing</span>}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </Panel>

        <Panel title="Model information" description="From GET /api/ml/evaluation (optional).">
          <div className="p-4 md:p-5">
            {evaluation.isPending ? (
              <LoadingSkeleton variant="block" height={120} />
            ) : evaluation.data ? (
              <KeyValuePanel
                items={[
                  { label: 'Model version', value: evaluation.data.model_version ?? null, mono: true },
                  { label: 'Evaluation origin', value: evaluation.data.origin ?? null },
                  { label: 'scikit-learn', value: evaluation.data.sklearn_version ?? null, mono: true },
                  { label: 'Training / test rows', value: `${evaluation.data.training_rows ?? '—'} / ${evaluation.data.test_rows ?? '—'}` },
                ]}
              />
            ) : (
              <p className="text-sm text-muted">Evaluation unavailable ({evaluation.error?.message}). Train the model locally if needed.</p>
            )}
          </div>
        </Panel>

        <Panel
          title={
            <span className="flex items-center gap-2">
              <Radio size={15} aria-hidden="true" /> Event streaming
            </span>
          }
          description="Server-Sent Events from GET /api/stream."
        >
          <div className="p-4 md:p-5">
            <KeyValuePanel
              items={[
                { label: 'Status', value: <StatusBadge state={live.status === 'live' ? 'ok' : live.status === 'offline' ? 'down' : live.status === 'paused' ? 'neutral' : 'warn'} label={live.status} /> },
                { label: 'Messages received (this visit)', value: String(live.received) },
                { label: 'Last message', value: live.lastMessageAt ? <Timestamp value={live.lastMessageAt} relative /> : 'None yet' },
                { label: 'Reconnection', value: 'Automatic, 1–30 s backoff, resumes from the last event' },
              ]}
            />
          </div>
        </Panel>

        <Panel
          title={
            <span className="flex items-center gap-2">
              <Globe2 size={15} aria-hidden="true" /> GeoIP databases
            </span>
          }
          description="From GET /api/map/summary (GeoLite2 City and ASN in database/geoip/)."
        >
          <div className="p-4 md:p-5">
            {geo.data ? (
              <div className="space-y-3">
                <StatusBadge
                  state={geo.data.database_problems ? 'warn' : 'ok'}
                  label={geo.data.database_problems ? `${geo.data.database_problems} lookups hit a database problem` : 'No database problems recorded'}
                />
                <ul className="space-y-1 text-xs text-muted">
                  {geo.data.by_status.map((s) => (
                    <li key={s.status}>
                      {s.status}: <span className="font-mono text-fg-soft">{s.count}</span>
                    </li>
                  ))}
                  {geo.data.by_status.length === 0 && <li>No lookups stored yet.</li>}
                </ul>
              </div>
            ) : (
              <p className="text-sm text-muted">{geo.isPending ? 'Loading…' : 'GeoIP summary unavailable.'}</p>
            )}
          </div>
        </Panel>

        <RiskSettings />

        <SystemHealth />

        <Panel title="Connection" description="The console only talks to the local API through the Vite proxy.">
          <div className="p-4 md:p-5">
            <KeyValuePanel
              items={[
                { label: 'Application version', value: `CyberTrap console ${APP_VERSION}`, mono: true },
                { label: 'Model status', value: ml.data ? `${ml.data.status} (${ml.data.model_version ?? 'no version'})` : null },
                { label: 'API base URL', value: '/api (relative)', mono: true },
                { label: 'Proxied to', value: 'http://127.0.0.1:5000', mono: true },
                { label: 'Console address', value: typeof window !== 'undefined' ? window.location.origin : null, mono: true },
                { label: 'Authentication', value: `Administrator session (${auth.state?.username ?? 'signed in'}), HttpOnly cookie` },
              ]}
            />
          </div>
        </Panel>
      </div>

      <AuditLog />

      <Panel className="mt-4 md:mt-6" title="Setup commands" description="Copy and run in separate terminals on the lab machine.">
        <div className="grid grid-cols-1 gap-4 p-4 md:grid-cols-2 md:p-5">
          <CommandBlock description="Terminal A · lab (creates/starts containers, checks isolation)" command="cd ~/CyberTrap && ./scripts/lab_setup.sh" />
          <CommandBlock description="Terminal B · live collection and analysis (background; status / logs / stop)" command="cd ~/CyberTrap && source venv/bin/activate && ./scripts/live_pipeline.sh start" />
          <CommandBlock description="Terminal C · Flask API (127.0.0.1:5000)" command="cd ~/CyberTrap && source venv/bin/activate && python3 -m backend.app" />
          <CommandBlock description="Terminal D · this console (127.0.0.1:5173)" command="cd ~/CyberTrap/frontend && npm run dev" />
          <CommandBlock description="Create the first administrator (no default credentials)" command="cd ~/CyberTrap && source venv/bin/activate && python3 -m backend.auth create-admin --username admin" />
          <CommandBlock description="Check the database schema version" command="cd ~/CyberTrap && python3 -m backend.migrations --status" />
          <CommandBlock description="Backend tests" command="cd ~/CyberTrap && source venv/bin/activate && python3 -m unittest discover -s tests -v" />
        </div>
      </Panel>
    </div>
  )
}
