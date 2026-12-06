import { useState, type ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { ArrowRight, Database, FileJson, Globe, Laptop, MonitorSmartphone, Play, RefreshCw, Server, Square, SquareTerminal, Workflow } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import Panel from '../components/Panel'
import StatusBadge from '../components/StatusBadge'
import CommandBlock from '../components/CommandBlock'
import QueryView from '../components/QueryView'
import RiskBadge from '../components/RiskBadge'
import SessionLink from '../components/SessionLink'
import Timestamp from '../components/Timestamp'
import KeyValuePanel from '../components/KeyValuePanel'
import DataTable from '../components/DataTable'
import EmptyState from '../components/EmptyState'
import RemoteAccessPanel from '../components/RemoteAccessPanel'
import { pipelineState } from '../components/monitoring/PipelineRiskPanel'
import { useDashboard, useLabRuns, useLabStatus, useSessions } from '../hooks/useApi'
import { endpoints } from '../api/endpoints'
import type { LabStatus } from '../types/api'
import type { LabRun } from '../types/attacker'
import { formatNumber } from '../utils/format'

interface ServiceConfig {
  service: 'SSH' | 'HTTP'
  name: string
  container: string
  port: string
  icon: LucideIcon
  color: string
  description: string
  logSource: string
}

const SERVICES: ServiceConfig[] = [
  {
    service: 'SSH',
    name: 'Cowrie SSH honeypot',
    container: 'cybertrap_cowrie',
    port: '2222 (internal)',
    icon: SquareTerminal,
    color: '#38BDF8',
    description: 'Medium-interaction SSH honeypot with a fake filesystem. Only the documented demo credentials open the simulated terminal; every other login fails and is logged. Decoy files live in /root of the emulated filesystem.',
    logSource: 'logs/cowrie.json (exported from the container)',
  },
  {
    service: 'HTTP',
    name: 'HTTP decoy portal',
    container: 'cybertrap_http',
    port: '8080 (internal)',
    icon: Globe,
    color: '#818CF8',
    description: 'Fake company portal (sign-in page, document portal with three decoy files, monitored API endpoint for honeytoken HT-001). Passwords and token values are never stored.',
    logSource: '/var/log/cybertrap/http_events.json → logs/http_events.json',
  },
]

function RecentForService({ service }: { service: 'SSH' | 'HTTP' }) {
  const sessions = useSessions({ service, limit: 5, offset: 0 })
  return (
    <QueryView query={sessions} compact>
      {(page) =>
        page.items.length === 0 ? (
          <p className="py-3 text-sm text-muted">No recorded {service} sessions.</p>
        ) : (
          <ul className="divide-y divide-line-soft">
            {page.items.map((s) => (
              <li key={s.session_id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2 text-xs">
                <span className="mono text-fg">{s.source_ip ?? '—'}</span>
                <RiskBadge level={s.risk_level} />
                <span className="text-muted">
                  <Timestamp value={s.last_seen} relative />
                </span>
                <span className="ml-auto">
                  <SessionLink sessionId={s.session_id} label="open" showIcon />
                </span>
              </li>
            ))}
          </ul>
        )
      }
    </QueryView>
  )
}

function FlowNode({ icon: Icon, title, detail, color = '#38BDF8' }: { icon: LucideIcon; title: string; detail: string; color?: string }) {
  return (
    <div className="flex min-w-[140px] flex-1 flex-col items-center rounded-xl border border-line-soft bg-surface px-3 py-3 text-center">
      <span className="mb-2 grid h-10 w-10 place-items-center rounded-full border" style={{ color, borderColor: `${color}66`, backgroundColor: `${color}14` }} aria-hidden="true">
        <Icon size={18} />
      </span>
      <p className="text-[12.5px] font-semibold text-fg">{title}</p>
      <p className="mt-0.5 text-[11px] leading-snug text-muted">{detail}</p>
    </div>
  )
}

function FlowArrow() {
  return (
    <div className="flex items-center justify-center text-faint" aria-hidden="true">
      <ArrowRight size={16} className="rotate-90 lg:rotate-0" />
    </div>
  )
}

const RUN_STATE: Record<LabRun['status'], 'ok' | 'warn' | 'down' | 'neutral' | 'info'> = {
  completed: 'ok',
  running: 'info',
  failed: 'down',
  unknown: 'neutral',
}

type Target = 'cowrie' | 'http' | 'ingress'
const TARGET_CONTAINER: Record<Target, string> = { cowrie: 'cybertrap_cowrie', http: 'cybertrap_http', ingress: 'cybertrap_ingress' }

function stateBadge(running: boolean | undefined, missingLabel = 'Not reported') {
  if (running === undefined) return <StatusBadge state="neutral" label={missingLabel} />
  return <StatusBadge state={running ? 'ok' : 'down'} label={running ? 'Running' : 'Stopped'} />
}

/** Status of every lab component in one place. */
function SystemStatus({ status }: { status: LabStatus | undefined }) {
  const lab = status?.lab
  const container = (name: string) => lab?.containers.find((c) => c.name === name)
  const live = status?.live_pipeline
  const rows: { label: string; value: ReactNode; detail?: ReactNode }[] = [
    { label: 'Cowrie SSH honeypot', value: stateBadge(container('cybertrap_cowrie')?.running), detail: container('cybertrap_cowrie')?.lab_ip },
    { label: 'HTTP honeypot', value: stateBadge(container('cybertrap_http')?.running), detail: container('cybertrap_http')?.lab_ip },
    { label: 'Docker network', value: lab ? <StatusBadge state={lab.network.internal ? 'ok' : 'down'} label={lab.network.internal ? 'Internal (isolated)' : 'NOT internal'} /> : stateBadge(undefined), detail: lab?.network.name },
    { label: 'Ingress gateway', value: container('cybertrap_ingress') ? stateBadge(container('cybertrap_ingress')?.running) : <StatusBadge state="neutral" label="Disabled" />, detail: 'Approved attacker laptop only' },
    { label: 'Flask backend', value: <StatusBadge state={status?.backend?.status === 'ok' ? 'ok' : 'down'} label={status?.backend ? 'Responding' : 'No answer'} />, detail: '127.0.0.1:5000' },
    { label: 'Database', value: <StatusBadge state={status?.database?.status === 'ok' ? 'ok' : 'down'} label={status?.database?.status === 'ok' ? `Schema v${status.database.migration_version ?? '?'}` : 'Problem'} />, detail: status?.database?.size_bytes ? `${formatNumber(Math.round(status.database.size_bytes / 1024))} kB` : undefined },
    { label: 'Live pipeline', value: live ? <StatusBadge state={live.state === 'failed' ? 'down' : live.state === 'stopped' ? 'neutral' : 'ok'} label={live.state} /> : <StatusBadge state="neutral" label="Not started" />, detail: live ? `every ${live.interval_seconds}s` : './scripts/live_pipeline.sh' },
    { label: 'Last successful collection', value: status?.last_collection ? <Timestamp value={status.last_collection} relative /> : <span className="text-faint">Never</span>, detail: status?.database?.last_event ? <>latest event <Timestamp value={status.database.last_event} relative /></> : undefined },
  ]
  return (
    <ul className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {rows.map((row) => (
        <li key={row.label} className="rounded-xl border border-line-soft bg-surface px-3 py-2.5">
          <p className="text-xs text-muted">{row.label}</p>
          <div className="mt-1.5">{row.value}</div>
          {row.detail && <p className="mt-1 truncate font-mono text-[11px] text-faint">{row.detail}</p>}
        </li>
      ))}
    </ul>
  )
}

/** Start/stop for the three named containers (never delete). Needs CYBERTRAP_LAB_CONTROL=1 on the backend. */
function LabControls({ enabled, status }: { enabled: boolean; status: LabStatus | undefined }) {
  const client = useQueryClient()
  const [pending, setPending] = useState<{ action: 'start' | 'stop'; target: Target } | null>(null)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null)
  const run = async (action: 'start' | 'stop' | 'refresh', target?: Target) => {
    setBusy(true)
    setResult(null)
    try {
      const response = await endpoints.labAction(action, target)
      setResult({ ok: response.ok, text: `${action}${target ? ` ${TARGET_CONTAINER[target]}` : ''}: ${response.ok ? 'done' : 'failed'}` })
    } catch (error) {
      setResult({ ok: false, text: error instanceof Error ? error.message : 'Action failed.' })
    } finally {
      setBusy(false)
      setPending(null)
      void client.invalidateQueries({ queryKey: ['lab-status'] })
    }
  }
  if (!enabled) {
    return (
      <p className="text-sm text-muted">
        Controls are off. To allow start/stop of the CyberTrap containers from this page, start the backend with{' '}
        <code className="font-mono">CYBERTRAP_LAB_CONTROL=1 python3 -m backend.app</code> (the backend user needs Docker access). Containers, volumes and
        networks can never be deleted from the dashboard.
      </p>
    )
  }
  const running = (target: Target) => status?.lab?.containers.find((c) => c.name === TARGET_CONTAINER[target])?.running
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2">
        {(Object.keys(TARGET_CONTAINER) as Target[]).map((target) => (
          <span key={target} className="flex items-center gap-1 rounded-lg border border-line-soft bg-surface px-2 py-1.5">
            <span className="font-mono text-xs text-fg-soft">{TARGET_CONTAINER[target]}</span>
            <button type="button" className="btn btn-sm" disabled={busy || running(target) === true} onClick={() => setPending({ action: 'start', target })}>
              <Play size={13} aria-hidden="true" /> Start
            </button>
            <button type="button" className="btn btn-sm" disabled={busy || running(target) === false} onClick={() => setPending({ action: 'stop', target })}>
              <Square size={13} aria-hidden="true" /> Stop
            </button>
          </span>
        ))}
        <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void run('refresh')}>
          <RefreshCw size={13} aria-hidden="true" className={busy ? 'animate-spin' : ''} /> Refresh status
        </button>
      </div>
      {pending && (
        <div role="alertdialog" aria-label="Confirm lab action" className="rounded-lg border border-risk-medium/40 bg-risk-medium/10 px-3 py-2.5 text-xs text-fg-soft">
          {pending.action === 'stop' ? 'Stop' : 'Start'} <span className="font-mono">{TARGET_CONTAINER[pending.target]}</span>?{' '}
          {pending.action === 'stop' && 'Attackers lose access to this honeypot until it is started again. The container and its data are kept.'}
          <div className="mt-2 flex gap-2">
            <button type="button" className="btn btn-sm btn-primary" disabled={busy} onClick={() => void run(pending.action, pending.target)}>Confirm</button>
            <button type="button" className="btn btn-sm" onClick={() => setPending(null)}>Cancel</button>
          </div>
        </div>
      )}
      {result && <p role="status" className={`text-xs ${result.ok ? 'text-risk-low' : 'text-risk-critical'}`}>{result.text}</p>}
      <p className="text-[11.5px] text-faint">Every action is recorded in the administrator audit log (Settings).</p>
    </div>
  )
}

export default function Honeypots() {
  const dashboard = useDashboard()
  const labStatus = useLabStatus()
  const runs = useLabRuns()
  const lab = labStatus.data?.lab ?? null
  const containerState = (name: string) => lab?.containers.find((c) => c.name === name)
  const ingress = containerState('cybertrap_ingress')
  const counts = new Map((dashboard.data?.by_service ?? []).map((s) => [s.service, s.count]))

  return (
    <div>
      <PageHeader
        eyebrow="System"
        title="Lab Management"
        description="Honeypots, ingress gateway, backend, database and live pipeline. Container status comes from the last check written by ./scripts/lab_setup.sh --status or ./scripts/live_pipeline.sh. The browser never runs shell commands."
      />

      <Panel className="mb-4 md:mb-6" title="System status" bodyClassName="p-4 md:p-5">
        <SystemStatus status={labStatus.data} />
      </Panel>

      <Panel className="mb-4 md:mb-6" title="Lab controls" description="Start or stop the CyberTrap containers (with confirmation). Nothing can be deleted from here." bodyClassName="p-4 md:p-5">
        <LabControls enabled={!!labStatus.data?.controls_enabled} status={labStatus.data} />
      </Panel>

      <div className="mb-4 grid grid-cols-1 gap-4 md:mb-6 lg:grid-cols-3">
        <Panel title="Network isolation" bodyClassName="p-4 md:p-5">
          {lab ? (
            <ul className="space-y-2 text-sm">
              <li className="flex items-center justify-between gap-2">
                <span className="font-mono text-[12.5px]">{lab.network.name}</span>
                <StatusBadge state={lab.network.internal ? 'ok' : 'down'} label={lab.network.internal ? 'Internal=true' : 'NOT internal'} />
              </li>
              <li className="flex items-center justify-between gap-2">
                <span>Overall isolation</span>
                <StatusBadge state={lab.isolated ? 'ok' : 'down'} label={lab.isolated ? 'Isolated' : 'Problem found'} />
              </li>
              <li className="text-xs text-faint">
                Checked <Timestamp value={lab.checked_at} relative />
              </li>
            </ul>
          ) : (
            <p className="text-sm text-muted">No status file yet. Run <code className="font-mono">./scripts/lab_setup.sh --status</code>.</p>
          )}
        </Panel>
        <Panel title="Live pipeline" bodyClassName="p-4 md:p-5">
          {labStatus.data?.live_pipeline ? (
            <ul className="space-y-2 text-sm">
              <li className="flex items-center justify-between gap-2">
                <span>State</span>
                <StatusBadge state={pipelineState(labStatus.data.live_pipeline).state} label={pipelineState(labStatus.data.live_pipeline).label} />
              </li>
              {labStatus.data.live_pipeline.last_error && (
                <li className="text-xs text-risk-critical">Last error: {labStatus.data.live_pipeline.last_error}</li>
              )}
              <li className="flex items-center justify-between gap-2">
                <span>Interval</span>
                <span className="font-mono">{labStatus.data.live_pipeline.interval_seconds}s</span>
              </li>
              <li className="text-xs text-faint">
                Last check <Timestamp value={labStatus.data.live_pipeline.checked_at} relative />
              </li>
            </ul>
          ) : (
            <p className="text-sm text-muted">Not started. Run <code className="font-mono">./scripts/live_pipeline.sh start</code> on Laptop 1.</p>
          )}
        </Panel>
        <Panel title="Ingress gateway" bodyClassName="p-4 md:p-5">
          {ingress ? (
            <ul className="space-y-2 text-sm">
              <li className="flex items-center justify-between gap-2">
                <span className="font-mono text-[12.5px]">cybertrap_ingress</span>
                <StatusBadge state={ingress.running ? 'ok' : 'down'} label={ingress.running ? 'Running' : 'Stopped'} />
              </li>
              <li className="flex items-center justify-between gap-2">
                <span>Approved design</span>
                <StatusBadge state={ingress.isolated ? 'ok' : 'down'} label={ingress.isolated ? (labStatus.data?.remote_access?.mode === 'public' ? 'Public mode, LAN IP only' : 'LAN IP only, allowlisted') : 'Check failed'} />
              </li>
            </ul>
          ) : (
            <p className="text-sm text-muted">Remote access disabled: the honeypots are reachable only inside the lab. Enable with <code className="font-mono">./scripts/remote_access.sh enable</code>.</p>
          )}
        </Panel>
      </div>

      <div className="grid grid-cols-1 gap-4 md:gap-6 lg:grid-cols-2">
        {SERVICES.map((svc) => {
          const Icon = svc.icon
          return (
            <Panel
              key={svc.service}
              title={
                <span className="flex items-center gap-2">
                  <span className="grid h-7 w-7 place-items-center rounded-lg border" style={{ color: svc.color, borderColor: `${svc.color}55`, backgroundColor: `${svc.color}14` }} aria-hidden="true">
                    <Icon size={15} />
                  </span>
                  {svc.name}
                </span>
              }
              actions={
                containerState(svc.container) ? (
                  <span className="flex gap-1.5">
                    <StatusBadge state={containerState(svc.container)?.running ? 'ok' : 'down'} label={containerState(svc.container)?.running ? 'Running' : 'Stopped'} />
                    <StatusBadge state={containerState(svc.container)?.isolated ? 'ok' : 'down'} label={containerState(svc.container)?.isolated ? 'Isolated' : 'Isolation problem'} />
                  </span>
                ) : (
                  <StatusBadge state="neutral" label="Status not reported yet" />
                )
              }
            >
              <div className="space-y-5 p-4 md:p-5">
                <p className="text-[13px] leading-relaxed text-muted">{svc.description}</p>
                <KeyValuePanel
                  items={[
                    { label: 'Container', value: svc.container, mono: true, copy: svc.container },
                    { label: 'Listening port', value: svc.port, mono: true },
                    { label: 'Docker network', value: 'cybertrap_lab (internal)', mono: true },
                    { label: 'Lab IP', value: containerState(svc.container)?.lab_ip || null, mono: true },
                    { label: 'Recorded sessions', value: dashboard.data ? formatNumber(counts.get(svc.service) ?? 0) : null },
                    { label: 'Log source', value: svc.logSource, mono: true },
                    { label: 'Exposure', value: 'Isolated lab network only' },
                  ]}
                />
                <div>
                  <p className="eyebrow mb-1">Recent recorded sessions</p>
                  <RecentForService service={svc.service} />
                </div>
              </div>
            </Panel>
          )
        })}
      </div>

      <RemoteAccessPanel status={labStatus.data} />

      <Panel className="mt-4 md:mt-6" title="Simulation runs" description="From logs/lab_manifest.jsonl (simulate_attackers.sh and remote_access.sh), newest first.">
        <QueryView query={runs} compact>
          {(data) => (
            <DataTable<LabRun>
              caption="Lab simulation runs"
              rows={data.items}
              rowKey={(r) => r.id}
              empty={<EmptyState compact title="No simulation runs recorded" message="Run ./scripts/simulate_attackers.sh, then the pipeline." />}
              columns={[
                { key: 'name', header: 'Run', render: (r) => <span className="font-medium text-fg">{r.name ?? r.id}</span> },
                { key: 'id', header: 'Run ID', render: (r) => <span className="font-mono text-xs">{r.id}</span> },
                { key: 'scenario', header: 'Scenario', render: (r) => r.scenario ?? '—' },
                { key: 'attackers', header: 'Attackers', align: 'right', render: (r) => <span className="font-mono">{r.attacker_count}</span> },
                { key: 'status', header: 'Status', render: (r) => <StatusBadge state={RUN_STATE[r.status] ?? 'neutral'} label={r.status} /> },
                { key: 'start', header: 'Started', render: (r) => <Timestamp value={r.started_at} /> },
                { key: 'end', header: 'Ended', render: (r) => <Timestamp value={r.ended_at} /> },
              ]}
            />
          )}
        </QueryView>
      </Panel>

      <Panel className="mt-4 md:mt-6" title="Data path" description="How honeypot activity reaches this console. live_pipeline.sh repeats export and analysis every few seconds; the live stream then pushes new records to the browser.">
        <div className="flex flex-col gap-2 p-4 md:p-5 lg:flex-row lg:items-stretch">
          <FlowNode icon={Laptop} title="Attacker (LAN laptop or internet)" detail="Reaches only the ingress gateway (2222 / 8080)" color="#22D3EE" />
          <FlowArrow />
          <FlowNode icon={Server} title="Honeypots" detail="Cowrie SSH · HTTP portal on cybertrap_lab" color="#38BDF8" />
          <FlowArrow />
          <FlowNode icon={FileJson} title="Exported JSON logs" detail="cowrie.json · http_events.json" color="#D97706" />
          <FlowArrow />
          <FlowNode icon={Workflow} title="Python pipeline" detail="live_pipeline.sh → run_pipeline.sh" color="#818CF8" />
          <FlowArrow />
          <FlowNode icon={Database} title="SQLite" detail={dashboard.data ? `${formatNumber(dashboard.data.stats.total_events)} events stored` : 'cybertrap.db'} color="#EA580C" />
          <FlowArrow />
          <FlowNode icon={MonitorSmartphone} title="Administrator API + dashboard" detail="Signed-in admin, 127.0.0.1 only" color="#16A34A" />
        </div>
      </Panel>

      <Panel className="mt-4 md:mt-6" title="Lab commands" description="Run these yourself in a terminal on the administrator machine. The browser cannot execute commands.">
        <div className="grid grid-cols-1 gap-4 p-4 md:grid-cols-2 md:p-5">
          <CommandBlock description="Create or start the lab (refuses a non-isolated network)" command="./scripts/lab_setup.sh" />
          <CommandBlock description="Status and isolation check (writes the status shown above)" command="./scripts/lab_setup.sh --status" />
          <CommandBlock description="Run several controlled attackers" command="./scripts/simulate_attackers.sh --count 4" />
          <CommandBlock description="Start live collection in the background" command="./scripts/live_pipeline.sh start" />
          <CommandBlock description="Live pipeline: running? last run? last error?" command="./scripts/live_pipeline.sh status" />
          <CommandBlock description="Follow the live pipeline log (Ctrl+C to leave)" command="./scripts/live_pipeline.sh logs -f" />
          <CommandBlock description="Stop / restart the live pipeline safely" command="./scripts/live_pipeline.sh restart" />
          <CommandBlock description="List running containers" command="sudo docker ps" />
          <CommandBlock description="Cowrie SSH logs" command="sudo docker logs cybertrap_cowrie" />
          <CommandBlock description="HTTP decoy logs" command="sudo docker logs cybertrap_http" />
          <CommandBlock description="Install Cowrie demo credentials and SSH decoy files" command="./scripts/cowrie_configure.sh" />
          <CommandBlock description="Safe demo reset (backup, dry run first)" command="./scripts/reset_demo_data.sh --dry-run" />
          <CommandBlock description="Where Cowrie keeps its logs on this host (volume mounts)" command="sudo docker inspect -f '{{range .Mounts}}{{.Destination}} -> {{.Source}}{{println}}{{end}}' cybertrap_cowrie" />
          <CommandBlock description="Process exported logs into SQLite" command="cd ~/CyberTrap && source venv/bin/activate && ./run_pipeline.sh" />
        </div>
      </Panel>
    </div>
  )
}
