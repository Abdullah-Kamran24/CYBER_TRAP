import { useMemo, type ReactNode } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import {
  Activity,
  ArrowRight,
  Download,
  FileSearch,
  BrainCircuit,
  Database,
  Globe2,
  KeyRound,
  ListTree,
  LogIn,
  Radio,
  Server,
  ShieldAlert,
  Siren,
  Users,
} from 'lucide-react'
import PageHeader from '../components/PageHeader'
import Panel from '../components/Panel'
import MetricCard from '../components/MetricCard'
import DataTable from '../components/DataTable'
import RiskBadge from '../components/RiskBadge'
import SessionLink from '../components/SessionLink'
import Timestamp from '../components/Timestamp'
import EmptyState from '../components/EmptyState'
import ErrorState from '../components/ErrorState'
import LoadingSkeleton from '../components/LoadingSkeleton'
import QueryView from '../components/QueryView'
import RiskGauge from '../components/RiskGauge'
import StatusBadge from '../components/StatusBadge'
import { AXIS_TICK, ChartSummary, ChartTooltip, GRID_STROKE, SERVICE_COLORS } from '../components/ChartKit'
import { SEVERITY_COLOR, riskSummary } from '../components/NotificationCenter'
import { useHealth, useOverview } from '../hooks/useApi'
import type { Dashboard, NotificationItem, Overview as OverviewData, Session } from '../types/api'
import { RISK_ORDER, riskColor, riskKey, riskLabel } from '../utils/risk'
import { eventLabel, formatNumber } from '../utils/format'
import { useLiveEvents } from '../hooks/useLiveEvents'
import { notificationLink, useNotifications } from '../hooks/useNotifications'

function ServiceDonut({ data }: { data: Dashboard['by_service'] }) {
  const navigate = useNavigate()
  const total = data.reduce((sum, d) => sum + d.count, 0)
  if (total === 0) return <EmptyState compact title="No sessions recorded" message="Run the pipeline after exporting honeypot logs." />
  const go = (service: string) => navigate(`/sessions?service=${encodeURIComponent(service)}`)
  return (
    <div className="flex flex-col items-center gap-4 sm:flex-row lg:flex-col 2xl:flex-row">
      <div className="relative h-[200px] w-[200px] shrink-0">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={data}
              dataKey="count"
              nameKey="service"
              innerRadius={62}
              outerRadius={90}
              paddingAngle={data.length > 1 ? 3 : 0}
              stroke="none"
              onClick={(_, index) => go(data[index].service)}
              isAnimationActive={false}
            >
              {data.map((d) => (
                <Cell key={d.service} fill={SERVICE_COLORS[d.service] ?? '#7D8FA9'} style={{ cursor: 'pointer' }} />
              ))}
            </Pie>
            <Tooltip content={<ChartTooltip unit=" sessions" />} />
          </PieChart>
        </ResponsiveContainer>
        <div className="pointer-events-none absolute inset-0 grid place-items-center text-center">
          <div>
            <p className="font-mono text-2xl font-semibold text-fg">{formatNumber(total)}</p>
            <p className="text-[11px] text-muted">sessions</p>
          </div>
        </div>
      </div>
      <ul className="w-full space-y-2" aria-label="Sessions by service (select to filter)">
        {data.map((d) => (
          <li key={d.service}>
            <button
              type="button"
              onClick={() => go(d.service)}
              className="flex w-full items-center gap-3 rounded-lg border border-line-soft bg-surface px-3 py-2 text-left text-sm hover:border-line hover:bg-card-hover"
            >
              <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: SERVICE_COLORS[d.service] ?? '#7D8FA9' }} aria-hidden="true" />
              <span className="font-medium text-fg-soft">{d.service}</span>
              <span className="ml-auto font-mono text-fg">{formatNumber(d.count)}</span>
              <span className="w-12 text-right font-mono text-xs text-muted">{((d.count / total) * 100).toFixed(0)}%</span>
            </button>
          </li>
        ))}
      </ul>
      <ChartSummary title="Sessions by service" items={data.map((d) => ({ label: d.service, value: d.count }))} />
    </div>
  )
}

function RiskBars({ data }: { data: Dashboard['by_risk'] }) {
  const navigate = useNavigate()
  const rows = useMemo(
    () =>
      [...data]
        .map((d) => ({ ...d, key: riskKey(d.risk_level), label: riskLabel(d.risk_level) }))
        .sort((a, b) => RISK_ORDER.indexOf(a.key) - RISK_ORDER.indexOf(b.key)),
    [data],
  )
  if (rows.length === 0) return <EmptyState compact title="No risk data" />
  const go = (level: string, key: string) => {
    if (key === 'unassessed') return
    navigate(`/sessions?risk_level=${encodeURIComponent(level)}`)
  }
  return (
    <div>
      <div className="h-[200px]">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={rows} margin={{ top: 8, right: 8, bottom: 0, left: -18 }}>
            <CartesianGrid stroke={GRID_STROKE} vertical={false} />
            <XAxis dataKey="label" tick={AXIS_TICK} axisLine={{ stroke: GRID_STROKE }} tickLine={false} />
            <YAxis allowDecimals={false} tick={AXIS_TICK} axisLine={false} tickLine={false} />
            <Tooltip cursor={{ fill: 'rgb(148 163 184 / 0.06)' }} content={<ChartTooltip unit=" sessions" />} />
            <Bar dataKey="count" name="Sessions" radius={[6, 6, 0, 0]} maxBarSize={56} isAnimationActive={false} onClick={(_, index) => go(rows[index].risk_level, rows[index].key)}>
              {rows.map((r) => (
                <Cell key={r.key} fill={riskColor(r.risk_level)} style={{ cursor: r.key === 'unassessed' ? 'default' : 'pointer' }} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
      <div className="mt-3 flex flex-wrap gap-2" aria-label="Filter sessions by risk level">
        {rows.map((r) =>
          r.key === 'unassessed' ? (
            <span key={r.key} className="chip">
              {r.label} · <span className="font-mono">{r.count}</span>
            </span>
          ) : (
            <button key={r.key} type="button" className="chip hover:border-line" onClick={() => go(r.risk_level, r.key)}>
              <span className="h-2 w-2 rounded-full" style={{ backgroundColor: riskColor(r.risk_level) }} aria-hidden="true" />
              {r.label} · <span className="font-mono">{r.count}</span>
            </button>
          ),
        )}
      </div>
      <ChartSummary title="Sessions by risk level" items={rows.map((r) => ({ label: r.label, value: r.count }))} />
    </div>
  )
}

function RecentSessions({ sessions }: { sessions: Session[] }) {
  const navigate = useNavigate()
  return (
    <DataTable
      caption="Ten most recent sessions"
      rows={sessions}
      rowKey={(s) => `${s.service}-${s.session_id}`}
      onRowClick={(s) => navigate(`/sessions/${encodeURIComponent(s.session_id)}`)}
      empty={<EmptyState compact title="No sessions yet" message="Sessions appear after logs are exported and ./run_pipeline.sh completes." />}
      columns={[
        { key: 'source', header: 'Source IP', render: (s) => <span className="mono text-fg">{s.source_ip ?? 'Not available'}</span> },
        { key: 'service', header: 'Service', render: (s) => <span className="chip">{s.service}</span> },
        { key: 'risk', header: 'Risk', render: (s) => <RiskBadge level={s.risk_level} score={s.risk_score} showScore /> },
        { key: 'last', header: 'Last seen', render: (s) => <Timestamp value={s.last_seen} /> },
        { key: 'view', header: <span className="sr-only">Open</span>, align: 'right', render: (s) => <SessionLink sessionId={s.session_id} label="View" showIcon /> },
      ]}
    />
  )
}

/** Most recent medium/high/critical alerts: stored notifications, live ones first. */
function RecentAlerts({ stored }: { stored: NotificationItem[] }) {
  const { items } = useNotifications()
  const navigate = useNavigate()
  const merged = useMemo(() => {
    const byId = new Map<number, NotificationItem>()
    for (const n of [...items, ...stored]) if (['medium', 'high', 'critical'].includes(n.severity)) byId.set(n.id, byId.get(n.id) ?? n)
    return [...byId.values()].sort((a, b) => b.id - a.id).slice(0, 8)
  }, [items, stored])
  if (merged.length === 0) return <EmptyState compact title="No alerts yet" message="Alerts appear here as soon as a stored event needs attention." />
  return (
    <ul className="divide-y divide-line-soft">
      {merged.map((n) => (
        <li key={n.id}>
          <button type="button" className="flex w-full items-center gap-3 py-2.5 text-left text-[13px] hover:bg-raised/60" onClick={() => navigate(notificationLink(n))}>
            <span className="h-2 w-2 shrink-0 rounded-full" style={{ backgroundColor: SEVERITY_COLOR[n.severity] ?? '#7D8FA9' }} aria-hidden="true" />
            <span className="min-w-0 flex-1">
              <span className="block truncate font-medium text-fg">{n.title}</span>
              <span className="block truncate font-mono text-[11.5px] text-muted">
                {n.protocol} · {n.source_ip ?? 'unknown'}
                {typeof n.details?.filename === 'string' ? ` · ${n.details.filename}` : ''}
                {typeof n.details?.token_id === 'string' ? ` · ${n.details.token_id}` : ''}
              </span>
            </span>
            {riskSummary(n) && (
              <span className="shrink-0 font-mono text-[11px] font-semibold" style={{ color: riskColor(riskSummary(n)?.level) }}>
                {riskSummary(n)?.text}
              </span>
            )}
            <span className="w-20 text-right text-xs text-faint"><Timestamp value={n.event_time} relative /></span>
          </button>
        </li>
      ))}
    </ul>
  )
}

function RecentAttackers({ items }: { items: NonNullable<OverviewData['recent_attackers']> }) {
  const navigate = useNavigate()
  if (items.length === 0) return <EmptyState compact title="No observed sources yet" />
  return (
    <ul className="divide-y divide-line-soft">
      {items.map((a) => (
        <li key={a.source_ip}>
          <button type="button" className="flex w-full items-center gap-3 py-2.5 text-left text-[13px] hover:bg-raised/60"
            onClick={() => navigate(`/attackers/${encodeURIComponent(`ip:${a.source_ip}`)}`)}>
            <Globe2 size={15} className="shrink-0 text-accent" aria-hidden="true" />
            <span className="min-w-0 flex-1">
              <span className="block truncate font-mono text-fg">{a.source_ip}</span>
              <span className="block text-[11.5px] text-muted">{a.session_count} session(s) · last seen <Timestamp value={a.last_seen} relative /></span>
            </span>
            <RiskBadge level={a.risk_level} score={a.risk_score} showScore />
          </button>
        </li>
      ))}
    </ul>
  )
}

function ActivityChart({ data }: { data: OverviewData['activity'] }) {
  if (data.length === 0) return <EmptyState compact title="No events stored yet" />
  const rows = data.map((d) => ({ ...d, label: d.bucket.slice(11, 16) }))
  return (
    <div>
      <div className="h-[220px]">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={rows} margin={{ top: 8, right: 8, bottom: 0, left: -18 }}>
            <CartesianGrid stroke={GRID_STROKE} vertical={false} />
            <XAxis dataKey="label" tick={AXIS_TICK} axisLine={{ stroke: GRID_STROKE }} tickLine={false} />
            <YAxis allowDecimals={false} tick={AXIS_TICK} axisLine={false} tickLine={false} />
            <Tooltip cursor={{ fill: 'rgb(56 189 248 / 0.06)' }} content={<ChartTooltip unit=" events" />} />
            <Bar dataKey="ssh" name="SSH" stackId="a" fill={SERVICE_COLORS.SSH} isAnimationActive={false} />
            <Bar dataKey="http" name="HTTP" stackId="a" fill={SERVICE_COLORS.HTTP} radius={[5, 5, 0, 0]} isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <p className="mt-2 text-xs text-muted">
        Hourly (UTC) for the 24 hours up to the latest stored event ({data[data.length - 1].bucket.replace('T', ' ').slice(0, 16)} UTC).
      </p>
      <ChartSummary title="Events per hour" items={data.map((d) => ({ label: d.bucket, value: `${d.ssh} SSH, ${d.http} HTTP` }))} />
    </div>
  )
}

function CategoryBars({ data }: { data: OverviewData['categories'] }) {
  if (data.length === 0) return <EmptyState compact title="No attack categories yet" />
  const max = Math.max(1, ...data.map((d) => d.count))
  return (
    <ul className="space-y-2.5" aria-label="Attack categories">
      {data.map((d) => (
        <li key={`${d.service}-${d.category}`}>
          <div className="mb-1 flex items-center justify-between gap-2 text-xs">
            <span className="truncate text-fg-soft">
              {d.category} <span className="text-faint">· {d.service}</span>
            </span>
            <span className="font-mono text-muted">{formatNumber(d.count)}</span>
          </div>
          <div className="h-2 rounded-full bg-raised">
            <div
              className="h-2 rounded-full"
              style={{ width: `${(d.count / max) * 100}%`, backgroundColor: SERVICE_COLORS[d.service] ?? '#7D8FA9' }}
            />
          </div>
        </li>
      ))}
    </ul>
  )
}

function LatestActivity({ events }: { events: OverviewData['latest_events'] }) {
  const live = useLiveEvents()
  if (events.length === 0) return <EmptyState compact title="No activity recorded" />
  return (
    <div>
      <p className="mb-2 flex items-center gap-2 text-xs text-muted">
        <Radio size={13} aria-hidden="true" className={live.status === 'live' ? 'text-risk-low' : 'text-faint'} />
        {live.status === 'live' ? 'Updates automatically from the live stream' : 'Live stream not connected; refreshes on the polling interval'}
      </p>
      <ul className="divide-y divide-line-soft">
        {events.map((e) => (
          <li key={`${e.service}-${e.event_key}`} className="flex items-center gap-3 py-2 text-[13px]">
            <span className={`h-2 w-2 shrink-0 rounded-full ${e.service === 'HTTP' ? 'bg-accent2' : 'bg-accent'}`} aria-hidden="true" />
            <span className="min-w-0 flex-1 truncate text-fg-soft">
              {eventLabel(e.event_type)}
              {e.command && <span className="ml-2 font-mono text-xs text-muted">{e.command}</span>}
            </span>
            <span className="hidden font-mono text-xs text-muted sm:inline">{e.source_ip ?? '—'}</span>
            <SessionLink sessionId={e.session_id} truncate={12} />
            <span className="w-20 text-right text-xs text-faint">
              <Timestamp value={e.event_time} relative />
            </span>
          </li>
        ))}
      </ul>
    </div>
  )
}

function HoneypotHealth({ lab }: { lab: OverviewData['lab'] | undefined }) {
  const status = lab?.lab
  if (!status) {
    return (
      <p className="text-sm text-muted">
        No lab status recorded yet. Run <code className="font-mono">./scripts/lab_setup.sh --status</code> or keep{' '}
        <code className="font-mono">./scripts/live_pipeline.sh</code> running.
      </p>
    )
  }
  return (
    <ul className="space-y-2">
      <li className="flex items-center justify-between gap-3 text-sm">
        <span className="text-fg-soft">Network {status.network.name}</span>
        <StatusBadge state={status.network.internal ? 'ok' : 'down'} label={status.network.internal ? 'Internal (isolated)' : 'NOT internal'} />
      </li>
      {status.containers.map((c) => (
        <li key={c.name} className="flex items-center justify-between gap-3 text-sm">
          <span className="truncate font-mono text-[12.5px] text-fg-soft">{c.name}</span>
          <span className="flex gap-1.5">
            <StatusBadge state={c.running ? 'ok' : 'down'} label={c.running ? 'Running' : 'Stopped'} />
            {!c.isolated && <StatusBadge state="down" label="Isolation problem" />}
          </span>
        </li>
      ))}
      <li className="pt-1 text-xs text-faint">
        Checked <Timestamp value={status.checked_at} relative />
        {lab?.live_pipeline && <> · live pipeline {lab.live_pipeline.state}</>}
      </li>
    </ul>
  )
}

export default function Overview() {
  const dashboard = useOverview()
  const health = useHealth()
  const stats = dashboard.data?.stats
  const loading = dashboard.isPending

  const highShare =
    stats && stats.total_sessions > 0 ? (stats.high_risk_sessions / stats.total_sessions) * 100 : null

  return (
    <div>
      <PageHeader
        eyebrow="Overview"
        title="Security Operations Dashboard"
        description="Security operations overview. Every figure is counted from events stored in SQLite and updates automatically when the live pipeline stores new activity."
        actions={
          <>
            <Link to="/monitoring" className="btn">
              <Activity size={15} aria-hidden="true" /> Live monitoring
            </Link>
            <Link to="/reports" className="btn btn-primary">
              Reports <ArrowRight size={15} aria-hidden="true" />
            </Link>
          </>
        }
      />

      {dashboard.isError && !dashboard.data ? (
        <div className="card">
          <ErrorState error={dashboard.error} onRetry={() => void dashboard.refetch()} title="Dashboard unavailable" />
        </div>
      ) : (
        <div className="space-y-4 md:space-y-6">
          <section aria-label="Key metrics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5">
            <MetricCard loading={loading} label="Total events" value={stats?.total_events} icon={ListTree} accent="#38BDF8" to="/monitoring" hint={`${dashboard.data?.events_by_protocol?.SSH ?? 0} SSH · ${dashboard.data?.events_by_protocol?.HTTP ?? 0} HTTP`} />
            <MetricCard loading={loading} label="Total sessions" value={stats?.total_sessions} icon={Users} accent="#60A5FA" to="/sessions" hint="SSH and HTTP honeypot sessions" />
            <MetricCard loading={loading} label="Unique source IPs" value={stats?.unique_sources} icon={Globe2} accent="#22D3EE" to="/attackers" hint="Observed addresses (not verified people)" />
            <MetricCard loading={loading} label="Active connections" value={stats?.active_connections} icon={Radio} accent="#22D3EE" to="/lab" hint="SSH open in last 10 min · HTTP in last 2 min" />
            <MetricCard loading={loading} label="Failed logins" value={stats?.failed_logins} icon={LogIn} accent="#D97706" to="/monitoring?category=failed_login" hint={`${stats?.failed_logins_ssh ?? 0} SSH · ${stats?.failed_logins_http ?? 0} HTTP portal`} />
            <MetricCard loading={loading} label="Decoy accesses" value={stats?.decoy_accesses} icon={FileSearch} accent="#EA580C" to="/deception" hint="Decoy files opened (SSH and HTTP alerts)" />
            <MetricCard loading={loading} label="Decoy downloads" value={stats?.decoy_downloads} icon={Download} accent="#EA580C" to="/deception" hint="Decoy documents downloaded from the portal" />
            <MetricCard loading={loading} label="Honeytoken triggers" value={stats?.honeytoken_triggers} icon={KeyRound} accent="#E11D48" to="/deception" hint="Planted fake API key used (HT-001)" />
            <MetricCard loading={loading} label="High-risk sessions" value={stats?.high_sessions} icon={ShieldAlert} accent="#EA580C" to="/sessions?risk_level=High" hint="Score 41–70" />
            <MetricCard loading={loading} label="Critical sessions" value={stats?.critical_sessions} icon={Siren} accent="#E11D48" to="/sessions?risk_level=Critical" hint="Score 71–100" />
          </section>

          <Panel title="Recent live alerts" description="Medium, high and critical notifications created from stored events. Select one to investigate."
            actions={<Link to="/monitoring" className="btn btn-sm">Live monitoring <ArrowRight size={14} aria-hidden="true" /></Link>}>
            <div className="px-4 pb-2 md:px-5">
              <RecentAlerts stored={dashboard.data?.recent_alerts ?? []} />
            </div>
          </Panel>

          <section className="grid grid-cols-1 gap-4 md:gap-6 lg:grid-cols-3" aria-label="Charts">
            <Panel title="Priority posture" description="Share of stored sessions with a High or Critical risk score.">
              <div className="flex h-full items-center justify-center p-5">
                {loading ? (
                  <LoadingSkeleton variant="chart" height={180} />
                ) : (
                  <RiskGauge
                    value={highShare}
                    label="High / critical share"
                    caption={
                      stats
                        ? `${stats.high_risk_sessions} of ${stats.total_sessions} sessions scored 41 or more. Scores are explainable priorities, not attack probabilities.`
                        : 'No data'
                    }
                    color={highShare !== null && highShare >= 50 ? '#E11D48' : '#EA580C'}
                  />
                )}
              </div>
            </Panel>
            <Panel title="Sessions by service" description="Select a service to open the filtered session list.">
              <div className="p-4 md:p-5">
                {loading ? <LoadingSkeleton variant="chart" height={200} /> : <ServiceDonut data={dashboard.data?.by_service ?? []} />}
              </div>
            </Panel>
            <Panel title="Sessions by risk level" description="Select a level to open the filtered session list.">
              <div className="p-4 md:p-5">
                {loading ? <LoadingSkeleton variant="chart" height={200} /> : <RiskBars data={dashboard.data?.by_risk ?? []} />}
              </div>
            </Panel>
          </section>

          <section className="grid grid-cols-1 gap-4 md:gap-6 xl:grid-cols-5" aria-label="Activity">
            <Panel className="xl:col-span-3" title="SSH versus HTTP activity" description="Stored events per hour by honeypot.">
              <div className="p-4 md:p-5">
                {loading ? <LoadingSkeleton variant="chart" height={220} /> : <ActivityChart data={dashboard.data?.activity ?? []} />}
              </div>
            </Panel>
            <Panel className="xl:col-span-2" title="Attack categories" description="SSH attack-chain stages and HTTP decoy categories, counted from stored events.">
              <div className="p-4 md:p-5">
                {loading ? <LoadingSkeleton variant="chart" height={220} /> : <CategoryBars data={dashboard.data?.categories ?? []} />}
              </div>
            </Panel>
          </section>

          <section className="grid grid-cols-1 gap-4 md:gap-6 xl:grid-cols-5" aria-label="Latest activity">
            <Panel className="xl:col-span-3" title="Recent event timeline" description="Twelve most recent stored events (SSH and HTTP).">
              <div className="px-4 pb-3 md:px-5">
                <QueryView query={dashboard}>{(data) => <LatestActivity events={data.latest_events} />}</QueryView>
              </div>
            </Panel>
            <Panel className="xl:col-span-2" title="Honeypot health" description="From the last lab status check." actions={<Link to="/lab" className="btn btn-sm">Lab management <ArrowRight size={14} aria-hidden="true" /></Link>}>
              <div className="p-4 md:p-5">
                <HoneypotHealth lab={dashboard.data?.lab} />
              </div>
            </Panel>
          </section>

          <section className="grid grid-cols-1 gap-4 md:gap-6 xl:grid-cols-5" aria-label="Recent activity">
            <Panel
              className="xl:col-span-3"
              title="Recent sessions"
              description="Ten most recently seen sessions from the dashboard endpoint."
              actions={
                <Link to="/sessions" className="btn btn-sm">
                  All sessions <ArrowRight size={14} aria-hidden="true" />
                </Link>
              }
            >
              <QueryView query={dashboard}>{(data) => <RecentSessions sessions={data.recent_sessions} />}</QueryView>
            </Panel>
            <Panel className="xl:col-span-2" title="Recent attackers" description="Observed source IPs with their aggregated risk."
              actions={<Link to="/attackers" className="btn btn-sm">All attackers <ArrowRight size={14} aria-hidden="true" /></Link>}>
              <div className="px-4 pb-2 md:px-5">
                <RecentAttackers items={dashboard.data?.recent_attackers ?? []} />
              </div>
            </Panel>
          </section>

          <Panel title="System readiness" description="API and database checks. Container uptime is not verified by the API.">
            <div className="grid grid-cols-1 gap-4 p-4 sm:grid-cols-2 lg:grid-cols-4 md:p-5">
              <ReadinessItem
                icon={Database}
                label="Database schema"
                value={
                  health.isPending ? (
                    <StatusBadge state="loading" label="Checking" />
                  ) : health.isError ? (
                    <StatusBadge state="down" label="API unreachable" />
                  ) : health.data?.status === 'ready' ? (
                    <StatusBadge state="ok" label="All required tables present" />
                  ) : (
                    <StatusBadge state="warn" label={`${health.data?.missing_tables.length ?? 0} tables missing`} />
                  )
                }
              />
              <ReadinessItem
                icon={BrainCircuit}
                label="Model artifact"
                value={
                  health.data ? (
                    <StatusBadge state={health.data.model_file_exists ? 'ok' : 'warn'} label={health.data.model_file_exists ? 'File present' : 'File missing'} />
                  ) : (
                    <span className="text-faint">—</span>
                  )
                }
              />
              <ReadinessItem
                icon={Server}
                label="Honeypot containers"
                value={
                  dashboard.data?.lab.lab ? (
                    <StatusBadge
                      state={dashboard.data.lab.lab.isolated && dashboard.data.lab.lab.containers.every((c) => c.running) ? 'ok' : 'warn'}
                      label={dashboard.data.lab.lab.isolated ? 'Isolated · see Honeypot health' : 'Isolation problem'}
                    />
                  ) : (
                    <StatusBadge state="neutral" label="No status file yet" />
                  )
                }
              />
              <ReadinessItem icon={Activity} label="Mode" value={<span className="mono text-fg-soft">{health.data?.mode ?? '—'}</span>} />
            </div>
          </Panel>
        </div>
      )}
    </div>
  )
}

function ReadinessItem({ icon: Icon, label, value }: { icon: typeof Database; label: string; value: ReactNode }) {
  return (
    <div className="flex items-center gap-3 rounded-xl border border-line-soft bg-surface px-3 py-3">
      <span className="grid h-9 w-9 place-items-center rounded-lg border border-line bg-card text-muted" aria-hidden="true">
        <Icon size={16} />
      </span>
      <div className="min-w-0">
        <p className="text-xs text-muted">{label}</p>
        <div className="mt-1">{value}</div>
      </div>
    </div>
  )
}
