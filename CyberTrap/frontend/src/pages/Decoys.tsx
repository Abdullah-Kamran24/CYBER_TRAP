import { useEffect, useState } from 'react'
import { Activity, Download, Eye, FileLock2, KeyRound, Users } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import Panel from '../components/Panel'
import MetricCard from '../components/MetricCard'
import DataTable from '../components/DataTable'
import Pagination from '../components/Pagination'
import EmptyState from '../components/EmptyState'
import QueryView from '../components/QueryView'
import SessionLink from '../components/SessionLink'
import Timestamp from '../components/Timestamp'
import RiskBadge from '../components/RiskBadge'
import { useDeceptionAlerts, useDeceptionEvents, useDeceptionOverview, usePagination } from '../hooks/useApi'
import FilterBar, { FilterField } from '../components/FilterBar'
import type { DeceptionAlert, DeceptionEvent, DecoyDefinition, HoneytokenDefinition } from '../types/api'
import { detailsSummary, eventLabel } from '../utils/format'

/** HTTP honeypot event types and whether the deception engine treats them as suspicious. */
const EVENT_TYPES: { value: string; label: string; suspicious: boolean }[] = [
  { value: 'decoy.accessed', label: 'Decoy document viewed', suspicious: true },
  { value: 'decoy.downloaded', label: 'Decoy document downloaded', suspicious: true },
  { value: 'honeytoken.triggered', label: 'Honeytoken presented', suspicious: true },
  { value: 'http.login.failed', label: 'Portal login failed', suspicious: true },
  { value: 'http.login.accepted', label: 'Portal login accepted (demo account)', suspicious: true },
  { value: 'http.admin.login_attempt', label: 'Admin console login attempt', suspicious: true },
  { value: 'http.probe.suspicious', label: 'Suspicious path probe', suspicious: true },
  { value: 'http.token.invalid', label: 'Invalid API key presented', suspicious: true },
  { value: 'http.portal.page', label: 'Portal page viewed', suspicious: false },
  { value: 'http.portal.visited', label: 'Sign-in page visited', suspicious: false },
  { value: 'http.deception.changed', label: 'Deception level changed', suspicious: false },
  { value: 'http.robots.requested', label: 'robots.txt requested', suspicious: false },
  { value: 'http.request.unknown', label: 'Unknown page requested', suspicious: false },
  { value: 'http.session.connect', label: 'Session started', suspicious: false },
  { value: 'http.decoy.accessed', label: 'Earlier decoy set: document downloaded', suspicious: true },
  { value: 'http.honeytoken.triggered', label: 'Earlier decoy set: token submitted', suspicious: true },
]
const SUSPICIOUS_TYPES = new Set(EVENT_TYPES.filter((t) => t.suspicious).map((t) => t.value))

function AlertKind({ alert }: { alert: Pick<DeceptionAlert, 'alert_type'> }) {
  if (alert.alert_type === 'honeytoken.triggered') {
    return <span className="badge border-risk-critical/50 bg-risk-critical/10 text-risk-critical"><KeyRound size={12} aria-hidden="true" /> Honeytoken used</span>
  }
  if (alert.alert_type === 'decoy.downloaded') {
    return <span className="badge border-risk-high/50 bg-risk-high/10 text-risk-high"><Download size={12} aria-hidden="true" /> Decoy downloaded</span>
  }
  return <span className="badge border-risk-medium/50 bg-risk-medium/10 text-risk-medium"><Eye size={12} aria-hidden="true" /> Decoy accessed</span>
}

function AlertTable() {
  const [alertType, setAlertType] = useState('')
  const [protocol, setProtocol] = useState('')
  const pagination = usePagination(25)
  const { reset } = pagination
  useEffect(() => reset(), [alertType, protocol, reset])
  const alerts = useDeceptionAlerts({ ...pagination.params, alert_type: alertType || undefined, protocol: protocol || undefined })
  return (
    <Panel className="mt-4 md:mt-6" title="Deception alerts" description="De-duplicated detections: repeated use of the same decoy or token from one source within 10 minutes is one alert with a repeat count.">
      <FilterBar onReset={() => { setAlertType(''); setProtocol('') }} canReset={!!(alertType || protocol)}>
        <FilterField label="Alert" htmlFor="alert-type" width="w-56">
          <select id="alert-type" className="select" value={alertType} onChange={(e) => setAlertType(e.target.value)}>
            <option value="">All alerts</option>
            <option value="decoy.accessed">Decoy accessed</option>
            <option value="decoy.downloaded">Decoy downloaded</option>
            <option value="honeytoken.triggered">Honeytoken triggered</option>
          </select>
        </FilterField>
        <FilterField label="Protocol" htmlFor="alert-protocol" width="w-36">
          <select id="alert-protocol" className="select" value={protocol} onChange={(e) => setProtocol(e.target.value)}>
            <option value="">SSH and HTTP</option>
            <option value="SSH">SSH</option>
            <option value="HTTP">HTTP</option>
          </select>
        </FilterField>
      </FilterBar>
      <QueryView query={alerts}>
        {(page) => (
          <>
            <DataTable<DeceptionAlert>
              caption="Decoy and honeytoken alerts"
              rows={page.items}
              rowKey={(a) => a.alert_key}
              empty={<EmptyState icon={FileLock2} title="No decoy or honeytoken alerts yet" message="Alerts appear when a decoy file is opened or downloaded, or when the fake API key is used." />}
              columns={[
                { key: 'time', header: 'First seen', render: (a) => <Timestamp value={a.first_seen} /> },
                { key: 'kind', header: 'Alert', render: (a) => <AlertKind alert={a} /> },
                { key: 'proto', header: 'Protocol', render: (a) => <span className="chip">{a.protocol}</span> },
                {
                  key: 'what', header: 'Decoy / token', render: (a) => (
                    <div className="min-w-0">
                      <p className="font-mono text-[12.5px] text-fg">{a.alert_type === 'honeytoken.triggered' ? `${a.token_id} (${a.token_type ?? 'token'})` : a.filename}</p>
                      <p className="font-mono text-[11px] text-faint">{a.alert_type === 'honeytoken.triggered' ? a.request_path : a.decoy_id}</p>
                    </div>
                  ),
                },
                { key: 'source', header: 'Source IP', render: (a) => <span className="mono">{a.source_ip ?? '—'}</span> },
                { key: 'repeat', header: 'Repeats', align: 'right', render: (a) => <span className="font-mono">{a.repeat_count}</span> },
                { key: 'points', header: 'Risk contribution', align: 'right', render: (a) => <span className="font-mono">{typeof a.risk_points === 'number' ? `+${a.risk_points}` : '—'}</span> },
                { key: 'srisk', header: 'Session risk', render: (a) => <RiskBadge level={a.session_risk_level} score={a.session_risk_score} showScore /> },
                { key: 'session', header: 'Session', render: (a) => <SessionLink sessionId={a.session_id} label="Open" showIcon /> },
              ]}
            />
            {page.total > 0 && <Pagination total={page.total} limit={pagination.limit} offset={pagination.offset} onChange={pagination.setOffset} onLimitChange={pagination.setLimit} label="alerts" />}
          </>
        )}
      </QueryView>
    </Panel>
  )
}

function DecoyActivity() {
  const [eventType, setEventType] = useState('')
  const pagination = usePagination(25)
  const { reset } = pagination
  useEffect(() => reset(), [eventType, reset])
  const events = useDeceptionEvents({ ...pagination.params, event_type: eventType || undefined })

  return (
    <Panel
      className="mt-4 md:mt-6"
      title={
        <span className="flex items-center gap-2">
          <Activity size={15} aria-hidden="true" /> HTTP honeypot event history
        </span>
      }
      description="Every raw event recorded by the HTTP honeypot, newest first. Passwords and token values are never stored."
    >
      <FilterBar onReset={() => setEventType('')} canReset={!!eventType}>
        <FilterField label="Event type" htmlFor="decoy-event-type" width="w-64">
          <select id="decoy-event-type" className="select" value={eventType} onChange={(e) => setEventType(e.target.value)}>
            <option value="">All decoy events</option>
            {EVENT_TYPES.map((t) => (
              <option key={t.value} value={t.value}>
                {t.label}
              </option>
            ))}
          </select>
        </FilterField>
      </FilterBar>
      <QueryView query={events}>
        {(page) => (
          <>
            <DataTable<DeceptionEvent>
              caption="HTTP decoy events"
              rows={page.items}
              rowKey={(e) => e.event_key}
              empty={<EmptyState icon={Activity} title="No decoy events recorded" message="Run the HTTP scenario from the test client, export logs and run the pipeline." />}
              columns={[
                { key: 'time', header: 'Time', render: (e) => <Timestamp value={e.event_time} /> },
                {
                  key: 'type',
                  header: 'Event',
                  render: (e) => (
                    <div>
                      <p className="flex items-center gap-2 text-[13px] text-fg">
                        {eventLabel(e.event_type)}
                        {SUSPICIOUS_TYPES.has(e.event_type) && (
                          <span className="badge border-risk-high/50 bg-risk-high/10 text-risk-high">Suspicious</span>
                        )}
                      </p>
                      <p className="font-mono text-[11px] text-faint">{e.event_type}</p>
                    </div>
                  ),
                },
                { key: 'details', header: 'Details', render: (e) => <span className="block max-w-[360px] truncate text-xs" title={detailsSummary(e.details)}>{detailsSummary(e.details)}</span> },
                { key: 'source', header: 'Source', render: (e) => <span className="mono">{e.source_ip ?? '—'}</span> },
                { key: 'session', header: 'Investigation', render: (e) => <SessionLink sessionId={e.session_id} label="Open" showIcon /> },
              ]}
            />
            {page.total > 0 && <Pagination total={page.total} limit={pagination.limit} offset={pagination.offset} onChange={pagination.setOffset} onLimitChange={pagination.setLimit} label="events" />}
          </>
        )}
      </QueryView>
    </Panel>
  )
}

export default function Decoys() {
  const overview = useDeceptionOverview()
  const totals = overview.data?.totals
  return (
    <div>
      <PageHeader
        eyebrow="Detection"
        title="Deception Events"
        description="Fake files planted in the HTTP document portal and in Cowrie's fake filesystem, and the synthetic API key HT-001. All content is fabricated demonstration data."
      />
      <div className="mb-5 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <MetricCard label="Decoy accesses" value={totals?.decoy_accesses} icon={Eye} accent="#D97706" loading={overview.isPending} hint="File opened or read" />
        <MetricCard label="Decoy downloads" value={totals?.decoy_downloads} icon={Download} accent="#EA580C" loading={overview.isPending} hint="File downloaded from the portal" />
        <MetricCard label="Honeytoken triggers" value={totals?.honeytoken_triggers} icon={KeyRound} accent="#E11D48" loading={overview.isPending} hint="Fake key presented to the monitored endpoint" />
        <MetricCard label="Sources involved" value={totals?.sources} icon={Users} accent="#38BDF8" loading={overview.isPending} hint="Observed source IPs" />
      </div>
      <div role="note" className="mb-5 rounded-xl border border-accent/30 bg-soft-blue px-4 py-3 text-[13px] text-fg-soft">
        {overview.data?.note ?? 'A decoy access means a fake file was opened; a honeytoken trigger means the fake key was actually used.'}
      </div>

      <div className="grid grid-cols-1 gap-4 md:gap-6 2xl:grid-cols-5">
        <Panel className="2xl:col-span-3" title="Decoy definitions" description="Fabricated files and where they are planted.">
          <QueryView query={overview}>
            {(data) => (
              <DataTable<DecoyDefinition>
                caption="Decoy files"
                rows={data.decoys}
                rowKey={(d) => d.decoy_id}
                columns={[
                  { key: 'id', header: 'ID', render: (d) => <span className="font-mono text-xs">{d.decoy_id}</span> },
                  { key: 'proto', header: 'Protocol', render: (d) => <span className="chip">{d.protocol}</span> },
                  { key: 'file', header: 'File', render: (d) => <div><p className="font-mono text-[12.5px] text-fg">{d.filename}</p><p className="font-mono text-[11px] text-faint">{d.location}</p></div> },
                  { key: 'acc', header: 'Accessed', align: 'right', render: (d) => <span className="font-mono">{d.accesses}</span> },
                  { key: 'dl', header: 'Downloaded', align: 'right', render: (d) => <span className="font-mono">{d.protocol === 'HTTP' ? d.downloads : '—'}</span> },
                  { key: 'last', header: 'Last activity', render: (d) => (d.last_seen ? <Timestamp value={d.last_seen} /> : <span className="text-faint">Never</span>) },
                ]}
              />
            )}
          </QueryView>
        </Panel>
        <Panel className="2xl:col-span-2" title="Honeytoken definitions" description="Synthetic credentials; only their ID is ever stored.">
          <QueryView query={overview}>
            {(data) => (
              <ul className="divide-y divide-line-soft">
                {data.honeytokens.map((t: HoneytokenDefinition) => (
                  <li key={t.token_id} className="space-y-2 p-4 md:p-5">
                    <div className="flex items-center gap-2">
                      <KeyRound size={16} className="text-risk-critical" aria-hidden="true" />
                      <span className="font-mono font-semibold text-fg">{t.token_id}</span>
                      <span className="chip">{t.token_type}</span>
                      <span className="badge border-risk-low/50 bg-risk-low/10 text-risk-low">{t.status}</span>
                    </div>
                    <p className="text-xs text-muted">Planted in: {t.planted_in.join('; ')}</p>
                    <p className="text-xs text-muted">Monitored endpoint: <span className="font-mono text-fg-soft">{t.monitored_endpoint}</span></p>
                    <p className="text-xs text-fg-soft">{t.trigger}</p>
                    <p className="text-xs text-muted">
                      Trigger alerts: <span className="font-mono text-fg">{t.triggers}</span> · presentations: <span className="font-mono text-fg">{t.presentations}</span>
                      {t.last_triggered && <> · last <Timestamp value={t.last_triggered} /></>}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </QueryView>
        </Panel>
      </div>

      <AlertTable />
      <DecoyActivity />
    </div>
  )
}
