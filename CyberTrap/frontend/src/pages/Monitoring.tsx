import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Pause, Play, RefreshCw, Radio } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import Panel from '../components/Panel'
import DataTable from '../components/DataTable'
import Pagination from '../components/Pagination'
import FilterBar, { FilterField } from '../components/FilterBar'
import EmptyState from '../components/EmptyState'
import QueryView from '../components/QueryView'
import RiskBadge from '../components/RiskBadge'
import SessionLink from '../components/SessionLink'
import Timestamp from '../components/Timestamp'
import LiveEventFeed from '../components/monitoring/LiveEventFeed'
import PipelineRiskPanel from '../components/monitoring/PipelineRiskPanel'
import { useEvents, useSessions } from '../hooks/useApi'
import { usePreferences } from '../hooks/usePreferences'
import type { EventCategory, EventRecord, Session } from '../types/api'
import { detailsSummary, eventLabel } from '../utils/format'
import { RISK_FILTER_VALUES } from '../utils/risk'

const KNOWN_EVENT_TYPES = [
  'cowrie.session.connect',
  'cowrie.client.version',
  'cowrie.client.kex',
  'cowrie.login.success',
  'cowrie.login.failed',
  'cowrie.command.input',
  'cowrie.session.closed',
  'http.session.connect',
  'http.portal.visited',
  'http.deception.changed',
  'http.decoy.accessed',
  'http.honeytoken.triggered',
  'http.probe.suspicious',
  'http.admin.login_attempt',
  'http.robots.requested',
  'http.decoy.denied',
  'http.request.unknown',
  'cowrie.session.file_download',
  'http.login.failed',
  'http.login.accepted',
  'http.portal.page',
  'decoy.accessed',
  'decoy.downloaded',
  'honeytoken.triggered',
  'http.token.invalid',
]

/** One-click filters (server-side; they never change stored records). */
const QUICK_FILTERS: { label: string; key: 'service' | 'risk' | 'category'; value: string }[] = [
  { label: 'SSH', key: 'service', value: 'SSH' },
  { label: 'HTTP', key: 'service', value: 'HTTP' },
  { label: 'High risk', key: 'risk', value: 'High+' },
  { label: 'Critical', key: 'risk', value: 'Critical' },
  { label: 'Failed logins', key: 'category', value: 'failed_login' },
  { label: 'Suspicious requests', key: 'category', value: 'suspicious' },
  { label: 'Decoy access', key: 'category', value: 'decoy' },
  { label: 'Honeytoken triggers', key: 'category', value: 'honeytoken' },
]
const CATEGORY_VALUES = new Set(['failed_login', 'suspicious', 'decoy', 'honeytoken'])

type Tab = 'events' | 'sessions'

function EventDetail({ event }: { event: EventRecord }) {
  if (event.service === 'SSH') {
    if (event.command) {
      return (
        <code className="mono block max-w-[340px] truncate text-fg" title={event.command}>
          $ {event.command}
        </code>
      )
    }
    if (event.username) return <span className="text-xs">User: <span className="mono text-fg-soft">{event.username}</span></span>
    if (event.client_version) return <span className="mono text-xs">{event.client_version}</span>
    return <span className="text-faint">—</span>
  }
  const summary = detailsSummary(event.details)
  return (
    <span className="block max-w-[340px] truncate text-xs" title={summary}>
      {summary}
    </span>
  )
}

/** Text filter that applies on submit so typing does not fire a request per keystroke. */
function TextFilter({ id, label, value, onApply, placeholder, list }: { id: string; label: string; value: string; onApply: (v: string) => void; placeholder: string; list?: string }) {
  const [draft, setDraft] = useState(value)
  useEffect(() => setDraft(value), [value])
  const submit = (event: FormEvent) => {
    event.preventDefault()
    onApply(draft.trim())
  }
  return (
    <form onSubmit={submit} className="w-56">
      <label className="label" htmlFor={id}>
        {label}
      </label>
      <input
        id={id}
        className="input"
        value={draft}
        maxLength={128}
        list={list}
        placeholder={placeholder}
        onChange={(e) => setDraft(e.target.value)}
        onBlur={() => draft.trim() !== value && onApply(draft.trim())}
        spellCheck={false}
        autoComplete="off"
      />
    </form>
  )
}

export default function Monitoring() {
  const [params, setParams] = useSearchParams()
  const navigate = useNavigate()
  const { preferences, update } = usePreferences()
  const tab: Tab = params.get('tab') === 'sessions' ? 'sessions' : 'events'
  const service = params.get('service') ?? ''
  const sessionId = params.get('session_id') ?? ''
  const eventType = params.get('event_type') ?? ''
  const riskLevel = params.get('risk_level') ?? ''
  const eventRisk = params.get('risk') === 'Critical' ? 'Critical' : params.get('risk') === 'High+' ? 'High+' : ''
  const category = CATEGORY_VALUES.has(params.get('category') ?? '') ? (params.get('category') as EventCategory) : ''
  const search = params.get('q') ?? ''

  const [limit, setLimit] = useState(25)
  const [offset, setOffset] = useState(0)

  // Reset pagination whenever filters or tab change.
  useEffect(() => setOffset(0), [tab, service, sessionId, eventType, riskLevel, eventRisk, category, search])

  const quickActive = (key: 'service' | 'risk' | 'category', value: string) =>
    (key === 'service' ? service : key === 'risk' ? eventRisk : category) === value
  const toggleQuick = (key: 'service' | 'risk' | 'category', value: string) => {
    const next = new URLSearchParams(params)
    next.set('tab', 'events')
    if (quickActive(key, value)) next.delete(key)
    else next.set(key, value)
    setParams(next, { replace: true })
  }

  const setParam = (key: string, value: string) => {
    const next = new URLSearchParams(params)
    if (value) next.set(key, value)
    else next.delete(key)
    setParams(next, { replace: true })
  }

  const setTab = (next: Tab) => {
    const p = new URLSearchParams(params)
    p.set('tab', next)
    // Only keep filters the selected endpoint supports.
    if (next === 'events') p.delete('risk_level')
    else p.delete('event_type')
    setParams(p, { replace: true })
  }

  const clearFilters = () => setParams(new URLSearchParams({ tab }), { replace: true })

  const eventFilters = useMemo(
    () => ({
      limit, offset, service: service || undefined, session_id: sessionId || undefined, event_type: eventType || undefined,
      category: category || undefined, risk_level: (eventRisk || undefined) as 'High+' | 'Critical' | undefined, q: search || undefined,
    }),
    [limit, offset, service, sessionId, eventType, category, eventRisk, search],
  )
  const sessionFilters = useMemo(
    () => ({ limit, offset, service: service || undefined, session_id: sessionId || undefined, risk_level: riskLevel || undefined }),
    [limit, offset, service, sessionId, riskLevel],
  )

  const events = useEvents(eventFilters, { poll: tab === 'events' })
  const sessions = useSessions(sessionFilters, { poll: tab === 'sessions' })
  const active = tab === 'events' ? events : sessions
  const hasFilters = !!(service || sessionId || eventType || riskLevel || eventRisk || category || search)

  return (
    <div>
      <PageHeader
        eyebrow="Monitoring"
        title="Live Security Monitoring"
        description={
          <>
            <strong className="font-medium text-fg-soft">New events appear automatically</strong> through the live stream
            while <code className="font-mono">./scripts/live_pipeline.sh</code> collects the honeypot logs (every few
            seconds). The tables below show every stored record with search and filters.
          </>
        }
        actions={
          <>
            <span className="badge border-line bg-card text-muted" aria-live="polite">
              <Radio size={12} aria-hidden="true" className={preferences.pollingPaused ? '' : 'text-risk-low'} />
              {preferences.pollingPaused ? 'Auto refresh paused' : `Auto refresh every ${preferences.refreshSeconds}s`}
            </span>
            <button type="button" className="btn" onClick={() => update({ pollingPaused: !preferences.pollingPaused })} aria-pressed={preferences.pollingPaused}>
              {preferences.pollingPaused ? <Play size={15} aria-hidden="true" /> : <Pause size={15} aria-hidden="true" />}
              {preferences.pollingPaused ? 'Resume' : 'Pause'}
            </button>
            <button type="button" className="btn btn-primary" onClick={() => void active.refetch()}>
              <RefreshCw size={15} aria-hidden="true" className={active.isFetching ? 'animate-spin' : ''} /> Refresh now
            </button>
          </>
        }
      />

      <LiveEventFeed />

      <PipelineRiskPanel />

      <Panel
        className="mt-5"
        title={
          <div role="tablist" aria-label="Record type" className="flex gap-1">
            <button type="button" role="tab" className="tab" aria-selected={tab === 'events'} onClick={() => setTab('events')}>
              Events {events.data && <span className="ml-1 font-mono text-xs text-muted">{events.data.total}</span>}
            </button>
            <button type="button" role="tab" className="tab" aria-selected={tab === 'sessions'} onClick={() => setTab('sessions')}>
              Sessions {sessions.data && <span className="ml-1 font-mono text-xs text-muted">{sessions.data.total}</span>}
            </button>
          </div>
        }
      >
        {tab === 'events' && (
          <div className="flex flex-wrap gap-2 border-b border-line-soft px-4 py-3 md:px-5" role="group" aria-label="Quick filters">
            {QUICK_FILTERS.map((f) => (
              <button key={`${f.key}-${f.value}`} type="button" className={`btn btn-sm ${quickActive(f.key, f.value) ? 'btn-primary' : ''}`}
                aria-pressed={quickActive(f.key, f.value)} onClick={() => toggleQuick(f.key, f.value)}>
                {f.label}
              </button>
            ))}
          </div>
        )}
        <FilterBar
          onReset={clearFilters}
          canReset={hasFilters}
          note="Filters and search are applied by the API (server-side) and never change stored records. Text filters apply on Enter or when the field loses focus."
        >
          {tab === 'events' && (
            <TextFilter id="filter-q" label="Source IP or session" value={search} onApply={(v) => setParam('q', v)} placeholder="e.g. 192.168.1.11" />
          )}
          <FilterField label="Service" htmlFor="filter-service" width="w-36">
            <select id="filter-service" className="select" value={service} onChange={(e) => setParam('service', e.target.value)}>
              <option value="">All services</option>
              <option value="SSH">SSH</option>
              <option value="HTTP">HTTP</option>
            </select>
          </FilterField>
          {tab === 'events' ? (
            <TextFilter id="filter-type" label="Event type" value={eventType} onApply={(v) => setParam('event_type', v)} placeholder="e.g. cowrie.login.failed" list="known-event-types" />
          ) : (
            <FilterField label="Risk level" htmlFor="filter-risk" width="w-40">
              <select id="filter-risk" className="select" value={riskLevel} onChange={(e) => setParam('risk_level', e.target.value)}>
                <option value="">All levels</option>
                {RISK_FILTER_VALUES.map((level) => (
                  <option key={level} value={level}>
                    {level}
                  </option>
                ))}
              </select>
            </FilterField>
          )}
          <TextFilter id="filter-session" label="Session ID" value={sessionId} onApply={(v) => setParam('session_id', v)} placeholder="Exact session ID" />
          <datalist id="known-event-types">
            {KNOWN_EVENT_TYPES.map((t) => (
              <option key={t} value={t} />
            ))}
          </datalist>
        </FilterBar>

        {tab === 'events' ? (
          <QueryView query={events}>
            {(page) => (
              <>
                <DataTable<EventRecord>
                  caption="Processed events, newest first"
                  rows={page.items}
                  rowKey={(e) => `${e.service}-${e.event_key}`}
                  empty={
                    <EmptyState
                      title={hasFilters ? 'No events match these filters' : 'No events processed yet'}
                      message={hasFilters ? 'Clear the filters or check the exact event type and session ID.' : 'Export honeypot logs and run ./run_pipeline.sh to populate events.'}
                    />
                  }
                  columns={[
                    { key: 'time', header: 'Time', render: (e) => <Timestamp value={e.event_time} /> },
                    { key: 'service', header: 'Service', render: (e) => <span className="chip">{e.service}</span> },
                    {
                      key: 'type',
                      header: 'Event',
                      render: (e) => (
                        <div className="min-w-0">
                          <p className="text-[13px] text-fg">{eventLabel(e.event_type)}</p>
                          <p className="font-mono text-[11px] text-faint">{e.event_type}</p>
                        </div>
                      ),
                    },
                    { key: 'source', header: 'Source', render: (e) => <span className="mono">{e.source_ip ?? '—'}</span> },
                    { key: 'session', header: 'Session', render: (e) => <SessionLink sessionId={e.session_id} /> },
                    { key: 'severity', header: 'Session risk', render: (e) => <RiskBadge level={e.risk_level} score={e.risk_score ?? null} showScore /> },
                    { key: 'detail', header: 'Description', render: (e) => <EventDetail event={e} /> },
                  ]}
                />
                {page.total > 0 && (
                  <Pagination total={page.total} limit={limit} offset={offset} onChange={setOffset} onLimitChange={(l) => { setLimit(l); setOffset(0) }} label="events" />
                )}
              </>
            )}
          </QueryView>
        ) : (
          <QueryView query={sessions}>
            {(page) => (
              <>
                <DataTable<Session>
                  caption="Sessions, most recently seen first"
                  rows={page.items}
                  rowKey={(s) => `${s.service}-${s.session_id}`}
                  onRowClick={(s) => navigate(`/sessions/${encodeURIComponent(s.session_id)}`)}
                  empty={
                    <EmptyState
                      title={hasFilters ? 'No sessions match these filters' : 'No sessions recorded yet'}
                      message={hasFilters ? 'Unassessed sessions cannot be selected with the risk filter (their level is empty).' : 'Run the pipeline after exporting logs.'}
                    />
                  }
                  columns={[
                    { key: 'first', header: 'First seen', render: (s) => <Timestamp value={s.first_seen} /> },
                    { key: 'last', header: 'Last seen', render: (s) => <Timestamp value={s.last_seen} /> },
                    { key: 'service', header: 'Service', render: (s) => <span className="chip">{s.service}</span> },
                    { key: 'source', header: 'Source', render: (s) => <span className="mono text-fg">{s.source_ip ?? '—'}</span> },
                    { key: 'risk', header: 'Risk', render: (s) => <RiskBadge level={s.risk_level} score={s.risk_score} showScore /> },
                    { key: 'session', header: 'Session ID', render: (s) => <span className="mono text-muted">{s.session_id.length > 26 ? `${s.session_id.slice(0, 26)}…` : s.session_id}</span> },
                    { key: 'action', header: <span className="sr-only">Action</span>, align: 'right', render: (s) => <SessionLink sessionId={s.session_id} label="Investigate" showIcon /> },
                  ]}
                />
                {page.total > 0 && (
                  <Pagination total={page.total} limit={limit} offset={offset} onChange={setOffset} onLimitChange={(l) => { setLimit(l); setOffset(0) }} label="sessions" />
                )}
              </>
            )}
          </QueryView>
        )}
      </Panel>
    </div>
  )
}
