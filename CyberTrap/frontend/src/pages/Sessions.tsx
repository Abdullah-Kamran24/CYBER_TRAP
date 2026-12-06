import { useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { ListTree } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import Panel from '../components/Panel'
import DataTable from '../components/DataTable'
import Pagination from '../components/Pagination'
import EmptyState from '../components/EmptyState'
import QueryView from '../components/QueryView'
import FilterBar, { FilterField } from '../components/FilterBar'
import RiskBadge from '../components/RiskBadge'
import SessionLink from '../components/SessionLink'
import Timestamp from '../components/Timestamp'
import StatusBadge from '../components/StatusBadge'
import { usePagination, useSessions } from '../hooks/useApi'
import type { Session } from '../types/api'
import { formatDuration, formatNumber } from '../utils/format'
import { RISK_FILTER_VALUES } from '../utils/risk'

function MlCell({ session }: { session: Session }) {
  if (session.service === 'HTTP') return <span className="text-xs text-faint">Not scored (HTTP)</span>
  if (session.ml_is_anomaly === null || session.ml_is_anomaly === undefined) {
    return <span className="text-xs text-faint" title="No ML result stored for this session">No result</span>
  }
  return session.ml_is_anomaly === 1 ? <StatusBadge state="warn" label="Anomaly" /> : <StatusBadge state="neutral" label="Normal" />
}

export default function Sessions() {
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const pagination = usePagination(25)
  const service = params.get('service') ?? ''
  const risk = params.get('risk_level') ?? ''
  const attacker = params.get('attacker') ?? ''
  const [search, setSearch] = useState(params.get('q') ?? '')
  const [query, setQuery] = useState(search)

  // Debounce typing so the API is not queried on every key.
  useEffect(() => {
    const timer = setTimeout(() => setQuery(search.trim()), 350)
    return () => clearTimeout(timer)
  }, [search])
  const { reset } = pagination
  useEffect(() => reset(), [service, risk, attacker, query, reset])

  const sessions = useSessions({
    ...pagination.params,
    ...(service ? { service } : {}),
    ...(risk ? { risk_level: risk } : {}),
    ...(attacker ? { attacker } : {}),
    ...(query ? { q: query } : {}),
  })

  const setFilter = (key: string, value: string) => {
    const next = new URLSearchParams(params)
    if (value) next.set(key, value)
    else next.delete(key)
    setParams(next, { replace: true })
  }

  return (
    <div>
      <PageHeader
        eyebrow="Monitoring"
        title="Sessions"
        description="Every SSH session captured by Cowrie and every HTTP decoy session, with duration, event count, stored risk, ML result and lab attacker. Select a row for the full investigation."
      />
      <Panel title="All sessions" description="Most recent activity first. Destination is the honeypot that recorded the session.">
        <FilterBar
          onReset={() => {
            setSearch('')
            setParams(new URLSearchParams(), { replace: true })
          }}
          canReset={!!(service || risk || attacker || search)}
          note={attacker ? <>Showing sessions of lab attacker <span className="font-mono">{attacker}</span>. <Link className="text-accent-strong underline" to={`/attackers/${encodeURIComponent(attacker)}`}>Open profile</Link></> : undefined}
        >
          <FilterField label="Service" htmlFor="session-service" width="w-36">
            <select id="session-service" className="select" value={service} onChange={(e) => setFilter('service', e.target.value)}>
              <option value="">All</option>
              <option value="SSH">SSH</option>
              <option value="HTTP">HTTP</option>
            </select>
          </FilterField>
          <FilterField label="Risk" htmlFor="session-risk" width="w-40">
            <select id="session-risk" className="select" value={risk} onChange={(e) => setFilter('risk_level', e.target.value)}>
              <option value="">All</option>
              {RISK_FILTER_VALUES.map((level) => (
                <option key={level} value={level}>
                  {level}
                </option>
              ))}
              <option value="Unassessed">Unassessed</option>
            </select>
          </FilterField>
          <FilterField label="Search" htmlFor="session-search" width="w-64">
            <input
              id="session-search"
              className="input"
              placeholder="Session ID, IP or attacker"
              value={search}
              maxLength={64}
              onChange={(e) => setSearch(e.target.value)}
            />
          </FilterField>
        </FilterBar>
        <QueryView query={sessions}>
          {(page) => (
            <>
              <DataTable<Session>
                caption="Sessions"
                rows={page.items}
                rowKey={(s) => s.session_id}
                onRowClick={(s) => navigate(`/sessions/${encodeURIComponent(s.session_id)}`)}
                empty={<EmptyState icon={ListTree} title="No sessions match" message="Generate activity with ./scripts/simulate_attackers.sh, then export logs and run the pipeline." />}
                columns={[
                  { key: 'id', header: 'Session', render: (s) => <SessionLink sessionId={s.session_id} /> },
                  { key: 'svc', header: 'Service', render: (s) => <span className="chip">{s.service}</span> },
                  {
                    key: 'flow',
                    header: 'Source → destination',
                    render: (s) => (
                      <span className="whitespace-nowrap font-mono text-[12.5px]">
                        {s.source_ip ?? '—'}
                        <span className="mx-1 text-faint">→</span>
                        <span className="font-sans text-muted">{s.service === 'HTTP' ? 'HTTP decoy :8080' : 'Cowrie :2222'}</span>
                        {s.gateway_ip && <span className="chip ml-2 px-1.5 py-0 font-sans text-[10.5px]" title={`Arrived through the LAN ingress gateway (${s.gateway_ip})`}>via gateway</span>}
                      </span>
                    ),
                  },
                  {
                    key: 'attacker',
                    header: 'Lab attacker',
                    render: (s) =>
                      s.lab_attacker_id ? (
                        <Link className="text-accent-strong hover:underline" to={`/attackers/${encodeURIComponent(s.lab_attacker_id)}`} onClick={(e) => e.stopPropagation()}>
                          {s.attacker_name ?? s.lab_attacker_id}
                        </Link>
                      ) : (
                        <span className="text-faint">Unlinked</span>
                      ),
                  },
                  { key: 'dur', header: 'Duration', align: 'right', render: (s) => <span className="font-mono">{formatDuration(s.duration_seconds)}</span> },
                  { key: 'ev', header: 'Events', align: 'right', render: (s) => <span className="font-mono">{formatNumber(s.event_count)}</span> },
                  { key: 'risk', header: 'Risk', render: (s) => <RiskBadge level={s.risk_level} score={s.risk_score} showScore /> },
                  { key: 'ml', header: 'ML result', render: (s) => <MlCell session={s} /> },
                  { key: 'first', header: 'Started', render: (s) => <Timestamp value={s.first_seen} /> },
                  { key: 'last', header: 'Ended / last seen', render: (s) => <Timestamp value={s.last_seen} /> },
                ]}
              />
              <Pagination
                total={page.total}
                limit={pagination.limit}
                offset={pagination.offset}
                onChange={pagination.setOffset}
                onLimitChange={pagination.setLimit}
                label="sessions"
              />
            </>
          )}
        </QueryView>
      </Panel>
    </div>
  )
}
