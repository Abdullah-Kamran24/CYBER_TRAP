import { useMemo, useState } from 'react'
import { Eraser, Radio } from 'lucide-react'
import Panel from '../Panel'
import EmptyState from '../EmptyState'
import RiskBadge from '../RiskBadge'
import SessionLink from '../SessionLink'
import StatusBadge, { type StatusState } from '../StatusBadge'
import Timestamp from '../Timestamp'
import KeyValuePanel from '../KeyValuePanel'
import { useLiveEvents } from '../../hooks/useLiveEvents'
import { isCapture, type LiveMessage, type LiveStatus } from '../../types/events'

const STATUS: Record<LiveStatus, { state: StatusState; label: string; help: string }> = {
  live: { state: 'ok', label: 'Connected', help: 'New events appear here as soon as the collector stores them.' },
  connecting: { state: 'loading', label: 'Connecting', help: 'Opening the live stream…' },
  reconnecting: { state: 'warn', label: 'Reconnecting', help: 'Connection lost; retrying and resuming from the last event.' },
  offline: { state: 'down', label: 'Offline', help: 'The stream is unavailable. Tables below still refresh on the polling interval.' },
  paused: { state: 'neutral', label: 'Paused', help: 'Live updates are paused (resume from the top bar).' },
}

const CATEGORY: { value: string; label: string; test: (m: LiveMessage) => boolean }[] = [
  { value: '', label: 'All messages', test: () => true },
  { value: 'capture', label: 'Captured events', test: isCapture },
  { value: 'auth', label: 'Logins', test: (m) => m.kind.startsWith('ssh.login') },
  { value: 'command', label: 'Shell commands', test: (m) => m.kind === 'ssh.command' },
  { value: 'http', label: 'HTTP requests and probes', test: (m) => m.kind === 'http.request' || m.kind === 'http.probe' || m.kind === 'http.admin_login' },
  { value: 'decoy', label: 'Decoys and honeytokens', test: (m) => m.kind === 'http.decoy' || m.kind === 'http.honeytoken' },
  { value: 'analysis', label: 'Risk, chain and ML updates', test: (m) => m.kind === 'risk.updated' || m.kind === 'chain.updated' || m.kind === 'ml.updated' || m.kind === 'attacker.linked' },
]

function tone(message: LiveMessage): string {
  if (message.kind === 'http.honeytoken' || message.kind === 'ssh.login.failed') return 'bg-risk-critical'
  if (message.kind === 'http.probe' || message.kind === 'http.decoy' || message.kind === 'http.admin_login') return 'bg-risk-high'
  if (message.kind === 'risk.updated' || message.kind === 'ml.updated') return 'bg-accent2'
  return message.service === 'HTTP' ? 'bg-accent2' : 'bg-accent'
}

function summary(m: LiveMessage): string {
  if (m.command) return `$ ${m.command}`
  if (m.kind.startsWith('ssh.login') && m.username) return `user ${m.username}`
  if (m.path) return `${m.filename ? `${m.filename} · ` : ''}${m.path}`
  if (m.kind === 'risk.updated') return `${m.previous_score ?? '—'} → ${m.risk_score}/100`
  if (m.kind === 'chain.updated') return `${m.total_events} events, ${m.stage_count} stages`
  if (m.kind === 'ml.updated') return `${m.is_anomaly ? 'anomaly' : 'normal'} (${m.model_version ?? 'model'})`
  if (m.kind === 'attacker.linked') return `lab attacker ${m.lab_attacker_id}`
  if (m.client_version) return m.client_version
  return m.event_type ?? ''
}

export default function LiveEventFeed() {
  const live = useLiveEvents()
  const [category, setCategory] = useState('')
  const [service, setService] = useState('')
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState<LiveMessage | null>(null)
  const status = STATUS[live.status]

  const shown = useMemo(() => {
    const test = CATEGORY.find((c) => c.value === category)?.test ?? (() => true)
    const text = search.trim().toLowerCase()
    // Notifications are shown by the bell; the feed lists stored events and analysis updates.
    return live.messages.filter(
      (m) =>
        m.kind !== 'notification' &&
        test(m) &&
        (!service || m.service === service) &&
        (!text || [m.session_id, m.source_ip, m.command, m.path, m.username, m.label].some((v) => v && v.toLowerCase().includes(text))),
    )
  }, [live.messages, category, service, search])

  return (
    <Panel
      title={
        <span className="flex items-center gap-2">
          <Radio size={15} aria-hidden="true" className={live.status === 'live' ? 'text-risk-low' : 'text-faint'} /> Live event stream
        </span>
      }
      description={status.help}
      actions={
        <>
          <StatusBadge state={status.state} label={status.label} title="Server-Sent Events from /api/stream" />
          <span className="text-xs text-muted" aria-live="polite">
            {live.received} received this visit
          </span>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => { live.clear(); setSelected(null) }} disabled={!live.messages.length}>
            <Eraser size={14} aria-hidden="true" /> Clear
          </button>
        </>
      }
    >
      <div className="flex flex-wrap items-end gap-3 border-b border-line-soft px-4 py-3 md:px-5">
        <div className="w-56">
          <label className="label" htmlFor="live-category">
            Category
          </label>
          <select id="live-category" className="select" value={category} onChange={(e) => setCategory(e.target.value)}>
            {CATEGORY.map((c) => (
              <option key={c.value} value={c.value}>
                {c.label}
              </option>
            ))}
          </select>
        </div>
        <div className="w-32">
          <label className="label" htmlFor="live-service">
            Service
          </label>
          <select id="live-service" className="select" value={service} onChange={(e) => setService(e.target.value)}>
            <option value="">All</option>
            <option value="SSH">SSH</option>
            <option value="HTTP">HTTP</option>
          </select>
        </div>
        <div className="w-60">
          <label className="label" htmlFor="live-search">
            Search
          </label>
          <input id="live-search" className="input" placeholder="IP, session, command, path" value={search} maxLength={64} onChange={(e) => setSearch(e.target.value)} />
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="max-h-[420px] overflow-y-auto" aria-live="polite" aria-relevant="additions">
          {shown.length === 0 ? (
            <EmptyState
              icon={Radio}
              compact
              title={live.messages.length ? 'No messages match the filters' : 'Waiting for new activity'}
              message={
                live.messages.length
                  ? undefined
                  : 'Only events stored after this page opened appear here. Start ./scripts/live_pipeline.sh and generate activity (simulate_attackers.sh or the second laptop).'
              }
            />
          ) : (
            <ul className="divide-y divide-line-soft">
              {shown.map((m) => (
                <li key={m.id}>
                  <button
                    type="button"
                    onClick={() => setSelected(m)}
                    aria-pressed={selected?.id === m.id}
                    className={`grid w-full grid-cols-[auto_1fr] items-start gap-3 px-4 py-2.5 text-left text-[13px] hover:bg-soft-blue/50 md:px-5 ${selected?.id === m.id ? 'bg-soft-blue' : ''}`}
                  >
                    <span className={`mt-1.5 h-2 w-2 rounded-full ${tone(m)}`} aria-hidden="true" />
                    <span className="min-w-0">
                      <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <span className="font-medium text-fg">{m.label}</span>
                        <span className="chip px-1.5 py-0 text-[10.5px]">{m.service}</span>
                        {m.kind === 'risk.updated' && <RiskBadge level={m.risk_level} />}
                        <span className="ml-auto text-xs text-faint">
                          <Timestamp value={m.event_time ?? m.received_at} />
                        </span>
                      </span>
                      <span className="mt-0.5 block truncate font-mono text-xs text-muted">
                        {m.source_ip ? `${m.source_ip} · ` : ''}
                        {summary(m)}
                      </span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
        <aside className="border-t border-line-soft p-4 xl:border-l xl:border-t-0 md:p-5" aria-label="Event details">
          {selected ? (
            <div className="space-y-3">
              <p className="text-sm font-semibold text-fg">{selected.label}</p>
              <KeyValuePanel
                columns={1}
                items={[
                  { label: 'Session', value: <SessionLink sessionId={selected.session_id} /> },
                  { label: 'Service', value: selected.service },
                  { label: 'Event type', value: selected.event_type, mono: true },
                  { label: 'Event time', value: selected.event_time ? <Timestamp value={selected.event_time} /> : null },
                  { label: 'Source IP', value: selected.source_ip, mono: true, copy: selected.source_ip },
                  { label: 'Command', value: selected.command, mono: true },
                  { label: 'Username', value: selected.username, mono: true },
                  { label: 'Path', value: selected.path, mono: true },
                  { label: 'Risk', value: selected.kind === 'risk.updated' ? <RiskBadge level={selected.risk_level} score={selected.risk_score} showScore /> : null },
                  { label: 'ML result', value: selected.kind === 'ml.updated' ? `${selected.is_anomaly ? 'Anomaly' : 'Normal'} · score ${selected.decision_score ?? '—'}` : null },
                ]}
              />
            </div>
          ) : (
            <p className="text-sm text-muted">Select a message to see its details. Risk and ML messages appear only after those results are stored.</p>
          )}
        </aside>
      </div>
    </Panel>
  )
}
