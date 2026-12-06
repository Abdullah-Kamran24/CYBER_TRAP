import { useMemo } from 'react'
import { Link, useParams } from 'react-router-dom'
import { Bot, CircleHelp, Eye, FileWarning, Info, KeyRound, Lightbulb, ListTree, Terminal, Users } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import Panel from '../components/Panel'
import QueryView from '../components/QueryView'
import KeyValuePanel from '../components/KeyValuePanel'
import DataTable from '../components/DataTable'
import EmptyState from '../components/EmptyState'
import RiskBadge from '../components/RiskBadge'
import RiskChangeList from '../components/RiskChangeList'
import SessionLink from '../components/SessionLink'
import Timestamp from '../components/Timestamp'
import Timeline from '../components/Timeline'
import LoadingSkeleton from '../components/LoadingSkeleton'
import { useAttacker } from '../hooks/useApi'
import type { EventRecord, Session, TimelineItem } from '../types/api'
import type { AttackerDetail as AttackerDetailData } from '../types/attacker'
import { eventLabel, formatDuration, formatNumber } from '../utils/format'

/** Stored events as timeline items (SSH items carry command fields, HTTP items carry details). */
function eventsToTimeline(events: EventRecord[]): TimelineItem[] {
  return events.map((e, index) =>
    e.service === 'SSH'
      ? {
          event_id: Number(e.event_key) || index,
          sequence_number: index + 1,
          event_time: e.event_time,
          stage: e.stage ?? null,
          description: null,
          event_type: e.event_type,
          username: e.username,
          command: e.command,
        }
      : { event_key: e.event_key, event_time: e.event_time, event_type: e.event_type, details: e.details },
  )
}

function Bars({ items }: { items: { label: string; count: number }[] }) {
  const max = Math.max(1, ...items.map((i) => i.count))
  return (
    <ul className="space-y-2">
      {items.map((item) => (
        <li key={item.label}>
          <div className="mb-1 flex justify-between text-xs">
            <span className="truncate text-fg-soft">{item.label}</span>
            <span className="font-mono text-muted">{item.count}</span>
          </div>
          <div className="h-2 rounded-full bg-raised">
            <div className="h-2 rounded-full bg-accent" style={{ width: `${(item.count / max) * 100}%` }} />
          </div>
        </li>
      ))}
    </ul>
  )
}

function RiskPanel({ a }: { a: AttackerDetailData }) {
  const risk = a.attacker_risk
  if (!risk) {
    return <p className="text-sm text-muted">No observed-attacker assessment stored yet. It is calculated by the pipeline for every source IP.</p>
  }
  const f = risk.factors
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <RiskBadge level={risk.risk_level} size="md" />
        <span className="font-mono text-3xl font-semibold text-fg">{risk.risk_score}</span>
        <span className="text-xs text-muted">/ 100 · assessed <Timestamp value={risk.assessed_at} /></span>
      </div>
      <p className="text-xs leading-relaxed text-muted">
        Evidence from {f.sessions_in_window.length} session(s) in the last {f.window_days} days of this source's activity. Each evidence type
        counts once (no double counting); the total is capped at 100{f.capped ? ` (raw points ${f.raw_points})` : ''}. ML anomaly flags are shown
        as context only.
      </p>
      {f.factors.length === 0 ? (
        <p className="text-sm text-muted">No scored evidence: only routine activity was observed.</p>
      ) : (
        <ul className="divide-y divide-line-soft rounded-lg border border-line-soft">
          {f.factors.map((factor) => (
            <li key={factor.rule} className="px-3 py-2.5">
              <div className="flex items-center gap-3">
                <span className="text-[13px] font-medium text-fg">{factor.title}</span>
                <span className="ml-auto font-mono text-sm font-semibold text-accent">+{factor.points}</span>
              </div>
              <p className="mt-0.5 text-[11.5px] text-muted">
                {factor.protocols.join(' + ') || '—'} · {factor.sessions.length} session(s)
              </p>
              {factor.evidence.length > 0 && (
                <ul className="mt-1 space-y-0.5">
                  {factor.evidence.slice(0, 4).map((line, i) => (
                    <li key={i} className="truncate font-mono text-[11px] text-fg-soft">{line}</li>
                  ))}
                </ul>
              )}
            </li>
          ))}
        </ul>
      )}
      {f.context.length > 0 && (
        <div>
          <p className="eyebrow mb-1.5">Context (not scored)</p>
          <ul className="space-y-1 text-xs text-muted">
            {f.context.slice(0, 6).map((c, i) => <li key={`${c.rule}-${i}`}>{c.title}</li>)}
          </ul>
        </div>
      )}
      {risk.history && risk.history.length > 0 && (
        <div>
          <p className="eyebrow mb-1.5">Before-and-after risk history</p>
          {risk.history.some((h) => h.explanation) ? (
            <div className="rounded-lg border border-line-soft">
              <RiskChangeList items={risk.history.slice(0, 15)} showSource={false} />
            </div>
          ) : (
            <ul className="space-y-1">
              {risk.history.slice(0, 10).map((h) => (
                <li key={h.assessed_at} className="flex items-center gap-3 text-xs">
                  <RiskBadge level={h.risk_level} score={h.risk_score} showScore />
                  <Timestamp value={h.assessed_at} />
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  )
}

function Profile({ a }: { a: AttackerDetailData }) {
  const p = a.source_profile
  if (!p) return <p className="text-sm text-muted">Profile not provided by this backend version.</p>
  const o = p.observed
  const geo = o.geolocation
  return (
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
      <div className="xl:col-span-2">
        <p className="eyebrow mb-3 flex items-center gap-1.5"><Eye size={13} aria-hidden="true" /> Observed facts</p>
        <KeyValuePanel
          columns={3}
          items={[
            { label: 'Source IP', value: o.source_ip, copy: o.source_ip, mono: true },
            { label: 'Address type', value: o.ip_type },
            { label: 'Protocols', value: o.protocols.join(', ') },
            { label: 'First seen', value: <Timestamp value={o.first_seen} /> },
            { label: 'Last seen', value: <Timestamp value={o.last_seen} /> },
            { label: 'Sessions / events', value: `${formatNumber(o.total_sessions)} / ${formatNumber(o.total_events)}` },
            { label: 'Failed logins', value: formatNumber(o.failed_logins) },
            { label: 'SSH client version', value: o.ssh_client_versions.join(', ') || null, mono: true },
            { label: 'SSH fingerprint (HASSH)', value: o.ssh_hassh.join(', ') || null, mono: true },
            { label: 'User-Agent', value: o.user_agents.join(' | ') || null, mono: true },
            {
              label: 'Approximate geolocation',
              value: geo ? [geo.city, geo.region, geo.country].filter(Boolean).join(', ') + (geo.organization ? ` · ${geo.organization}` : '') : null,
              hint: geo ? geo.note : undefined,
            },
          ]}
        />
      </div>
      <div className="space-y-4">
        <div>
          <p className="eyebrow mb-2 flex items-center gap-1.5"><Lightbulb size={13} aria-hidden="true" /> Inferred characteristics</p>
          {p.inferred.length ? (
            <ul className="space-y-1.5 text-[13px] text-fg-soft">{p.inferred.map((x) => <li key={x}>• {x}</li>)}</ul>
          ) : (
            <p className="text-sm text-muted">Nothing inferred from the stored data.</p>
          )}
        </div>
        <div>
          <p className="eyebrow mb-2 flex items-center gap-1.5"><CircleHelp size={13} aria-hidden="true" /> Unavailable information</p>
          <ul className="space-y-1.5 text-[13px] text-muted">{p.unavailable.map((x) => <li key={x}>• {x}</li>)}</ul>
        </div>
        <p className="text-[11.5px] text-faint">{p.note}</p>
      </div>
    </div>
  )
}

export default function AttackerDetail() {
  const { attackerId = '' } = useParams()
  const attacker = useAttacker(attackerId)
  const timeline = useMemo(() => eventsToTimeline(attacker.data?.timeline ?? []), [attacker.data])

  return (
    <div>
      <QueryView query={attacker} loading={<LoadingSkeleton variant="header" />} errorTitle="Attacker could not be loaded">
        {(a) => (
          <>
            <PageHeader
              breadcrumb={[{ label: 'Attackers', to: '/attackers' }, { label: a.name }]}
              eyebrow={a.kind === 'lab_attacker' ? 'Lab attacker (simulation identity)' : 'Observed source'}
              title={a.name}
              description={a.attacker_type ?? undefined}
              actions={
                <>
                  <Link className="btn" to={`/sessions?attacker=${encodeURIComponent(a.id)}`}>
                    <ListTree size={15} aria-hidden="true" /> Sessions
                  </Link>
                  <Link className="btn btn-primary" to={`/chatbot?q=${encodeURIComponent(`What evidence contributed to this attacker's score? ${a.source_ip ?? ''}`)}`}>
                    <Bot size={15} aria-hidden="true" /> Ask chatbot
                  </Link>
                </>
              }
            />
            <div role="note" className="mb-5 flex items-start gap-3 rounded-xl border border-line bg-card px-4 py-3 text-[13px] text-muted">
              <Info size={16} className="mt-0.5 shrink-0 text-accent" aria-hidden="true" />
              <p>{a.note}</p>
            </div>

            <Panel title="Attacker profile" description="What the honeypots observed, what can be inferred from it, and what cannot be known." bodyClassName="p-4 md:p-5">
              <Profile a={a} />
            </Panel>

            <div className="mt-5 grid grid-cols-1 gap-5 xl:grid-cols-3">
              <Panel title="Observed-attacker risk" description="Aggregated across related sessions of this source." className="xl:col-span-2" bodyClassName="p-4 md:p-5">
                <RiskPanel a={a} />
              </Panel>
              <Panel title="Deception activity" description="Decoy files opened and honeytoken use." bodyClassName="p-4 md:p-5">
                {!a.deception_alerts?.length ? (
                  <EmptyState icon={FileWarning} title="No decoy or honeytoken activity" compact />
                ) : (
                  <ul className="space-y-2">
                    {a.deception_alerts.map((d) => (
                      <li key={d.alert_key} className="flex items-start gap-2 text-[13px]">
                        {d.alert_type === 'honeytoken.triggered'
                          ? <KeyRound size={15} className="mt-0.5 text-risk-critical" aria-hidden="true" />
                          : <FileWarning size={15} className="mt-0.5 text-risk-high" aria-hidden="true" />}
                        <span className="min-w-0">
                          <span className="block font-medium text-fg">
                            {d.alert_type === 'honeytoken.triggered' ? `Honeytoken ${d.token_id} used` : `${d.protocol} ${d.alert_type === 'decoy.downloaded' ? 'download' : 'access'}: ${d.filename}`}
                          </span>
                          <span className="block text-xs text-muted"><Timestamp value={d.first_seen} />{d.repeat_count > 1 ? ` · ×${d.repeat_count}` : ''}</span>
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </Panel>
            </div>

            <Panel title="Attack timeline" description="All stored events of this source in recorded order (SSH and HTTP). Filter or replay; nothing is simulated." className="mt-5" bodyClassName="p-4 md:p-5">
              <Timeline items={timeline} interactive emptyMessage="No events stored for this source." />
            </Panel>

            <Panel title="Related sessions" description="Every stored session of this source." className="mt-5">
              <DataTable<Session>
                caption="Sessions of this source"
                rows={a.sessions}
                rowKey={(s) => s.session_id}
                empty={<EmptyState icon={Users} title="No sessions linked" compact />}
                columns={[
                  { key: 'id', header: 'Session', render: (s) => <SessionLink sessionId={s.session_id} /> },
                  { key: 'svc', header: 'Service', render: (s) => <span className="chip">{s.service}</span> },
                  { key: 'start', header: 'Started', render: (s) => <Timestamp value={s.first_seen} /> },
                  { key: 'dur', header: 'Duration', align: 'right', render: (s) => <span className="font-mono">{formatDuration(s.duration_seconds)}</span> },
                  { key: 'ev', header: 'Events', align: 'right', render: (s) => <span className="font-mono">{formatNumber(s.event_count)}</span> },
                  { key: 'risk', header: 'Session risk', render: (s) => <RiskBadge level={s.risk_level} score={s.risk_score} showScore /> },
                ]}
              />
            </Panel>

            <div className="mt-5 grid grid-cols-1 gap-5 xl:grid-cols-2">
              <Panel title="Commands observed" description="Typed into Cowrie's emulated shell (never executed on a real host)." bodyClassName="p-4 md:p-5">
                {a.commands.length === 0 ? (
                  <EmptyState icon={Terminal} title="No shell commands" compact />
                ) : (
                  <ol className="space-y-1.5">
                    {a.commands.map((c, i) => (
                      <li key={`${c.session_id}-${i}`} className="flex items-baseline gap-3 text-[13px]">
                        <span className="w-6 shrink-0 text-right font-mono text-xs text-faint">{i + 1}</span>
                        <code className="code-block flex-1 py-1">{c.command}</code>
                      </li>
                    ))}
                  </ol>
                )}
              </Panel>
              <Panel title="HTTP paths and behaviour" description="Requested paths and activity categories, counted from stored events." bodyClassName="space-y-5 p-4 md:p-5">
                {a.source_profile && a.source_profile.observed.http_paths.length > 0 && (
                  <Bars items={a.source_profile.observed.http_paths.map((p) => ({ label: p.path ?? '(none)', count: p.count }))} />
                )}
                {a.stages.length > 0 && <Bars items={a.stages.map((s) => ({ label: s.stage, count: s.count }))} />}
                {a.http_activity.length > 0 && <Bars items={a.http_activity.map((h) => ({ label: eventLabel(h.event_type), count: h.count }))} />}
                {a.logins.length > 0 && (
                  <div>
                    <p className="mb-2 text-xs font-semibold text-muted">SSH authentication</p>
                    <ul className="flex flex-wrap gap-2">
                      {a.logins.map((l) => (
                        <li key={`${l.event_type}-${l.username}`} className="chip">
                          {l.event_type.endsWith('failed') ? 'Failed' : 'Accepted'}: <span className="font-mono">{l.username ?? '—'}</span> ×{l.count}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                {!a.stages.length && !a.http_activity.length && !a.logins.length && <EmptyState title="No behaviour recorded yet" compact />}
              </Panel>
            </div>
          </>
        )}
      </QueryView>
    </div>
  )
}
