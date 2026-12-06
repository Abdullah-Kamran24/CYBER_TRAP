import { Link, useNavigate, useParams } from 'react-router-dom'
import { ArrowLeft, Bot, FileText, FileWarning, KeyRound, SearchX, UserSearch, Users } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import Panel from '../components/Panel'
import KeyValuePanel from '../components/KeyValuePanel'
import RiskBadge from '../components/RiskBadge'
import RiskBreakdown from '../components/RiskBreakdown'
import { ScoreChange } from '../components/RiskChangeList'
import Timeline from '../components/Timeline'
import Timestamp from '../components/Timestamp'
import EmptyState from '../components/EmptyState'
import ErrorState from '../components/ErrorState'
import LoadingSkeleton from '../components/LoadingSkeleton'
import CopyButton from '../components/CopyButton'
import SessionLink from '../components/SessionLink'
import { useInvestigation } from '../hooks/useApi'
import { ApiError } from '../api/client'
import { FEATURE_NAMES, isHttpDevice, type BehaviorProfile, type Investigation } from '../types/api'
import { detailsSummary, eventLabel, formatDuration, formatNumber, formatSigned, humanizeKey, NOT_APPLICABLE } from '../utils/format'
import { organizationLabel } from '../utils/geo'
import { scoreDirection } from '../utils/risk'

const SECTIONS = [
  { id: 'overview', label: 'Overview' },
  { id: 'timeline', label: 'Timeline' },
  { id: 'device', label: 'Device / Geo' },
  { id: 'behavior', label: 'Behavior' },
  { id: 'risk', label: 'ML / Risk' },
  { id: 'deception', label: 'Deception' },
  { id: 'related', label: 'Related' },
]

/** Feature vectors are stored as a keyed object; older rows may be arrays in the documented order. */
function featureRows(vector: BehaviorProfile['feature_vector']): { name: string; value: number | null }[] {
  if (!vector) return []
  if (Array.isArray(vector)) return FEATURE_NAMES.map((name, i) => ({ name, value: typeof vector[i] === 'number' ? (vector[i] as number) : null }))
  return FEATURE_NAMES.map((name) => {
    const v = (vector as Record<string, unknown>)[name]
    return { name, value: typeof v === 'number' ? v : null }
  })
}

function SequenceChips({ items, mono = false, emptyText }: { items: string[] | null | undefined; mono?: boolean; emptyText: string }) {
  if (!items || items.length === 0) return <p className="text-sm text-muted">{emptyText}</p>
  return (
    <ol className="flex flex-wrap gap-1.5">
      {items.map((item, i) => (
        <li key={`${item}-${i}`} className={`chip ${mono ? 'font-mono text-[11.5px] text-fg' : ''}`}>
          <span className="text-faint">{i + 1}</span> {item}
        </li>
      ))}
    </ol>
  )
}

function Body({ data }: { data: Investigation }) {
  const s = data.session
  const isHttp = String(s.service).toUpperCase() === 'HTTP'
  const device = data.device
  const geo = data.geolocation
  const features = featureRows(data.behavior?.feature_vector ?? null)
  const maxFeature = Math.max(1, ...features.map((f) => f.value ?? 0))

  return (
    <div className="space-y-4 md:space-y-6">
      <nav aria-label="Investigation sections" className="no-print sticky top-16 z-10 -mx-1 flex gap-1 overflow-x-auto rounded-lg border border-line-soft bg-surface/90 p-1 backdrop-blur">
        {SECTIONS.map((sec) => (
          <a key={sec.id} href={`#${sec.id}`} className="tab flex h-8 shrink-0 items-center text-xs hover:text-fg">
            {sec.label}
          </a>
        ))}
      </nav>

      <section id="overview" className="scroll-mt-32 grid grid-cols-1 gap-4 md:gap-6 xl:grid-cols-3">
        <Panel className="xl:col-span-2" title="Session overview">
          <div className="space-y-4 p-4 md:p-5">
            <KeyValuePanel
              columns={3}
              items={[
                { label: 'Service', value: s.service },
                { label: 'Source IP', value: s.source_ip, mono: true, copy: s.source_ip },
                { label: 'Risk', value: <RiskBadge level={s.risk_level} score={s.risk_score} showScore /> },
                { label: 'First seen', value: <Timestamp value={s.first_seen} /> },
                { label: 'Last seen', value: <Timestamp value={s.last_seen} /> },
                { label: 'Timeline events', value: formatNumber(data.timeline.length) },
              ]}
            />
            {data.lab_attacker ? (
              <div className="flex flex-wrap items-center gap-3 rounded-xl border border-accent/25 bg-soft-blue px-3 py-2.5 text-[13px]">
                <Users size={15} className="text-accent-strong" aria-hidden="true" />
                <span className="text-fg-soft">
                  Lab attacker{' '}
                  <Link className="font-semibold text-accent-strong hover:underline" to={`/attackers/${encodeURIComponent(data.lab_attacker.id)}`}>
                    {data.lab_attacker.attacker_name}
                  </Link>
                  {data.lab_attacker.simulation_profile && <> · profile {data.lab_attacker.simulation_profile}</>}
                  {data.lab_attacker.run_name && <> · {data.lab_attacker.run_name}</>}
                </span>
                {data.lab_attacker.gateway_ip && (
                  <span className="chip text-[11px]" title="The gateway's lab address; the source IP above is the real client address from the gateway log.">
                    via LAN ingress {data.lab_attacker.gateway_ip}
                  </span>
                )}
                <span className="text-xs text-muted">Simulation identity, not a confirmed person.</span>
              </div>
            ) : (
              s.gateway_ip && (
                <p className="text-xs text-muted">Arrived through the LAN ingress gateway ({s.gateway_ip}); the source IP is the client address recorded by the gateway.</p>
              )
            )}
            {data.chain?.summary && <p className="rounded-lg border border-line-soft bg-surface px-3 py-2.5 text-[13px] leading-relaxed text-fg-soft">{data.chain.summary}</p>}
          </div>
        </Panel>
        <Panel title="Attack chain" description={isHttp ? 'Chronological HTTP steps from stored decoy events.' : undefined}>
          <div className="p-4 md:p-5">
            {isHttp ? (
              data.http_chain ? (
                <ol className="relative space-y-2.5 border-l border-line pl-4">
                  {data.http_chain.steps.map((step) => (
                    <li key={`${step.sequence_number}-${step.event_key ?? step.event_type}`} className="text-[13px]">
                      <span
                        className={`absolute -left-[5px] mt-1.5 h-2.5 w-2.5 rounded-full ${
                          step.event_type === 'http.honeytoken.triggered' ? 'bg-risk-critical' : step.event_type === 'cybertrap.risk.assessed' ? 'bg-accent2' : 'bg-accent'
                        }`}
                        aria-hidden="true"
                      />
                      <p className="font-medium text-fg">
                        {step.sequence_number}. {step.stage}
                      </p>
                      <p className="text-xs text-muted">
                        {step.description} · <Timestamp value={step.event_time} />
                      </p>
                    </li>
                  ))}
                </ol>
              ) : (
                <p className="text-sm text-muted">{NOT_APPLICABLE}: no HTTP chain could be built from stored events.</p>
              )
            ) : data.chain ? (
              <KeyValuePanel
                columns={2}
                items={[
                  { label: 'Observed duration', value: formatDuration(data.chain.duration_seconds) },
                  { label: 'Status', value: data.chain.session_status },
                  { label: 'Failed logins', value: formatNumber(data.chain.failed_logins) },
                  { label: 'Accepted logins', value: formatNumber(data.chain.successful_logins) },
                  { label: 'Commands', value: formatNumber(data.chain.command_count) },
                  { label: 'Categories', value: formatNumber(data.chain.stage_count) },
                ]}
              />
            ) : (
              <p className="text-sm text-muted">No attack chain stored.</p>
            )}
          </div>
        </Panel>
      </section>

      <section id="timeline" className="scroll-mt-32">
        <Panel title="Investigation timeline" description="Stored events in recorded order. Filter by event type and severity, or replay them step by step. Commands are shown as recorded text and are never executed.">
          <div className="p-4 md:p-5">
            <Timeline items={data.timeline} interactive />
          </div>
        </Panel>
      </section>

      <section id="device" className="scroll-mt-32 grid grid-cols-1 gap-4 md:gap-6 lg:grid-cols-2">
        <Panel title="Client fingerprint" description="Software configuration, not a physical identity.">
          <div className="p-4 md:p-5">
            {!device ? (
              <p className="text-sm text-muted">No device record stored.</p>
            ) : isHttpDevice(device) ? (
              <KeyValuePanel columns={1} items={[{ label: 'User agent', value: device.user_agent, mono: true, copy: device.user_agent, hint: 'HTTP sessions only record the user agent string.' }]} />
            ) : (
              <KeyValuePanel
                columns={2}
                items={[
                  { label: 'Client family', value: device.client_family },
                  { label: 'Client version', value: device.client_version, mono: true },
                  { label: 'HASSH', value: device.hassh, mono: true, copy: device.hassh },
                  { label: 'Fingerprint basis', value: device.fingerprint_basis },
                  { label: 'Fingerprint ID', value: device.fingerprint_id, mono: true, copy: device.fingerprint_id },
                  { label: 'OS / physical device / MAC', value: `${device.operating_system ?? 'Unknown'} / ${device.physical_device ?? 'Unknown'} / ${device.mac_address ?? 'Unknown'}` },
                  { label: 'Observed characteristics', value: device.characteristics ?? null },
                  { label: 'Terminal size', value: device.terminal_size ?? null, mono: true },
                  { label: 'Key exchange algorithms', value: device.kex_algorithms ?? null, mono: true },
                  { label: 'Host key algorithms', value: device.host_key_algorithms ?? null, mono: true },
                  { label: 'Encryption (client → server)', value: device.encryption_algorithms ?? null, mono: true },
                  { label: 'MAC algorithms', value: device.mac_algorithms ?? null, mono: true },
                ]}
              />
            )}
          </div>
        </Panel>
        <Panel title="Estimated network geography" description="GeoLite2 estimate for the source IP.">
          <div className="p-4 md:p-5">
            {isHttp ? (
              <p className="text-sm text-muted">{NOT_APPLICABLE}: the current backend does not geolocate HTTP sessions.</p>
            ) : !geo ? (
              <p className="text-sm text-muted">No geolocation record stored.</p>
            ) : (
              <KeyValuePanel
                columns={2}
                items={[
                  { label: 'IP type', value: geo.ip_type },
                  { label: 'Geo status', value: geo.geo_status },
                  { label: 'Country', value: geo.country ? `${geo.country}${geo.country_code ? ` (${geo.country_code})` : ''}` : null },
                  { label: 'Region / city', value: [geo.region, geo.city].filter(Boolean).join(' / ') || null },
                  { label: 'Coordinates', value: typeof geo.latitude === 'number' && typeof geo.longitude === 'number' ? `${geo.latitude}, ${geo.longitude}` : null, mono: true },
                  { label: 'Accuracy radius', value: geo.accuracy_radius ? `±${geo.accuracy_radius} km` : null },
                  { label: 'ASN / organisation', value: organizationLabel(geo) ?? geo.asn_status, hint: 'Network owner, not necessarily the end user’s ISP.' },
                  { label: 'Provider', value: geo.provider },
                ]}
              />
            )}
          </div>
        </Panel>
      </section>

      <section id="behavior" className="scroll-mt-32">
        <Panel
          title="Behaviour profile"
          description="Nine numeric features and recorded sequences used for similarity comparisons."
        >
          <div className="p-4 md:p-5">
            {isHttp ? (
              <p className="text-sm text-muted">{NOT_APPLICABLE}: behaviour profiles are built for SSH sessions.</p>
            ) : !data.behavior ? (
              <p className="text-sm text-muted">No behaviour profile stored.</p>
            ) : (
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                <div>
                  <p className="eyebrow mb-3">Feature vector</p>
                  <ul className="space-y-2">
                    {features.map((f) => (
                      <li key={f.name} className="grid grid-cols-[150px_1fr_70px] items-center gap-3 text-xs">
                        <span className="text-muted">{humanizeKey(f.name)}</span>
                        <span className="h-1.5 overflow-hidden rounded-full bg-surface" aria-hidden="true">
                          {f.value !== null && <span className="block h-full rounded-full bg-accent/70" style={{ width: `${(f.value / maxFeature) * 100}%` }} />}
                        </span>
                        <span className="text-right font-mono text-fg">{f.value === null ? '—' : formatNumber(f.value, 3)}</span>
                      </li>
                    ))}
                  </ul>
                  <p className="mt-2 text-[11px] text-faint">Bars are relative to the largest feature in this profile (display only).</p>
                </div>
                <div className="space-y-4">
                  {data.behavior.behavior_patterns && data.behavior.behavior_patterns.length > 0 && (
                    <div>
                      <p className="eyebrow mb-2">Behaviour patterns</p>
                      <ul className="space-y-1">
                        {data.behavior.behavior_patterns.map((pattern) => (
                          <li key={pattern} className="flex items-start gap-2 text-[13px] text-fg-soft">
                            <span aria-hidden="true" className="mt-[7px] h-1.5 w-1.5 shrink-0 rounded-full bg-accent2" />
                            <span className="break-words">{pattern}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                  <div>
                    <p className="eyebrow mb-2">Command sequence</p>
                    <SequenceChips items={data.behavior.command_sequence} mono emptyText="No commands recorded." />
                  </div>
                  <div>
                    <p className="eyebrow mb-2">Usernames</p>
                    <SequenceChips items={data.behavior.username_set} mono emptyText="No usernames recorded." />
                  </div>
                  <div>
                    <p className="eyebrow mb-2">Activity sequence</p>
                    <SequenceChips items={data.behavior.activity_sequence} emptyText="No activity sequence recorded." />
                  </div>
                  <div>
                    <p className="eyebrow mb-1">Behaviour signature</p>
                    <p className="flex items-center gap-1 break-all font-mono text-[11.5px] text-fg-soft">
                      {data.behavior.behavior_signature ?? '—'}
                      {data.behavior.behavior_signature && <CopyButton value={data.behavior.behavior_signature} label="Copy signature" compact />}
                    </p>
                  </div>
                </div>
              </div>
            )}
          </div>
        </Panel>
      </section>

      <section id="risk" className="scroll-mt-32 grid grid-cols-1 gap-4 md:gap-6 lg:grid-cols-2">
        <Panel title="Machine learning" description="Isolation Forest result (SSH only).">
          <div className="p-4 md:p-5">
            {isHttp ? (
              <p className="text-sm text-muted">{NOT_APPLICABLE}: ML scoring applies to SSH sessions only.</p>
            ) : !data.ml ? (
              <p className="text-sm text-muted">No model result stored.</p>
            ) : (
              <div className="space-y-4">
                <div className="flex items-center gap-4">
                  <p className={`font-mono text-3xl font-semibold ${scoreDirection(data.ml.decision_score) === 'unusual' ? 'text-accent2' : 'text-fg'}`}>{formatSigned(data.ml.decision_score)}</p>
                  {data.ml.is_anomaly === 1 ? (
                    <span className="badge border-accent2/50 bg-accent2/10 text-accent2">Anomaly</span>
                  ) : (
                    <span className="badge border-line bg-surface text-muted">Normal</span>
                  )}
                </div>
                <KeyValuePanel
                  columns={1}
                  items={[
                    { label: 'Explanation', value: data.ml.explanation },
                    { label: 'Training data', value: data.ml.data_origin ? `${data.ml.data_origin} (not a real-world accuracy measure)` : null },
                    { label: 'Model version', value: data.ml.model_version, mono: true },
                    { label: 'Scored at', value: <Timestamp value={data.ml.updated_at} /> },
                  ]}
                />
                <p className="text-[11.5px] leading-relaxed text-faint">
                  Negative scores are unusual relative to the training baseline. This is not a probability, and an anomaly is not proof of malicious intent.
                </p>
              </div>
            )}
          </div>
        </Panel>
        <Panel title="Explainable session risk" description="Evidence observed in this session only. Each evidence type counts once; the observed-attacker risk (Attackers) combines all sessions of the source.">
          <div className="space-y-4 p-4 md:p-5">
            {data.risk ? <RiskBreakdown risk={data.risk} /> : <p className="text-sm text-muted">Unassessed: no risk record stored.</p>}
            {data.risk?.updated_at && <p className="text-xs text-muted">Latest assessment: <Timestamp value={data.risk.updated_at} /></p>}
            {data.risk_history && data.risk_history.length > 0 && (
              <div>
                <p className="eyebrow mb-2">Before-and-after risk history</p>
                <ul className="space-y-2 text-xs">
                  {data.risk_history.map((h, i) => (
                    <li key={h.id ?? `${h.assessed_at}-${i}`} className="rounded-lg border border-line-soft px-3 py-2">
                      <div className="flex flex-wrap items-center gap-3">
                        {h.explanation ? <ScoreChange entry={h} /> : <RiskBadge level={h.risk_level} score={h.risk_score} showScore />}
                        <span className="ml-auto text-faint"><Timestamp value={h.assessed_at} /></span>
                      </div>
                      {h.trigger_rule && (
                        <p className="mt-1 text-fg-soft">
                          Rule <span className="font-mono">{h.trigger_rule}</span>{h.trigger_reason ? ` — ${h.trigger_reason}` : ''}
                          {h.trigger_event_type ? <> · event <span className="font-mono">{h.trigger_event_type}</span></> : null}
                        </p>
                      )}
                      {h.explanation && <p className="mt-0.5 text-muted">{h.explanation}</p>}
                    </li>
                  ))}
                </ul>
                <p className="mt-1 text-[11px] text-faint">A new entry is stored only when the score or level changes.</p>
              </div>
            )}
          </div>
        </Panel>
      </section>

      <section id="deception" className="scroll-mt-32">
        <Panel title="Deception activity" description="Decoy file access and honeytoken use in this session. A decoy access means a fake file was opened; a honeytoken trigger means the fake key was actually used.">
          <div className="space-y-4 p-4 md:p-5">
            {data.deception_alerts && data.deception_alerts.length > 0 ? (
              <ul className="divide-y divide-line-soft rounded-lg border border-line-soft">
                {data.deception_alerts.map((a) => {
                  const token = a.alert_type === 'honeytoken.triggered'
                  return (
                    <li key={a.alert_key} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-[13px]">
                      {token ? <KeyRound size={15} className="text-risk-critical" aria-hidden="true" /> : <FileWarning size={15} className="text-risk-high" aria-hidden="true" />}
                      <span className="font-medium text-fg">
                        {token ? `Honeytoken ${a.token_id} used` : `${a.alert_type === 'decoy.downloaded' ? 'Downloaded' : 'Accessed'} ${a.filename}`}
                      </span>
                      <span className="chip text-[11px]">{a.protocol}</span>
                      <span className="font-mono text-xs text-muted">{token ? a.request_path : a.decoy_id}</span>
                      {a.repeat_count > 1 && <span className="text-xs text-muted">×{a.repeat_count}</span>}
                      <span className="ml-auto text-xs text-faint"><Timestamp value={a.first_seen} /></span>
                    </li>
                  )
                })}
              </ul>
            ) : (
              <p className="text-sm text-muted">No decoy file access or honeytoken use was recorded in this session.</p>
            )}
            {!isHttp ? null : !data.deception ? (
              <p className="text-sm text-muted">No deception assessment stored.</p>
            ) : (
              <KeyValuePanel
                columns={3}
                items={[
                  { label: 'Max deception level', value: data.deception.max_deception_level === null ? null : `Level ${data.deception.max_deception_level}` },
                  { label: 'Total events', value: formatNumber(data.deception.total_events) },
                  { label: 'Decoy requests', value: formatNumber(data.deception.decoy_accesses) },
                  { label: 'Unique decoys', value: formatNumber(data.deception.unique_decoys) },
                  { label: 'Honeytoken triggers', value: formatNumber(data.deception.honeytoken_triggers), hint: 'Controlled synthetic token use, not proof of an attack.' },
                  { label: 'Assessed at', value: <Timestamp value={data.deception.updated_at} /> },
                ]}
              />
            )}
          </div>
        </Panel>
      </section>

      <section id="related" className="scroll-mt-32">
        <Panel
          title="Possibly related activity (same source IP)"
          description={`Cross-service correlation: SSH sessions and HTTP decoy interactions from the same address${
            data.related?.correlation ? ` within ${data.related.correlation.window_hours} hours` : ''
          }. A shared IP links activity; it does not identify a person.`}
        >
          <div className="p-4 md:p-5">
            {data.related?.correlation && (
              <p role="note" className="mb-3 rounded-lg border border-risk-medium/40 bg-risk-medium/10 px-3 py-2 text-xs text-fg-soft">
                {data.related.correlation.note}
              </p>
            )}
            {!data.related ? (
              <p className="text-sm text-muted">Not provided by this backend version.</p>
            ) : isHttp ? (
              data.related.ssh_sessions.length === 0 ? (
                <p className="text-sm text-muted">No SSH sessions were recorded from {s.source_ip ?? 'this address'}.</p>
              ) : (
                <ul className="divide-y divide-line-soft">
                  {data.related.ssh_sessions.map((item) => (
                    <li key={item.session_id} className="flex flex-wrap items-center gap-3 py-2 text-xs">
                      <SessionLink sessionId={item.session_id} showIcon />
                      <RiskBadge level={item.risk_level} score={item.risk_score} showScore />
                      <Timestamp value={item.last_seen} />
                    </li>
                  ))}
                </ul>
              )
            ) : data.related.http_events.length === 0 ? (
              <p className="text-sm text-muted">No HTTP decoy downloads, probes or honeytoken use were recorded from {s.source_ip ?? 'this address'}.</p>
            ) : (
              <ul className="divide-y divide-line-soft">
                {data.related.http_events.map((event) => (
                  <li key={event.event_key} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2 text-xs">
                    <Timestamp value={event.event_time} />
                    <span className="font-medium text-fg">{eventLabel(event.event_type)}</span>
                    <span className="text-muted">{detailsSummary(event.details)}</span>
                    <span className="ml-auto">
                      <SessionLink sessionId={event.session_id} label="HTTP session" showIcon />
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </Panel>
      </section>
    </div>
  )
}

export default function SessionDetail() {
  const { sessionId = '' } = useParams()
  const navigate = useNavigate()
  const investigation = useInvestigation(sessionId)
  const notFound = investigation.isError && investigation.error instanceof ApiError && investigation.error.status === 404
  const s = investigation.data?.session

  return (
    <div>
      <PageHeader
        breadcrumb={[{ label: 'Sessions', to: '/sessions' }, { label: sessionId }]}
        eyebrow={s ? `${s.service} session investigation` : 'Session investigation'}
        title={s?.source_ip ? `Source ${s.source_ip}` : 'Session investigation'}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <span className="mono break-all text-fg-soft">{sessionId}</span>
            {sessionId && <CopyButton value={sessionId} label="Copy session ID" compact />}
            {s && <RiskBadge level={s.risk_level} score={s.risk_score} showScore />}
          </span>
        }
        actions={
          <>
            <button type="button" className="btn" onClick={() => (window.history.length > 1 ? navigate(-1) : navigate('/sessions'))}>
              <ArrowLeft size={15} aria-hidden="true" /> Back
            </button>
            {s && (
              <>
                <Link className="btn" to={`/chatbot?session=${encodeURIComponent(sessionId)}`}>
                  <Bot size={15} aria-hidden="true" /> Ask chatbot
                </Link>
                {s.source_ip && (
                  <Link className="btn" to={`/attackers/${encodeURIComponent(`ip:${s.source_ip}`)}`}>
                    <UserSearch size={15} aria-hidden="true" /> Attacker profile
                  </Link>
                )}
                <Link className="btn btn-primary" to={`/reports?session=${encodeURIComponent(sessionId)}`}>
                  <FileText size={15} aria-hidden="true" /> Report
                </Link>
              </>
            )}
          </>
        }
      />

      {investigation.isPending ? (
        <div className="space-y-4">
          <LoadingSkeleton variant="cards" />
          <LoadingSkeleton variant="block" height={360} />
        </div>
      ) : notFound ? (
        <div className="card">
          <EmptyState
            icon={SearchX}
            title="Session not found"
            message="No SSH or HTTP session with this ID exists in the database. Check the ID or open the session list."
            action={
              <Link to="/sessions" className="btn btn-primary">
                Open session list
              </Link>
            }
          />
        </div>
      ) : investigation.isError ? (
        <div className="card">
          <ErrorState error={investigation.error} onRetry={() => void investigation.refetch()} />
        </div>
      ) : investigation.data ? (
        <Body data={investigation.data} />
      ) : null}
    </div>
  )
}
