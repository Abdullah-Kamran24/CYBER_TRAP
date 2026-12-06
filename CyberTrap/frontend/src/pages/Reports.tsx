import { useState, type ReactNode } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Download, FileText, LoaderCircle, Printer } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import Panel from '../components/Panel'
import DataTable from '../components/DataTable'
import Pagination from '../components/Pagination'
import EmptyState from '../components/EmptyState'
import ErrorState from '../components/ErrorState'
import QueryView from '../components/QueryView'
import LoadingSkeleton from '../components/LoadingSkeleton'
import RiskBadge from '../components/RiskBadge'
import { ScoreChange } from '../components/RiskChangeList'
import Timestamp from '../components/Timestamp'
import Timeline from '../components/Timeline'
import KeyValuePanel from '../components/KeyValuePanel'
import ExportPanel from '../components/ExportPanel'
import { endpoints } from '../api/endpoints'
import { useInvestigation, useReportSummary, useSessions } from '../hooks/useApi'
import { usePreferences } from '../hooks/usePreferences'
import type { Investigation, Session } from '../types/api'
import { isHttpDevice } from '../types/api'
import { formatDateTime, formatDuration, formatSigned, normalizeReasons } from '../utils/format'
import { downloadBlob, reportFilename } from '../utils/download'
import { organizationLabel } from '../utils/geo'

function ReportSection({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="print-card break-inside-avoid rounded-lg border border-line-soft p-4">
      <h3 className="mb-3 text-[13px] font-semibold uppercase tracking-wider text-muted">{title}</h3>
      {children}
    </section>
  )
}

/** datetime-local value (local time) -> ISO string in UTC; empty stays empty. */
function localInputToIso(value: string): string | undefined {
  if (!value) return undefined
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString().replace('.000Z', 'Z')
}

function SummaryReport() {
  const [fromInput, setFromInput] = useState('')
  const [toInput, setToInput] = useState('')
  const range = { from: localInputToIso(fromInput), to: localInputToIso(toInput) }
  const summary = useReportSummary(range)
  const [state, setState] = useState<{ busy?: 'pdf' | 'csv'; message?: string; error?: boolean }>({})

  const download = async (format: 'pdf' | 'csv') => {
    setState({ busy: format })
    try {
      const blob = await endpoints.reportSummaryBlob(format, range)
      const name = `cybertrap-report-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '')}.${format}`
      downloadBlob(blob, name)
      setState({ message: `Saved ${name}` })
    } catch (error) {
      setState({ message: error instanceof Error ? error.message : 'Download failed.', error: true })
    }
  }

  const labels: [keyof NonNullable<typeof summary.data>['totals'], string][] = [
    ['events', 'Total events'], ['ssh_events', 'SSH events'], ['http_events', 'HTTP events'],
    ['unique_sources', 'Unique source IPs'], ['sessions', 'Sessions'], ['failed_logins', 'Failed logins'],
    ['high_risk_sessions', 'High-risk sessions'], ['critical_sessions', 'Critical sessions'], ['ml_anomalies', 'ML anomalies'],
    ['deception_events', 'Decoy alerts'], ['honeytoken_triggers', 'Honeytoken triggers'],
  ]

  return (
    <Panel
      className="no-print mb-4 md:mb-6"
      title="Security summary report"
      description="Counted from stored records for the selected range (empty = all records). Download as PDF or CSV."
      actions={
        <>
          <button type="button" className="btn" onClick={() => void download('csv')} disabled={!!state.busy}>
            {state.busy === 'csv' ? <LoaderCircle size={15} className="animate-spin" aria-hidden="true" /> : <Download size={15} aria-hidden="true" />} CSV
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void download('pdf')} disabled={!!state.busy}>
            {state.busy === 'pdf' ? <LoaderCircle size={15} className="animate-spin" aria-hidden="true" /> : <FileText size={15} aria-hidden="true" />} PDF report
          </button>
        </>
      }
    >
      <div className="space-y-4 p-4 md:p-5">
        <div className="flex flex-wrap items-end gap-3">
          <label className="text-xs text-muted">From
            <input type="datetime-local" className="input mt-1 w-56" value={fromInput} onChange={(e) => setFromInput(e.target.value)} />
          </label>
          <label className="text-xs text-muted">To
            <input type="datetime-local" className="input mt-1 w-56" value={toInput} onChange={(e) => setToInput(e.target.value)} />
          </label>
          {(fromInput || toInput) && <button type="button" className="btn btn-sm" onClick={() => { setFromInput(''); setToInput('') }}>All records</button>}
          {state.message && <span role="status" className={`text-xs ${state.error ? 'text-risk-critical' : 'text-risk-low'}`}>{state.message}</span>}
        </div>
        <QueryView query={summary}>
          {(data) => (
            <div className="space-y-4">
              <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
                {labels.map(([key, label]) => (
                  <div key={key} className="soft-panel px-3 py-2">
                    <dt className="text-[11px] text-muted">{label}</dt>
                    <dd className="font-mono text-lg font-semibold text-fg">{data.totals[key]}</dd>
                  </div>
                ))}
              </dl>
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <div>
                  <p className="eyebrow mb-2">Top observed source IPs</p>
                  {data.top_sources.length === 0 ? <p className="text-sm text-muted">No events in this range.</p> : (
                    <ul className="divide-y divide-line-soft text-[13px]">
                      {data.top_sources.map((src) => (
                        <li key={src.source_ip ?? 'unknown'} className="flex items-center gap-3 py-1.5">
                          <span className="font-mono text-fg">{src.source_ip ?? 'unknown'}</span>
                          <span className="text-xs text-muted">{src.events} events</span>
                          <span className="ml-auto"><RiskBadge level={src.risk_level} score={src.risk_score} showScore /></span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                <div>
                  <p className="eyebrow mb-2">Highest-risk sessions</p>
                  {data.top_sessions.length === 0 ? <p className="text-sm text-muted">No sessions in this range.</p> : (
                    <ul className="divide-y divide-line-soft text-[13px]">
                      {data.top_sessions.slice(0, 6).map((ses) => (
                        <li key={ses.session_id} className="py-1.5">
                          <div className="flex items-center gap-3">
                            <span className="truncate font-mono text-fg">{ses.session_id}</span>
                            <span className="chip text-[11px]">{ses.service}</span>
                            <span className="ml-auto"><RiskBadge level={ses.risk_level} score={ses.risk_score} showScore /></span>
                          </div>
                          {(ses.rules ?? []).length > 0 ? (
                            <p className="truncate text-[11.5px] text-muted">{(ses.rules ?? []).map((r) => `${r.title} +${r.points}`).join(' · ')}</p>
                          ) : ses.reasons.length > 0 && <p className="truncate text-[11.5px] text-muted">{ses.reasons.slice(0, 3).join(' · ')}</p>}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <div>
                  <p className="eyebrow mb-2">Decoy and honeytoken events</p>
                  {(data.deception ?? []).length === 0 ? <p className="text-sm text-muted">No decoy access or honeytoken use in this range.</p> : (
                    <ul className="divide-y divide-line-soft text-[13px]">
                      {(data.deception ?? []).slice(0, 8).map((d, i) => (
                        <li key={`${d.alert_type}-${d.first_seen}-${i}`} className="flex flex-wrap items-center gap-x-3 gap-y-0.5 py-1.5">
                          <span className="font-medium text-fg">{d.alert_type}</span>
                          <span className="chip text-[11px]">{d.protocol}</span>
                          <span className="font-mono text-xs text-fg-soft">{d.token_id ?? d.decoy_id ?? '—'}</span>
                          <span className="font-mono text-xs text-muted">{d.source_ip ?? '—'}</span>
                          <span className="ml-auto"><RiskBadge level={d.session_risk_level} score={d.session_risk_score} showScore /></span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                <div>
                  <p className="eyebrow mb-2">Risk changes (before → after)</p>
                  {(data.risk_changes ?? []).length === 0 ? <p className="text-sm text-muted">No recorded risk changes in this range.</p> : (
                    <ul className="divide-y divide-line-soft text-[13px]">
                      {(data.risk_changes ?? []).slice(0, 8).map((c, i) => (
                        <li key={`${c.source_ip}-${c.assessed_at}-${i}`} className="py-1.5">
                          <div className="flex flex-wrap items-center gap-3">
                            <span className="font-mono text-fg">{c.source_ip}</span>
                            <ScoreChange entry={c} />
                          </div>
                          {c.trigger_rule && <p className="truncate text-[11.5px] text-muted">{c.trigger_rule} · {c.trigger_event_type ?? '—'}</p>}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
              <p className="text-[11.5px] text-faint">{data.note} First stored event in range: {data.range.first_event ?? '—'} · last: {data.range.last_event ?? '—'}.</p>
            </div>
          )}
        </QueryView>
      </div>
    </Panel>
  )
}

function ReportBody({ data }: { data: Investigation }) {
  const { preferences } = usePreferences()
  const s = data.session
  const isHttp = String(s.service).toUpperCase() === 'HTTP'
  const reasons = normalizeReasons(data.risk?.reasons)
  const generated = formatDateTime(new Date().toISOString(), preferences.timeZone)

  return (
    <article className="print-report space-y-4" aria-label="Investigation report preview">
      <header className="flex flex-wrap items-start justify-between gap-3 border-b border-line pb-4">
        <div>
          <p className="eyebrow text-accent">CyberTrap · Investigation report</p>
          <h2 className="mt-1 text-xl font-semibold text-fg">Session {s.session_id}</h2>
          <p className="mt-1 text-xs text-muted">
            Generated {generated} · Scope: one {s.service} session · Source: read-only CyberTrap API (local laboratory)
          </p>
        </div>
        <RiskBadge level={s.risk_level} score={s.risk_score} showScore size="md" />
      </header>

      <ReportSection title="Session facts">
        <KeyValuePanel
          columns={3}
          items={[
            { label: 'Service', value: s.service },
            { label: 'Source IP', value: s.source_ip, mono: true },
            { label: 'Session ID', value: s.session_id, mono: true },
            { label: 'First seen', value: <Timestamp value={s.first_seen} /> },
            { label: 'Last seen', value: <Timestamp value={s.last_seen} /> },
            { label: 'Risk score', value: s.risk_score === null ? 'Unassessed' : String(s.risk_score) },
          ]}
        />
      </ReportSection>

      <ReportSection title="Risk explanation">
        {reasons.length === 0 ? (
          <p className="text-sm text-muted">No stored explanation.</p>
        ) : (
          <ul className="list-disc space-y-1 pl-5 text-[13px] text-fg-soft">
            {reasons.map((r, i) => (
              <li key={i}>{r}</li>
            ))}
          </ul>
        )}
        {data.risk && (
          <p className="mt-2 text-xs text-muted">
            Rule points {data.risk.rule_score ?? '—'} · ML points {isHttp ? 'not applicable' : data.risk.ml_points ?? '—'} · stored score{' '}
            {data.risk.risk_score ?? '—'} (experimental priority, capped at 100)
          </p>
        )}
      </ReportSection>

      {isHttp ? (
        <ReportSection title="Client and deception">
          <KeyValuePanel
            columns={3}
            items={[
              { label: 'User agent', value: data.device && isHttpDevice(data.device) ? data.device.user_agent : null, mono: true },
              { label: 'Max deception level', value: data.deception?.max_deception_level ?? null },
              { label: 'Decoy requests', value: data.deception?.decoy_accesses ?? null },
              { label: 'Unique decoys', value: data.deception?.unique_decoys ?? null },
              { label: 'Honeytoken triggers', value: data.deception?.honeytoken_triggers ?? null },
              { label: 'Total events', value: data.deception?.total_events ?? null },
            ]}
          />
        </ReportSection>
      ) : (
        <>
          <ReportSection title="Client and network context">
            <KeyValuePanel
              columns={3}
              items={[
                { label: 'Client', value: data.device && !isHttpDevice(data.device) ? [data.device.client_family, data.device.client_version].filter(Boolean).join(' · ') : null },
                { label: 'HASSH', value: data.device && !isHttpDevice(data.device) ? data.device.hassh : null, mono: true },
                { label: 'Fingerprint basis', value: data.device && !isHttpDevice(data.device) ? data.device.fingerprint_basis : null },
                { label: 'IP type', value: data.geolocation?.ip_type ?? null },
                { label: 'Estimated country', value: data.geolocation?.country ?? null },
                { label: 'ASN / organisation', value: data.geolocation ? organizationLabel(data.geolocation) : null },
              ]}
            />
          </ReportSection>
          <ReportSection title="Attack chain and model">
            <p className="text-[13px] text-fg-soft">{data.chain?.summary ?? 'No chain summary stored.'}</p>
            <div className="mt-3">
              <KeyValuePanel
                columns={3}
                items={[
                  { label: 'Observed duration', value: formatDuration(data.chain?.duration_seconds) },
                  { label: 'Session status', value: data.chain?.session_status ?? null },
                  { label: 'Stages', value: data.chain?.stages?.join(', ') ?? null },
                  { label: 'ML decision score', value: data.ml ? formatSigned(data.ml.decision_score) : null, mono: true },
                  { label: 'ML label', value: data.ml ? (data.ml.is_anomaly === 1 ? 'Anomaly' : 'Normal') : null },
                  { label: 'Model version', value: data.ml?.model_version ?? null, mono: true },
                ]}
              />
            </div>
          </ReportSection>
        </>
      )}

      <ReportSection title={`Timeline (${data.timeline.length} event${data.timeline.length === 1 ? '' : 's'})`}>
        <Timeline items={data.timeline} />
      </ReportSection>

      <ReportSection title="Limitations">
        <ul className="list-disc space-y-1 pl-5 text-xs leading-relaxed text-muted">
          <li>Data was recorded by laboratory honeypots from a controlled test client on an isolated Docker network.</li>
          <li>Risk scores are experimental priorities combining rules and ML; they are not probabilities of attack.</li>
          <li>Device fingerprints describe client software, and geolocation is estimated network geography. Neither identifies a person.</li>
          <li>ML results reflect the training data origin recorded in the model evaluation (currently synthetic).</li>
          <li>The investigation endpoint returns at most 1000 timeline rows.</li>
          <li>This report makes no personal attribution.</li>
        </ul>
      </ReportSection>
    </article>
  )
}

export default function Reports() {
  const [params, setParams] = useSearchParams()
  const selected = params.get('session') ?? ''
  const [limit, setLimit] = useState(10)
  const [offset, setOffset] = useState(0)
  const sessions = useSessions({ limit, offset }, { poll: false })
  const investigation = useInvestigation(selected || undefined)
  const [download, setDownload] = useState<{ state: 'idle' | 'busy' | 'done' | 'error'; message?: string }>({ state: 'idle' })

  const select = (id: string) => {
    const next = new URLSearchParams(params)
    next.set('session', id)
    setParams(next, { replace: true })
    setDownload({ state: 'idle' })
  }

  const downloadReport = async () => {
    if (!selected) return
    setDownload({ state: 'busy' })
    try {
      const blob = await endpoints.reportBlob(selected)
      downloadBlob(blob, reportFilename(selected))
      setDownload({ state: 'done', message: `Saved ${reportFilename(selected)}` })
    } catch (error) {
      setDownload({ state: 'error', message: error instanceof Error ? error.message : 'Download failed.' })
    }
  }

  return (
    <div>
      <div className="no-print">
        <PageHeader
          eyebrow="System"
          title="Reports"
          description="Summary reports for any date range (PDF or CSV), data exports (CSV or JSON) and single-session investigation reports. Every figure comes from stored CyberTrap records; report downloads are recorded in the administrator audit log."
          actions={
            selected ? (
              <>
                <button type="button" className="btn" onClick={() => window.print()} disabled={!investigation.data}>
                  <Printer size={15} aria-hidden="true" /> Print / save PDF
                </button>
                <button type="button" className="btn btn-primary" onClick={() => void downloadReport()} disabled={download.state === 'busy'}>
                  {download.state === 'busy' ? <LoaderCircle size={15} className="animate-spin" aria-hidden="true" /> : <Download size={15} aria-hidden="true" />}
                  Download JSON
                </button>
              </>
            ) : undefined
          }
        />
        {download.state === 'done' && (
          <p role="status" className="mb-4 rounded-lg border border-risk-low/40 bg-risk-low/10 px-3 py-2 text-xs text-risk-low">
            {download.message}
          </p>
        )}
        {download.state === 'error' && (
          <p role="alert" className="mb-4 rounded-lg border border-risk-critical/40 bg-risk-critical/10 px-3 py-2 text-xs text-risk-critical">
            {download.message}
          </p>
        )}
      </div>

      <SummaryReport />

      <ExportPanel />

      <div className="grid grid-cols-1 gap-4 md:gap-6 xl:grid-cols-[380px_minmax(0,1fr)]">
        <Panel className="no-print h-fit" title="Select a session" description="Most recently seen first.">
          <QueryView query={sessions}>
            {(page) => (
              <>
                <DataTable<Session>
                  caption="Sessions available for reporting"
                  rows={page.items}
                  rowKey={(s) => s.session_id}
                  selectedKey={selected || null}
                  onRowClick={(s) => select(s.session_id)}
                  dense
                  empty={<EmptyState compact icon={FileText} title="No sessions to report" />}
                  columns={[
                    {
                      key: 'session',
                      header: 'Session',
                      render: (s) => (
                        <div className="min-w-0">
                          <p className="mono max-w-[180px] truncate text-fg" title={s.session_id}>
                            {s.session_id}
                          </p>
                          <p className="text-[11px] text-faint">
                            {s.service} · {s.source_ip ?? '—'}
                          </p>
                        </div>
                      ),
                    },
                    { key: 'risk', header: 'Risk', render: (s) => <RiskBadge level={s.risk_level} /> },
                  ]}
                />
                {page.total > 0 && <Pagination total={page.total} limit={limit} offset={offset} onChange={setOffset} onLimitChange={(l) => { setLimit(l); setOffset(0) }} pageSizes={[10, 25, 50]} label="sessions" />}
              </>
            )}
          </QueryView>
        </Panel>

        <Panel className="print-card" title={<span className="no-print">Report preview</span>} description={<span className="no-print">Rendered from GET /api/sessions/:id. The JSON download comes from GET /api/reports/:id.</span>}>
          <div className="p-4 md:p-6">
            {!selected ? (
              <EmptyState icon={FileText} title="No session selected" message="Choose a session from the list to preview its investigation report." />
            ) : investigation.isPending ? (
              <LoadingSkeleton variant="block" height={480} />
            ) : investigation.isError ? (
              <ErrorState error={investigation.error} onRetry={() => void investigation.refetch()} title={investigation.error.message === 'Session not found' ? 'Session not found' : undefined} />
            ) : investigation.data ? (
              <ReportBody data={investigation.data} />
            ) : null}
          </div>
        </Panel>
      </div>
    </div>
  )
}
