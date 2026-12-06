import { Activity } from 'lucide-react'
import Panel from '../Panel'
import StatusBadge, { type StatusState } from '../StatusBadge'
import Timestamp from '../Timestamp'
import RiskChangeList from '../RiskChangeList'
import { useLabStatus, useRiskChanges } from '../../hooks/useApi'
import type { LivePipelineStatus } from '../../types/api'

/** Plain-language state of ./scripts/live_pipeline.sh, read from logs/live_pipeline.status. */
export function pipelineState(live: LivePipelineStatus | null | undefined): { state: StatusState; label: string; help: string } {
  if (!live) return { state: 'down', label: 'Not started', help: 'Start it on Laptop 1: ./scripts/live_pipeline.sh start' }
  if (live.state === 'stopped') return { state: 'down', label: 'Stopped', help: 'Start it on Laptop 1: ./scripts/live_pipeline.sh start' }
  if (live.stale) return { state: 'warn', label: 'Not responding', help: 'No status update for a while. Check: ./scripts/live_pipeline.sh status' }
  if (live.state === 'failed') return { state: 'down', label: 'Last run failed', help: live.last_error ? `Error: ${live.last_error}` : 'See logs/live_pipeline.last' }
  if (live.state === 'running') return { state: 'ok', label: 'Analysing new events', help: 'New honeypot activity is being stored and scored.' }
  return { state: 'ok', label: 'Running (waiting for new events)', help: `Checks the honeypot logs every ${live.interval_seconds ?? 5} s.` }
}

export default function PipelineRiskPanel() {
  const lab = useLabStatus()
  const changes = useRiskChanges(8)
  const live = lab.data?.live_pipeline
  const state = pipelineState(live)
  return (
    <div className="mt-5 grid grid-cols-1 gap-4 md:gap-6 xl:grid-cols-5">
      <Panel
        className="xl:col-span-2"
        title={<span className="flex items-center gap-2"><Activity size={15} aria-hidden="true" /> Event pipeline</span>}
        description="Collects Cowrie, HTTP portal and gateway logs, stores them in SQLite and recalculates risk."
        actions={<StatusBadge state={lab.isLoading ? 'loading' : state.state} label={lab.isLoading ? 'Checking' : state.label} />}
      >
        <dl className="grid grid-cols-2 gap-x-4 gap-y-2 px-4 py-3 text-[12.5px] md:px-5">
          <dt className="text-muted">Last analysis</dt>
          <dd className="font-mono text-fg-soft">{live?.last_run_at ? <Timestamp value={live.last_run_at} relative /> : '—'}</dd>
          <dt className="text-muted">Last check</dt>
          <dd className="font-mono text-fg-soft">{live?.checked_at ? <Timestamp value={live.checked_at} relative /> : '—'}</dd>
          <dt className="text-muted">Runs / failures</dt>
          <dd className="font-mono text-fg-soft">{live?.runs ?? '—'} / {live?.failures ?? '—'}</dd>
          <dt className="text-muted">Waiting for gateway IP</dt>
          <dd className="font-mono text-fg-soft" title="Sessions from the ingress gateway whose real client IP is not matched yet">
            {lab.data?.pending_attribution ?? '—'}
          </dd>
        </dl>
        <p className="border-t border-line-soft px-4 py-2.5 text-[11.5px] leading-relaxed text-muted md:px-5">{state.help}</p>
      </Panel>
      <Panel
        className="xl:col-span-3"
        title="Risk updates"
        description="Every score change caused by a stored event: previous score → new score, rule, event and session."
      >
        <RiskChangeList items={changes.data?.items ?? []} />
      </Panel>
    </div>
  )
}
