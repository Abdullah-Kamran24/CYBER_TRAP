import { BrainCircuit } from 'lucide-react'
import Panel from '../Panel'
import QueryView from '../QueryView'
import StatusBadge from '../StatusBadge'
import Timestamp from '../Timestamp'
import { useMlStatus } from '../../hooks/useApi'
import { formatNumber } from '../../utils/format'

/** Model status from /api/ml/status: what is loaded, what was scored, and the limitations. */
export default function ModelStatusPanel() {
  const status = useMlStatus()
  return (
    <Panel
      title={
        <span className="flex items-center gap-2">
          <BrainCircuit size={15} aria-hidden="true" className="text-accent2" /> Model status
        </span>
      }
      description="Model file, version, latest predictions and limitations. Rule engine and ML detector stay separate."
    >
      <QueryView query={status} compact>
        {(s) => (
          <div className="grid grid-cols-1 gap-5 p-4 md:p-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
            <dl className="grid grid-cols-2 gap-3">
              {[
                ['Status', <StatusBadge key="s" state={s.status === 'ready' ? 'ok' : s.model_file.exists ? 'warn' : 'down'} label={s.status} />],
                ['Model', s.model_name],
                ['Version', <span key="v" className="font-mono">{s.model_version ?? '—'}</span>],
                ['Training data', s.training_origin ? `${s.training_origin} sessions` : '—'],
                ['Sessions scored', formatNumber(s.results.scored_sessions)],
                ['Anomalies', formatNumber(s.results.anomalies)],
                ['Latest prediction', s.results.latest_prediction ? <Timestamp key="t" value={s.results.latest_prediction} /> : '—'],
                ['Not scored (SSH)', formatNumber(s.results.unscored_sessions)],
              ].map(([label, value]) => (
                <div key={label as string} className="soft-panel px-3 py-2">
                  <dt className="text-xs text-muted">{label}</dt>
                  <dd className="mt-0.5 text-[13px] font-medium text-fg">{value}</dd>
                </div>
              ))}
            </dl>
            <div>
              <p className="mb-2 text-xs font-semibold text-muted">Limitations</p>
              <ul className="list-disc space-y-1 pl-5 text-[13px] text-fg-soft">
                {s.limitations.map((l) => (
                  <li key={l}>{l}</li>
                ))}
              </ul>
              {s.disclaimer && <p className="mt-3 rounded-lg bg-soft-orange px-3 py-2 text-xs text-fg-soft">{s.disclaimer}</p>}
            </div>
          </div>
        )}
      </QueryView>
    </Panel>
  )
}
