import { Link } from 'react-router-dom'
import { ArrowRight, TrendingDown, TrendingUp } from 'lucide-react'
import EmptyState from './EmptyState'
import Timestamp from './Timestamp'
import type { RiskHistoryEntry } from '../types/api'
import { riskColor } from '../utils/risk'

/** "20 (Medium) → 50 (High)" with colours; "first assessment" when there is no previous score. */
export function ScoreChange({ entry }: { entry: Pick<RiskHistoryEntry, 'previous_score' | 'previous_level' | 'risk_score' | 'risk_level' | 'score_change'> }) {
  const hasPrevious = entry.previous_score !== null && entry.previous_score !== undefined
  const change = entry.score_change ?? null
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5 font-mono text-[12.5px]">
      {hasPrevious ? (
        <span style={{ color: riskColor(entry.previous_level) }}>
          {entry.previous_score} <span className="text-[11px]">({entry.previous_level ?? '—'})</span>
        </span>
      ) : (
        <span className="text-muted">first assessment</span>
      )}
      <ArrowRight size={12} className="text-faint" aria-label="to" />
      <span className="font-semibold" style={{ color: riskColor(entry.risk_level) }}>
        {entry.risk_score} <span className="text-[11px]">({entry.risk_level})</span>
      </span>
      {change !== null && change !== 0 && (
        <span className={`inline-flex items-center gap-0.5 text-[11px] ${change > 0 ? 'text-risk-high' : 'text-risk-low'}`}>
          {change > 0 ? <TrendingUp size={12} aria-hidden="true" /> : <TrendingDown size={12} aria-hidden="true" />}
          {change > 0 ? `+${change}` : change}
        </span>
      )}
    </span>
  )
}

/**
 * Before-and-after risk changes: previous score, new score, triggering rule and event,
 * session and the plain-language reason (all from the stored risk history).
 */
export default function RiskChangeList({ items, showSource = true, emptyMessage }: {
  items: RiskHistoryEntry[]
  showSource?: boolean
  emptyMessage?: string
}) {
  const detailed = items.filter((item) => item.explanation || item.previous_score !== undefined)
  if (detailed.length === 0) {
    return <EmptyState compact title="No risk changes recorded yet" message={emptyMessage ?? 'A row appears every time a new stored event changes a risk score.'} />
  }
  return (
    <ol className="divide-y divide-line-soft" aria-label="Risk changes, newest first">
      {detailed.map((item, index) => (
        <li key={item.id ?? `${item.assessed_at}-${index}`} className="px-4 py-3 md:px-5">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            {showSource && item.source_ip && (
              <Link className="font-mono text-[13px] font-semibold text-accent hover:underline" to={`/attackers/${encodeURIComponent(`ip:${item.source_ip}`)}`}>
                {item.source_ip}
              </Link>
            )}
            <ScoreChange entry={item} />
            <span className="ml-auto text-[11.5px] text-faint"><Timestamp value={item.assessed_at} /></span>
          </div>
          {(item.trigger_rule || item.trigger_event_type) && (
            <p className="mt-1 text-[12px] text-fg-soft">
              <span className="text-muted">Rule:</span> <span className="font-mono">{item.trigger_rule ?? '—'}</span>
              {item.trigger_reason ? ` — ${item.trigger_reason}` : ''}
              {item.trigger_event_type && <> · <span className="text-muted">Event:</span> <span className="font-mono">{item.trigger_event_type}</span></>}
              {item.trigger_session_id && (
                <> · <span className="text-muted">Session:</span>{' '}
                  <Link className="font-mono text-accent hover:underline" to={`/sessions/${encodeURIComponent(item.trigger_session_id)}`}>
                    {item.trigger_session_id.length > 20 ? `${item.trigger_session_id.slice(0, 20)}…` : item.trigger_session_id}
                  </Link>
                </>
              )}
            </p>
          )}
          {item.explanation && <p className="mt-0.5 text-[11.5px] leading-relaxed text-muted">{item.explanation}</p>}
        </li>
      ))}
    </ol>
  )
}
