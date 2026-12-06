import type { Risk } from '../types/api'
import { normalizeReasons } from '../utils/format'
import { capScore, classificationReason, riskColor, wasCapped } from '../utils/risk'
import RiskBadge from './RiskBadge'
import RiskEvidenceList from './RiskEvidenceList'

/**
 * Shows how the stored score was composed. It never recalculates the authoritative score.
 */
export default function RiskBreakdown({ risk, compact = false }: { risk: Risk; compact?: boolean }) {
  const reasons = normalizeReasons(risk.reasons)
  const score = capScore(risk.risk_score)
  const rule = typeof risk.rule_score === 'number' ? risk.rule_score : null
  const ml = typeof risk.ml_points === 'number' ? risk.ml_points : null
  const capped = wasCapped(rule, ml)
  const color = riskColor(risk.risk_level)
  const isHttp = String(risk.service).toUpperCase() === 'HTTP'

  return (
    <div className="space-y-4">
      {!compact && (
        <div className="flex flex-wrap items-center gap-3">
          <RiskBadge level={risk.risk_level} size="md" />
          <span className="font-mono text-2xl font-semibold text-fg">{score === null ? '—' : score}</span>
          <span className="text-xs text-muted">/ 100 explainable priority score (0–20 Low · 21–40 Medium · 41–70 High · 71–100 Critical)</span>
        </div>
      )}
      {!compact && classificationReason(risk.risk_score, risk.risk_level) && (
        <p className="text-[12.5px] text-fg-soft" data-testid="classification-reason">{classificationReason(risk.risk_score, risk.risk_level)}</p>
      )}

      <div>
        <div className="mb-1.5 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
          <span>
            Rule points: <span className="font-mono text-fg-soft">{rule ?? 'Not available'}</span>
          </span>
          <span>
            ML points:{' '}
            <span className="font-mono text-fg-soft">{isHttp ? 'Not applicable (HTTP)' : ml ?? 'Not available'}</span>
          </span>
          <span>
            Stored score: <span className="font-mono text-fg-soft">{risk.risk_score ?? 'Unassessed'}</span>
          </span>
        </div>
        <div className="relative h-2.5 overflow-hidden rounded-full bg-surface" aria-hidden="true">
          {score !== null && <div className="h-full rounded-full" style={{ width: `${score}%`, backgroundColor: color }} />}
          {[21, 41, 71].map((mark) => (
            <span key={mark} className="absolute top-0 h-full w-px bg-fg/15" style={{ left: `${mark}%` }} />
          ))}
        </div>
        <div className="mt-1 flex justify-between font-mono text-[10px] text-faint" aria-hidden="true">
          <span>0</span>
          <span>21</span>
          <span>41</span>
          <span>71</span>
          <span>100</span>
        </div>
        {capped && (
          <p className="mt-2 text-xs text-risk-medium">
            Rule and ML points add up to {(rule ?? 0) + (ml ?? 0)}, which exceeds 100. The backend caps the stored
            score at 100.
          </p>
        )}
      </div>

      <div>
        <p className="mb-2 text-[11.5px] font-medium uppercase tracking-wider text-faint">Rule explanations</p>
        {reasons.length === 0 ? (
          <p className="text-sm text-muted">No explanation stored.</p>
        ) : (
          <ul className="space-y-1.5">
            {reasons.map((reason, i) => (
              <li key={`${reason}-${i}`} className="flex items-start gap-2 text-[13px] text-fg-soft">
                <span aria-hidden="true" className="mt-[7px] h-1.5 w-1.5 shrink-0 rounded-full" style={{ backgroundColor: color }} />
                <span className="break-words">{reason}</span>
              </li>
            ))}
          </ul>
        )}
        {risk.evidence !== undefined && (
          <div className="mt-4">
            <p className="mb-2 text-[11.5px] font-medium uppercase tracking-wider text-faint">Evidence supporting the decision</p>
            <RiskEvidenceList evidence={risk.evidence} compact={compact} />
          </div>
        )}
        <p className="mt-3 text-[11.5px] leading-relaxed text-faint">
          Reasons are rule explanations; the ML line, when present, comes from the Isolation Forest trained on synthetic data. {isHttp ? 'HTTP sessions use the deception scoring rules; ML is not applied.' : 'SSH sessions combine rule points with ML points when a model result exists.'} The score
          is an experimental investigation priority, not a probability of attack.
        </p>
      </div>
    </div>
  )
}
