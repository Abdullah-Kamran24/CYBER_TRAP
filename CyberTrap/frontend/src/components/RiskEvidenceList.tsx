import { ListChecks } from 'lucide-react'
import { normalizeEvidence } from '../utils/risk'

/**
 * Evidence supporting a risk decision: every rule that fired, its points, and
 * the stored events that triggered it. Rendered as plain text only.
 */
export default function RiskEvidenceList({ evidence, compact = false }: { evidence: unknown; compact?: boolean }) {
  const items = normalizeEvidence(evidence)
  if (items.length === 0) {
    return <p className="text-sm text-muted">No per-rule evidence stored. Re-run ./run_pipeline.sh to generate it.</p>
  }
  return (
    <ol className="space-y-2.5" aria-label="Evidence supporting the risk decision">
      {items.map((item) => (
        <li key={item.rule} className="rounded-lg border border-line-soft bg-surface/50 px-3 py-2.5">
          <div className="flex items-start gap-2">
            <ListChecks size={15} className="mt-0.5 shrink-0 text-accent" aria-hidden="true" />
            <p className="min-w-0 flex-1 text-[13px] font-medium text-fg">{item.title}</p>
            <span className="shrink-0 rounded-md bg-accent/10 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-accent">
              +{item.points}
            </span>
          </div>
          {item.evidence.length > 0 && (
            <ul className={`mt-1.5 space-y-0.5 pl-6 ${compact ? 'max-h-28 overflow-auto' : ''}`}>
              {item.evidence.map((line, index) => (
                <li key={`${item.rule}-${index}`} className="break-words font-mono text-[11.5px] text-fg-soft">
                  {line}
                </li>
              ))}
            </ul>
          )}
        </li>
      ))}
    </ol>
  )
}
