import { Bot, User, TriangleAlert, RotateCw } from 'lucide-react'
import type { JsonObject } from '../types/api'
import EvidenceTable from './EvidenceTable'
import SessionLink from './SessionLink'
import Timestamp from './Timestamp'

export interface ChatEntry {
  id: string
  role: 'user' | 'assistant' | 'error'
  text: string
  time: string
  evidence?: JsonObject[]
  sessionId?: string
  /** For user/error entries: the question that can be retried explicitly. */
  question?: string
}

interface ChatMessageProps {
  entry: ChatEntry
  onRetry?: (question: string) => void
  retryDisabled?: boolean
}

/** Chat bubble. Answer and evidence are rendered as plain text, exactly as returned. */
export default function ChatMessage({ entry, onRetry, retryDisabled }: ChatMessageProps) {
  if (entry.role === 'user') {
    return (
      <div className="flex justify-end gap-3">
        <div className="max-w-[85%] rounded-2xl rounded-tr-sm border border-accent/30 bg-accent/10 px-4 py-2.5">
          <p className="whitespace-pre-wrap break-words text-[13.5px] text-fg">{entry.text}</p>
          <p className="mt-1 text-right text-[10.5px] text-muted">
            {entry.sessionId && <>Session {entry.sessionId.slice(0, 12)} · </>}
            <Timestamp value={entry.time} />
          </p>
        </div>
        <span className="grid h-8 w-8 shrink-0 place-items-center rounded-full border border-line bg-raised text-fg-soft" aria-hidden="true">
          <User size={15} />
        </span>
      </div>
    )
  }

  if (entry.role === 'error') {
    return (
      <div className="flex gap-3" role="alert">
        <span className="grid h-8 w-8 shrink-0 place-items-center rounded-full border border-risk-critical/40 bg-risk-critical/10 text-risk-critical" aria-hidden="true">
          <TriangleAlert size={15} />
        </span>
        <div className="max-w-[85%] rounded-2xl rounded-tl-sm border border-risk-critical/30 bg-risk-critical/5 px-4 py-2.5">
          <p className="text-[13.5px] text-fg-soft">{entry.text}</p>
          {onRetry && entry.question && (
            <button type="button" className="btn btn-sm mt-2" onClick={() => onRetry(entry.question as string)} disabled={retryDisabled}>
              <RotateCw size={13} aria-hidden="true" /> Retry this question
            </button>
          )}
        </div>
      </div>
    )
  }

  return (
    <div className="flex gap-3">
      <span className="grid h-8 w-8 shrink-0 place-items-center rounded-full border border-accent2/40 bg-accent2/10 text-accent2" aria-hidden="true">
        <Bot size={15} />
      </span>
      <div className="min-w-0 max-w-[92%] flex-1 space-y-3 rounded-2xl rounded-tl-sm border border-line bg-surface/60 px-4 py-3">
        <p className="whitespace-pre-wrap break-words text-[13.5px] leading-relaxed text-fg">{entry.text}</p>
        {entry.evidence && entry.evidence.length > 0 && (
          <div>
            <p className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-faint">
              Evidence · {entry.evidence.length} record{entry.evidence.length === 1 ? '' : 's'}
            </p>
            <EvidenceTable evidence={entry.evidence} />
          </div>
        )}
        <div className="flex flex-wrap items-center gap-3 text-[10.5px] text-muted">
          <span>Database intent assistant</span>
          <Timestamp value={entry.time} />
          {entry.sessionId && (
            <span className="flex items-center gap-1">
              Investigation: <SessionLink sessionId={entry.sessionId} showIcon />
            </span>
          )}
        </div>
      </div>
    </div>
  )
}
