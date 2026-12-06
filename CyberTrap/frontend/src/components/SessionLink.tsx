import { Link } from 'react-router-dom'
import { ArrowUpRight } from 'lucide-react'
import { truncateMiddle } from '../utils/format'

interface SessionLinkProps {
  sessionId: string | null | undefined
  label?: string
  truncate?: number
  showIcon?: boolean
}

/** Link to the shared session investigation page. IDs are URL-encoded. */
export default function SessionLink({ sessionId, label, truncate = 22, showIcon = false }: SessionLinkProps) {
  if (!sessionId) return <span className="text-faint">—</span>
  return (
    <Link
      to={`/sessions/${encodeURIComponent(sessionId)}`}
      className="inline-flex max-w-full items-center gap-1 font-mono text-[12.5px] text-accent hover:text-accent-strong hover:underline"
      title={sessionId}
      onClick={(event) => event.stopPropagation()}
    >
      <span className="truncate">{label ?? truncateMiddle(sessionId, truncate)}</span>
      {showIcon && <ArrowUpRight size={13} aria-hidden="true" className="shrink-0" />}
      <span className="sr-only">Open investigation for session {sessionId}</span>
    </Link>
  )
}
