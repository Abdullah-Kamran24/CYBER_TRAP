export type StatusState = 'ok' | 'warn' | 'down' | 'loading' | 'neutral' | 'info'

const STYLES: Record<StatusState, string> = {
  ok: '#16A34A',
  warn: '#D97706',
  down: '#E11D48',
  loading: '#7D8FA9',
  neutral: '#7D8FA9',
  info: '#38BDF8',
}

export default function StatusBadge({ state, label, title }: { state: StatusState; label: string; title?: string }) {
  const color = STYLES[state]
  return (
    <span
      className="badge"
      role="status"
      title={title ?? label}
      style={{ color, backgroundColor: `${color}17`, borderColor: `${color}4D` }}
    >
      <span className="relative flex h-2 w-2" aria-hidden="true">
        {state === 'ok' && (
          <span className="absolute inline-flex h-full w-full animate-ping rounded-full opacity-40" style={{ backgroundColor: color }} />
        )}
        <span className="relative inline-flex h-2 w-2 rounded-full" style={{ backgroundColor: color }} />
      </span>
      {label}
    </span>
  )
}
