import type { LucideIcon } from 'lucide-react'
import { Link } from 'react-router-dom'
import { formatNumber } from '../utils/format'

interface MetricCardProps {
  label: string
  value: number | string | null | undefined
  icon: LucideIcon
  hint?: string
  accent?: string
  to?: string
  loading?: boolean
}

export default function MetricCard({ label, value, icon: Icon, hint, accent = '#38BDF8', to, loading }: MetricCardProps) {
  const display = typeof value === 'number' ? formatNumber(value) : value ?? '—'
  const body = (
    <>
      <div className="flex items-start justify-between gap-3">
        <p className="text-[12.5px] font-medium text-muted">{label}</p>
        <span
          className="grid h-8 w-8 shrink-0 place-items-center rounded-lg border"
          style={{ color: accent, borderColor: `${accent}40`, backgroundColor: `${accent}12` }}
          aria-hidden="true"
        >
          <Icon size={16} />
        </span>
      </div>
      {loading ? (
        <div className="skeleton mt-3 h-8 w-20" />
      ) : (
        <p className="mt-2 font-mono text-[28px] font-semibold leading-none tracking-tight text-fg tabular-nums">{display}</p>
      )}
      {hint && <p className="mt-2 text-xs text-faint">{hint}</p>}
    </>
  )
  if (to) {
    return (
      <Link to={to} className="card card-pad block transition-colors hover:border-accent/40 hover:bg-card-hover">
        {body}
      </Link>
    )
  }
  return <div className="card card-pad">{body}</div>
}
