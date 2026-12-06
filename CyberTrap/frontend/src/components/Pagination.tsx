import { ChevronLeft, ChevronRight } from 'lucide-react'
import { formatNumber } from '../utils/format'

interface PaginationProps {
  total: number
  limit: number
  offset: number
  onChange: (offset: number) => void
  onLimitChange?: (limit: number) => void
  pageSizes?: number[]
  label?: string
}

/** Server-side pagination controls (offset/limit as supported by the API). */
export default function Pagination({
  total,
  limit,
  offset,
  onChange,
  onLimitChange,
  pageSizes = [25, 50, 100],
  label = 'records',
}: PaginationProps) {
  const page = Math.floor(offset / limit) + 1
  const pages = Math.max(1, Math.ceil(total / limit))
  const from = total === 0 ? 0 : offset + 1
  const to = Math.min(total, offset + limit)
  return (
    <nav className="flex flex-wrap items-center justify-between gap-3 border-t border-line-soft px-4 py-3 text-xs text-muted" aria-label={`Pagination for ${label}`}>
      <p aria-live="polite">
        Showing <span className="font-mono text-fg-soft">{formatNumber(from)}</span>–
        <span className="font-mono text-fg-soft">{formatNumber(to)}</span> of{' '}
        <span className="font-mono text-fg-soft">{formatNumber(total)}</span> {label}
      </p>
      <div className="flex items-center gap-2">
        {onLimitChange && (
          <label className="flex items-center gap-2">
            <span>Rows</span>
            <select
              className="select h-8 w-[72px] px-2 text-xs"
              value={limit}
              onChange={(e) => onLimitChange(Number(e.target.value))}
            >
              {pageSizes.map((size) => (
                <option key={size} value={size}>
                  {size}
                </option>
              ))}
            </select>
          </label>
        )}
        <button
          type="button"
          className="btn btn-sm btn-icon w-8"
          onClick={() => onChange(Math.max(0, offset - limit))}
          disabled={offset === 0}
          aria-label="Previous page"
        >
          <ChevronLeft size={15} aria-hidden="true" />
        </button>
        <span className="font-mono text-fg-soft">
          {page} / {pages}
        </span>
        <button
          type="button"
          className="btn btn-sm btn-icon w-8"
          onClick={() => onChange(offset + limit)}
          disabled={offset + limit >= total}
          aria-label="Next page"
        >
          <ChevronRight size={15} aria-hidden="true" />
        </button>
      </div>
    </nav>
  )
}
