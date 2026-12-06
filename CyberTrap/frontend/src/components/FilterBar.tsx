import type { ReactNode } from 'react'
import { FilterX } from 'lucide-react'

interface FilterBarProps {
  children: ReactNode
  onReset?: () => void
  canReset?: boolean
  note?: ReactNode
}

export default function FilterBar({ children, onReset, canReset, note }: FilterBarProps) {
  return (
    <div className="flex flex-col gap-3 border-b border-line-soft px-4 py-3 md:px-5">
      <div className="flex flex-wrap items-end gap-3">
        {children}
        {onReset && (
          <button type="button" className="btn btn-ghost btn-sm" onClick={onReset} disabled={!canReset}>
            <FilterX size={14} aria-hidden="true" /> Clear filters
          </button>
        )}
      </div>
      {note && <p className="text-xs text-faint">{note}</p>}
    </div>
  )
}

export function FilterField({ label, htmlFor, children, width = 'w-44' }: { label: string; htmlFor: string; children: ReactNode; width?: string }) {
  return (
    <div className={width}>
      <label className="label" htmlFor={htmlFor}>
        {label}
      </label>
      {children}
    </div>
  )
}
