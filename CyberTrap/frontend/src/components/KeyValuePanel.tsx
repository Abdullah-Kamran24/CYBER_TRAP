import type { ReactNode } from 'react'
import CopyButton from './CopyButton'
import { toDisplayText } from '../utils/format'

export interface KeyValueItem {
  label: string
  value: ReactNode
  /** Raw text used for the copy button and monospace rendering. */
  copy?: string | null
  mono?: boolean
  hint?: string
}

/** Definition list of labelled values. null/undefined become "Not available". */
export default function KeyValuePanel({ items, columns = 2 }: { items: KeyValueItem[]; columns?: 1 | 2 | 3 }) {
  const grid = columns === 1 ? 'grid-cols-1' : columns === 3 ? 'sm:grid-cols-2 lg:grid-cols-3' : 'sm:grid-cols-2'
  return (
    <dl className={`grid grid-cols-1 gap-x-6 gap-y-4 ${grid}`}>
      {items.map((item) => {
        const missing = item.value === null || item.value === undefined || item.value === ''
        return (
          <div key={item.label} className="min-w-0">
            <dt className="text-[11.5px] font-medium uppercase tracking-wider text-faint">{item.label}</dt>
            <dd className="mt-1 flex min-w-0 items-start gap-1.5 text-[13.5px] text-fg-soft">
              <span className={`min-w-0 break-words ${item.mono ? 'mono break-all' : ''} ${missing ? 'text-faint' : ''}`}>
                {missing ? 'Not available' : typeof item.value === 'object' ? item.value : toDisplayText(item.value)}
              </span>
              {item.copy && <CopyButton value={item.copy} label={`Copy ${item.label}`} compact />}
            </dd>
            {item.hint && <p className="mt-1 text-[11.5px] text-faint">{item.hint}</p>}
          </div>
        )
      })}
    </dl>
  )
}
