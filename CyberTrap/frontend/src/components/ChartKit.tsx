import type { ReactNode } from 'react'

/** Shared Recharts styling so every chart reads as one system. */
// Mid tones that read on the dark SOC theme and on the optional light theme.
export const AXIS_TICK = { fill: '#7D8FA9', fontSize: 11 }
export const GRID_STROKE = 'rgba(125, 143, 169, 0.22)'
export const SERVICE_COLORS: Record<string, string> = { SSH: '#38BDF8', HTTP: '#818CF8' }
export const SERIES_COLORS = ['#38BDF8', '#818CF8', '#22D3EE', '#D97706', '#EA580C', '#E11D48']

interface TooltipEntry {
  name?: string | number
  value?: number | string | Array<number | string>
  color?: string
  payload?: Record<string, unknown>
}

interface ChartTooltipProps {
  active?: boolean
  payload?: TooltipEntry[]
  label?: string | number
  unit?: string
  labelFormatter?: (label: string | number | undefined) => string
}

export function ChartTooltip({ active, payload, label, unit = '', labelFormatter }: ChartTooltipProps) {
  if (!active || !payload || payload.length === 0) return null
  const title = labelFormatter ? labelFormatter(label) : label ?? payload[0]?.name
  return (
    <div className="rounded-lg border border-line bg-card/95 px-3 py-2 text-xs shadow-xl">
      {title !== undefined && title !== '' && <p className="mb-1 font-semibold text-fg">{String(title)}</p>}
      {payload.map((entry, i) => (
        <p key={i} className="flex items-center gap-2 text-fg-soft">
          <span className="h-2 w-2 rounded-full" style={{ backgroundColor: entry.color ?? (entry.payload?.fill as string) ?? '#38BDF8' }} />
          <span>{entry.name}</span>
          <span className="ml-auto font-mono text-fg">
            {Array.isArray(entry.value) ? entry.value.join(' – ') : entry.value}
            {unit}
          </span>
        </p>
      ))}
    </div>
  )
}

/** Screen-reader summary for a chart, listing every plotted value. */
export function ChartSummary({ title, items }: { title: string; items: { label: string; value: ReactNode }[] }) {
  return (
    <div className="sr-only">
      <p>{title}</p>
      <ul>
        {items.map((item) => (
          <li key={item.label}>
            {item.label}: {item.value}
          </li>
        ))}
      </ul>
    </div>
  )
}
