interface RiskGaugeProps {
  /** 0..100, or null when there is nothing to measure. */
  value: number | null
  label: string
  caption: string
  color?: string
}

/**
 * Semicircular gauge. The value must come from real API data; the caller supplies
 * the label explaining exactly what it measures.
 */
export default function RiskGauge({ value, label, caption, color = '#EA580C' }: RiskGaugeProps) {
  const pct = value === null ? 0 : Math.max(0, Math.min(100, value))
  const r = 80
  const cx = 100
  const cy = 96
  const arc = (from: number, to: number) => {
    const a0 = Math.PI * (1 - from / 100)
    const a1 = Math.PI * (1 - to / 100)
    const x0 = cx + r * Math.cos(a0)
    const y0 = cy - r * Math.sin(a0)
    const x1 = cx + r * Math.cos(a1)
    const y1 = cy - r * Math.sin(a1)
    const large = to - from > 50 ? 1 : 0
    return `M ${x0} ${y0} A ${r} ${r} 0 ${large} 1 ${x1} ${y1}`
  }
  const angle = Math.PI * (1 - pct / 100)
  const nx = cx + (r - 18) * Math.cos(angle)
  const ny = cy - (r - 18) * Math.sin(angle)
  return (
    <figure className="flex flex-col items-center" aria-label={`${label}: ${value === null ? 'not available' : `${pct.toFixed(0)} percent`}`}>
      <svg viewBox="0 0 200 106" className="w-full max-w-[260px] text-fg" role="img" aria-hidden="true">
        <path d={arc(0, 100)} stroke="#E5EAF2" strokeWidth="14" fill="none" strokeLinecap="round" />
        <path d={arc(0, 29.5)} stroke="#16A34A" strokeOpacity="0.35" strokeWidth="4" fill="none" transform="translate(0 0)" />
        <path d={arc(30, 59.5)} stroke="#D97706" strokeOpacity="0.35" strokeWidth="4" fill="none" />
        <path d={arc(60, 79.5)} stroke="#EA580C" strokeOpacity="0.35" strokeWidth="4" fill="none" />
        <path d={arc(80, 100)} stroke="#E11D48" strokeOpacity="0.35" strokeWidth="4" fill="none" />
        {value !== null && pct > 0 && (
          <path d={arc(0, Math.max(0.5, pct))} stroke={color} strokeWidth="14" fill="none" strokeLinecap="round" />
        )}
        {value !== null && (
          <>
            <line x1={cx} y1={cy} x2={nx} y2={ny} stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" />
            <circle cx={cx} cy={cy} r="5" fill="currentColor" />
          </>
        )}
      </svg>
      <div className="mt-1 text-center">
        <p className="font-mono text-3xl font-semibold text-fg">
          {value === null ? '—' : pct.toFixed(0)}
          {value !== null && <span className="text-base text-muted">%</span>}
        </p>
        <p className="text-xs font-medium text-fg-soft">{label}</p>
      </div>
      <figcaption className="mt-1 max-w-[240px] text-center text-[11px] leading-relaxed text-faint">{caption}</figcaption>
    </figure>
  )
}
