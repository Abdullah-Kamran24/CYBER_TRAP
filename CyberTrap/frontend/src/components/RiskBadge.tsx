import { riskColor, riskKey, riskLabel } from '../utils/risk'

interface RiskBadgeProps {
  level: unknown
  score?: number | null
  showScore?: boolean
  size?: 'sm' | 'md'
}

/** Risk level badge. Colour is always paired with a text label. */
export default function RiskBadge({ level, score, showScore = false, size = 'sm' }: RiskBadgeProps) {
  const key = riskKey(level)
  const color = riskColor(level)
  const label = riskLabel(level)
  const hasScore = typeof score === 'number' && Number.isFinite(score)
  return (
    <span
      className={`badge ${size === 'md' ? 'h-7 px-3 text-[12.5px]' : ''}`}
      style={{ color, backgroundColor: `${color}1A`, borderColor: `${color}55` }}
      data-risk={key}
      title={key === 'unassessed' ? 'No risk assessment stored for this session' : `Risk level ${label}`}
    >
      <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: color }} />
      {label}
      {showScore && hasScore && <span className="font-mono opacity-80">{score}</span>}
    </span>
  )
}
