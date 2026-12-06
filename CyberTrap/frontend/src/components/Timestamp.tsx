import { usePreferences } from '../hooks/usePreferences'
import { formatDateTime, formatRelative, parseTime } from '../utils/format'

/** Timestamp rendered in the user's preferred zone (UTC or local), with the raw value in the tooltip. */
export default function Timestamp({ value, relative = false, className = '' }: { value: unknown; relative?: boolean; className?: string }) {
  const { preferences } = usePreferences()
  const ms = parseTime(value)
  if (ms === null) return <span className="text-faint">Not available</span>
  const absolute = formatDateTime(value, preferences.timeZone)
  return (
    <time dateTime={new Date(ms).toISOString()} title={typeof value === 'string' ? value : absolute} className={`whitespace-nowrap ${className}`}>
      {relative ? formatRelative(value) : absolute}
    </time>
  )
}
