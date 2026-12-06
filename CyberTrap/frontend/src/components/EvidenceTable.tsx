import type { ReactNode } from 'react'
import type { JsonObject } from '../types/api'
import { detailsSummary, humanizeKey, toDisplayText } from '../utils/format'
import RiskBadge from './RiskBadge'
import SessionLink from './SessionLink'
import Timestamp from './Timestamp'

const SESSION_KEYS = new Set(['session_id', 'session_a', 'session_b'])
const PREFERRED_ORDER = [
  'session_id',
  'session_a',
  'session_b',
  'service',
  'source_ip',
  'event_type',
  'event_time',
  'risk_level',
  'risk_score',
  'similarity_score',
  'similarity_level',
  'decision_score',
  'is_anomaly',
  'details',
  'last_seen',
  'first_seen',
]
const MAX_COLUMNS = 8

function isTimeKey(key: string) {
  return key.endsWith('_time') || key.endsWith('_at') || key.endsWith('_seen')
}

/** Renders a single evidence value safely as text (never HTML). */
export function renderEvidenceValue(key: string, value: unknown): ReactNode {
  if (value === null || value === undefined) return <span className="text-faint">—</span>
  if (SESSION_KEYS.has(key) && typeof value === 'string') return <SessionLink sessionId={value} />
  if (key === 'risk_level') return <RiskBadge level={value} />
  if (key === 'details') return <span className="text-xs">{detailsSummary(value)}</span>
  if (isTimeKey(key) && typeof value === 'string') return <Timestamp value={value} />
  if (key === 'is_anomaly') return value === 1 || value === true ? 'Anomaly' : 'Normal'
  if (typeof value === 'number') return <span className="font-mono">{Number.isInteger(value) ? value : value.toFixed(4)}</span>
  const text = toDisplayText(value)
  return <span className="break-words">{text.length > 160 ? `${text.slice(0, 160)}…` : text}</span>
}

/**
 * Typed-but-tolerant evidence display for chatbot answers. Supports unknown keys
 * by rendering them as plain text.
 */
export default function EvidenceTable({ evidence }: { evidence: JsonObject[] }) {
  const rows = evidence.filter((e): e is JsonObject => !!e && typeof e === 'object' && !Array.isArray(e))
  if (rows.length === 0) return null

  // A single statistics object (no session reference) reads better as a key/value grid.
  if (rows.length === 1 && !Object.keys(rows[0]).some((k) => SESSION_KEYS.has(k))) {
    return (
      <dl className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        {Object.entries(rows[0]).map(([key, value]) => (
          <div key={key} className="rounded-lg border border-line-soft bg-surface/60 px-3 py-2">
            <dt className="text-[10.5px] uppercase tracking-wider text-faint">{humanizeKey(key)}</dt>
            <dd className="mt-0.5 text-sm text-fg">{renderEvidenceValue(key, value)}</dd>
          </div>
        ))}
      </dl>
    )
  }

  const keys = new Set<string>()
  rows.forEach((row) => Object.keys(row).forEach((k) => keys.add(k)))
  const ordered = [
    ...PREFERRED_ORDER.filter((k) => keys.has(k)),
    ...[...keys].filter((k) => !PREFERRED_ORDER.includes(k)).sort(),
  ]
  const columns = ordered.slice(0, MAX_COLUMNS)
  const hidden = ordered.length - columns.length

  return (
    <div className="rounded-lg border border-line-soft">
      <div className="table-wrap">
        <table className="data-table [&_td]:py-2 [&_th]:py-2">
          <caption className="sr-only">Evidence records returned by the chatbot API</caption>
          <thead>
            <tr>
              {columns.map((key) => (
                <th key={key} scope="col">
                  {humanizeKey(key)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row, i) => (
              <tr key={i}>
                {columns.map((key) => (
                  <td key={key}>{renderEvidenceValue(key, row[key])}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {hidden > 0 && (
        <p className="border-t border-line-soft px-3 py-1.5 text-[11px] text-faint">
          {hidden} additional field{hidden === 1 ? '' : 's'} not shown. Open the session investigation for full details.
        </p>
      )}
    </div>
  )
}
