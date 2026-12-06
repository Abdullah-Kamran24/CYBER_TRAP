/** Formatting helpers. Missing values are shown as missing, never as zero. */

export const NOT_AVAILABLE = 'Not available'
export const NOT_APPLICABLE = 'Not applicable'
export const DASH = '—'

export type TimeZoneMode = 'utc' | 'local'

export function isMissing(value: unknown): value is null | undefined {
  return value === null || value === undefined || (typeof value === 'string' && value.trim() === '')
}

/** Parses an ISO timestamp; returns epoch ms or null. Naive timestamps are treated as UTC. */
export function parseTime(value: unknown): number | null {
  if (typeof value !== 'string' || !value.trim()) return null
  let text = value.trim()
  if (/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(text)) text = text.replace(' ', 'T') + 'Z'
  const ms = Date.parse(text)
  return Number.isNaN(ms) ? null : ms
}

const pad = (n: number, width = 2) => String(n).padStart(width, '0')

export function formatDateTime(value: unknown, mode: TimeZoneMode = 'local', fallback = NOT_AVAILABLE): string {
  const ms = parseTime(value)
  if (ms === null) return isMissing(value) ? fallback : String(value)
  const d = new Date(ms)
  if (mode === 'utc') {
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(
      d.getUTCMinutes(),
    )}:${pad(d.getUTCSeconds())} UTC`
  }
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(
    d.getMinutes(),
  )}:${pad(d.getSeconds())}`
}

export function formatTimeOnly(value: unknown, mode: TimeZoneMode = 'local'): string {
  const ms = parseTime(value)
  if (ms === null) return DASH
  const d = new Date(ms)
  return mode === 'utc'
    ? `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`
    : `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export function formatRelative(value: unknown, now: number = Date.now()): string {
  const ms = parseTime(value)
  if (ms === null) return DASH
  const diff = Math.round((now - ms) / 1000)
  const abs = Math.abs(diff)
  const suffix = diff >= 0 ? 'ago' : 'from now'
  if (abs < 5) return 'just now'
  if (abs < 60) return `${abs}s ${suffix}`
  if (abs < 3600) return `${Math.floor(abs / 60)}m ${suffix}`
  if (abs < 86400) return `${Math.floor(abs / 3600)}h ${suffix}`
  return `${Math.floor(abs / 86400)}d ${suffix}`
}

export function formatNumber(value: unknown, digits = 0, fallback = DASH): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback
  return value.toLocaleString('en-US', { maximumFractionDigits: digits, minimumFractionDigits: 0 })
}

/**
 * Percentages. Pass `fraction: true` for 0..1 values (model evaluation) so they
 * are multiplied by 100. Similarity values are already percentages.
 */
export function formatPercent(value: unknown, options: { fraction?: boolean; digits?: number } = {}): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return DASH
  const pct = options.fraction ? value * 100 : value
  return `${pct.toFixed(options.digits ?? 1)}%`
}

/** Signed decision score with an explicit sign (U+2212 for negatives). */
export function formatSigned(value: unknown, digits = 4): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return DASH
  const fixed = Math.abs(value).toFixed(digits)
  if (value > 0) return `+${fixed}`
  if (value < 0) return `−${fixed}`
  return fixed
}

export function formatDuration(seconds: unknown): string {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds < 0) return DASH
  if (seconds < 1) return `${(seconds * 1000).toFixed(0)} ms`
  if (seconds < 60) return `${seconds.toFixed(seconds < 10 ? 2 : 1)} s`
  const h = Math.floor(seconds / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  const s = Math.floor(seconds % 60)
  return h > 0 ? `${h}h ${pad(m)}m ${pad(s)}s` : `${m}m ${pad(s)}s`
}

/** Elapsed time of an event relative to the first observed event: +HH:MM:SS.mmm */
export function formatElapsed(start: unknown, value: unknown): string {
  const a = parseTime(start)
  const b = parseTime(value)
  if (a === null || b === null) return DASH
  const diff = Math.max(0, b - a)
  const h = Math.floor(diff / 3_600_000)
  const m = Math.floor((diff % 3_600_000) / 60_000)
  const s = Math.floor((diff % 60_000) / 1000)
  const msPart = Math.floor(diff % 1000)
  return `+${pad(h)}:${pad(m)}:${pad(s)}.${pad(msPart, 3)}`
}

export function truncateMiddle(value: string | null | undefined, max = 18): string {
  if (!value) return DASH
  if (value.length <= max) return value
  const keep = Math.max(4, Math.floor((max - 1) / 2))
  return `${value.slice(0, keep)}…${value.slice(-keep)}`
}

/** Plain-text representation of any API value. Never returns HTML. */
export function toDisplayText(value: unknown, fallback = DASH): string {
  if (isMissing(value)) return fallback
  if (typeof value === 'string') return value
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : fallback
  if (typeof value === 'boolean') return value ? 'true' : 'false'
  try {
    return JSON.stringify(value)
  } catch {
    return fallback
  }
}

/** Turns snake_case or dotted keys into readable labels. */
export function humanizeKey(key: string): string {
  return key
    .replace(/[_.]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/^./, (c) => c.toUpperCase())
}

/** Short label for event types such as cowrie.login.success → Login success. */
/** Readable names for event types whose last word alone would be ambiguous. */
const EVENT_NAMES: Record<string, string> = {
  'decoy.accessed': 'Decoy file accessed',
  'decoy.downloaded': 'Decoy file downloaded',
  'honeytoken.triggered': 'Honeytoken triggered',
  'http.login.failed': 'Portal login failed',
  'http.login.accepted': 'Portal login accepted',
  'http.portal.page': 'Portal page viewed',
  'http.portal.visited': 'Sign-in page visited',
  'http.probe.suspicious': 'Suspicious request',
  'http.token.invalid': 'Invalid API key presented',
  'http.token.missing': 'API request without key',
  'http.password_reset.viewed': 'Password reset page viewed',
  'http.session.connect': 'HTTP session started',
  'http.deception.changed': 'Deception level changed',
}

export function eventLabel(eventType: string | null | undefined): string {
  if (!eventType) return DASH
  if (EVENT_NAMES[eventType]) return EVENT_NAMES[eventType]
  const parts = eventType.split('.')
  const meaningful = parts.length > 1 ? parts.slice(1) : parts
  return humanizeKey(meaningful.join(' '))
}

/** Normalizes details that may be a decoded object, a JSON string or plain text. */
export function normalizeDetails(details: unknown): Record<string, unknown> | null {
  if (details && typeof details === 'object' && !Array.isArray(details)) return details as Record<string, unknown>
  if (typeof details === 'string' && details.trim().startsWith('{')) {
    try {
      const parsed: unknown = JSON.parse(details)
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed as Record<string, unknown>
    } catch {
      return { value: details }
    }
  }
  if (typeof details === 'string' && details.trim()) return { value: details }
  return null
}

export function detailsSummary(details: unknown): string {
  const obj = normalizeDetails(details)
  if (!obj) return DASH
  const entries = Object.entries(obj)
  if (entries.length === 0) return 'No details recorded'
  return entries.map(([k, v]) => `${humanizeKey(k)}: ${redactValue(k, v)}`).join(' · ')
}

const SENSITIVE_KEY = /pass(word|wd)?|secret|credential|token_value|api_key/i

/** Raw passwords or secrets are never displayed, even if a future log format records them. */
export function redactValue(key: string, value: unknown): string {
  if (SENSITIVE_KEY.test(key)) return '[redacted]'
  return toDisplayText(value)
}

/** Reasons may be a decoded array, a JSON string or a single text explanation. */
export function normalizeReasons(reasons: unknown): string[] {
  if (Array.isArray(reasons)) return reasons.map((r) => toDisplayText(r)).filter((r) => r !== DASH)
  if (typeof reasons === 'string') {
    const trimmed = reasons.trim()
    if (!trimmed) return []
    if (trimmed.startsWith('[')) {
      try {
        const parsed: unknown = JSON.parse(trimmed)
        if (Array.isArray(parsed)) return parsed.map((r) => toDisplayText(r))
      } catch {
        // fall through to plain text
      }
    }
    return [trimmed]
  }
  return []
}
