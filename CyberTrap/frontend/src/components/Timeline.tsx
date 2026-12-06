import { useEffect, useMemo, useState } from 'react'
import { TriangleAlert, FileWarning, KeyRound, LogIn, LogOut, Plug, Terminal, Radar, Layers, Eye, Pause, Play, SkipBack, SkipForward, RotateCcw } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { isSshTimelineItem, type TimelineItem } from '../types/api'
import { detailsSummary, eventLabel, formatElapsed, parseTime } from '../utils/format'
import Timestamp from './Timestamp'

export const TIMELINE_LIMIT = 1000

/** Attack-chain stages that the rule engine treats as risky (shown in orange). */
const RISKY_STAGES = ['credential access', 'tool download', 'execution preparation', 'persistence', 'defense evasion', 'privilege escalation']

interface Visual {
  icon: LucideIcon
  color: string
}

function visualFor(eventType: string | null | undefined, stage?: string | null): Visual {
  const t = `${eventType ?? ''} ${stage ?? ''}`.toLowerCase()
  if (t.includes('honeytoken')) return { icon: KeyRound, color: '#E11D48' }
  if (t.includes('probe') || t.includes('admin.login')) return { icon: TriangleAlert, color: '#EA580C' }
  if (RISKY_STAGES.some((stage) => t.includes(stage))) return { icon: Terminal, color: '#EA580C' }
  if (t.includes('decoy')) return { icon: FileWarning, color: '#EA580C' }
  if (t.includes('deception.changed')) return { icon: Layers, color: '#818CF8' }
  if (t.includes('login.failed')) return { icon: TriangleAlert, color: '#D97706' }
  if (t.includes('login')) return { icon: LogIn, color: '#D97706' }
  if (t.includes('command') || t.includes('discovery') || t.includes('file')) return { icon: Terminal, color: '#38BDF8' }
  if (t.includes('closed') || t.includes('termination')) return { icon: LogOut, color: '#7D8FA9' }
  if (t.includes('connect') || t.includes('connection')) return { icon: Plug, color: '#22D3EE' }
  if (t.includes('portal')) return { icon: Eye, color: '#22D3EE' }
  return { icon: Radar, color: '#7D8FA9' }
}

export type TimelineCategory = 'connection' | 'login' | 'command' | 'request' | 'decoy' | 'honeytoken' | 'other'
export type TimelineSeverity = 'info' | 'medium' | 'high' | 'critical'

const SSH_DECOY_FILES = ['admin_passwords.txt', 'database_backup.sql', 'config.txt']

/** Category of one stored timeline event (display only; never changes data). */
export function timelineCategory(item: TimelineItem): TimelineCategory {
  const t = (item.event_type ?? '').toLowerCase()
  const command = isSshTimelineItem(item) ? item.command ?? '' : ''
  if (t.includes('honeytoken')) return 'honeytoken'
  if (t.includes('decoy') || (command && !command.trim().startsWith('ls') && SSH_DECOY_FILES.some((f) => command.includes(f)))) return 'decoy'
  if (t.includes('login') || t.includes('authent')) return 'login'
  if (command || t.includes('command')) return 'command'
  if (t.includes('connect') || t.includes('closed') || t.includes('client.')) return 'connection'
  if (t.startsWith('http')) return 'request'
  return 'other'
}

/** Severity of one stored timeline event for filtering. */
export function timelineSeverity(item: TimelineItem): TimelineSeverity {
  const category = timelineCategory(item)
  const t = `${item.event_type ?? ''} ${isSshTimelineItem(item) ? item.stage ?? '' : ''}`.toLowerCase()
  if (category === 'honeytoken') return 'critical'
  if (category === 'decoy' || RISKY_STAGES.some((stage) => t.includes(stage)) || t.includes('file_download')) return 'high'
  if (t.includes('probe') || t.includes('login') || t.includes('token.invalid')) return 'medium'
  return 'info'
}

const SEVERITY_RANK: Record<TimelineSeverity, number> = { info: 0, medium: 1, high: 2, critical: 3 }

export function filterTimeline(items: TimelineItem[], category: TimelineCategory | 'all', minSeverity: TimelineSeverity): TimelineItem[] {
  return items.filter(
    (item) =>
      (category === 'all' || timelineCategory(item) === category) &&
      SEVERITY_RANK[timelineSeverity(item)] >= SEVERITY_RANK[minSeverity],
  )
}

/** Next replay position: steps stay inside 0..length-1. */
export function replayStep(index: number, delta: number, length: number): number {
  if (length <= 0) return 0
  return Math.max(0, Math.min(length - 1, index + delta))
}

interface TimelineProps {
  items: TimelineItem[]
  emptyMessage?: string
  /** Show category/severity filters and replay controls. */
  interactive?: boolean
}

const CATEGORY_OPTIONS: { value: TimelineCategory | 'all'; label: string }[] = [
  { value: 'all', label: 'All event types' },
  { value: 'connection', label: 'Connections' },
  { value: 'login', label: 'Logins' },
  { value: 'command', label: 'Commands' },
  { value: 'request', label: 'HTTP requests' },
  { value: 'decoy', label: 'Decoy access' },
  { value: 'honeytoken', label: 'Honeytoken' },
]

/**
 * Ordered, read-only event timeline. Commands and details are displayed as literal
 * text: they are never executed, replayed or interpreted as HTML.
 */
export default function Timeline({ items: allItems, emptyMessage = 'No timeline events were stored for this session.', interactive = false }: TimelineProps) {
  const [category, setCategory] = useState<TimelineCategory | 'all'>('all')
  const [minSeverity, setMinSeverity] = useState<TimelineSeverity>('info')
  const [replay, setReplay] = useState<number | null>(null)
  const [playing, setPlaying] = useState(false)
  const filtered = useMemo(() => filterTimeline(allItems, category, minSeverity), [allItems, category, minSeverity])

  useEffect(() => {
    if (!playing) return undefined
    const timer = setTimeout(() => {
      setReplay((current) => {
        const next = replayStep(current ?? -1, 1, filtered.length)
        if (next >= filtered.length - 1) setPlaying(false)
        return next
      })
    }, 1200)
    return () => clearTimeout(timer)
  }, [playing, replay, filtered.length])

  useEffect(() => {
    setReplay(null)
    setPlaying(false)
  }, [category, minSeverity])

  if (allItems.length === 0) return <p className="px-1 py-6 text-center text-sm text-muted">{emptyMessage}</p>

  const items = replay === null ? filtered : filtered.slice(0, replay + 1)
  const firstTime = allItems.map((i) => i.event_time).find((t) => parseTime(t) !== null) ?? null
  const current = replay === null ? null : filtered[replay]

  return (
    <div>
      {interactive && (
        <div className="mb-4 flex flex-wrap items-center gap-2 rounded-lg border border-line-soft bg-surface/60 px-3 py-2.5">
          <label className="sr-only" htmlFor="timeline-category">Event type</label>
          <select id="timeline-category" className="input h-8 w-auto py-0 text-xs" value={category} onChange={(e) => setCategory(e.target.value as TimelineCategory | 'all')}>
            {CATEGORY_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
          <label className="sr-only" htmlFor="timeline-severity">Minimum severity</label>
          <select id="timeline-severity" className="input h-8 w-auto py-0 text-xs" value={minSeverity} onChange={(e) => setMinSeverity(e.target.value as TimelineSeverity)}>
            <option value="info">All severities</option>
            <option value="medium">Medium and above</option>
            <option value="high">High and above</option>
            <option value="critical">Critical only</option>
          </select>
          <span className="text-xs text-muted">{filtered.length} of {allItems.length} events</span>
          <span className="ml-auto flex items-center gap-1" role="group" aria-label="Replay recorded events">
            <button type="button" className="btn btn-sm btn-icon" title="Step backward" aria-label="Step backward" disabled={!filtered.length}
              onClick={() => { setPlaying(false); setReplay((r) => replayStep(r ?? filtered.length - 1, -1, filtered.length)) }}>
              <SkipBack size={14} aria-hidden="true" />
            </button>
            {playing ? (
              <button type="button" className="btn btn-sm btn-primary" onClick={() => setPlaying(false)}><Pause size={14} aria-hidden="true" /> Pause</button>
            ) : (
              <button type="button" className="btn btn-sm btn-primary" disabled={!filtered.length}
                onClick={() => { if (replay === null || replay >= filtered.length - 1) setReplay(0); setPlaying(true) }}>
                <Play size={14} aria-hidden="true" /> Play
              </button>
            )}
            <button type="button" className="btn btn-sm btn-icon" title="Step forward" aria-label="Step forward" disabled={!filtered.length}
              onClick={() => { setPlaying(false); setReplay((r) => replayStep(r ?? -1, 1, filtered.length)) }}>
              <SkipForward size={14} aria-hidden="true" />
            </button>
            <button type="button" className="btn btn-sm btn-icon" title="Show all events" aria-label="Show all events" disabled={replay === null}
              onClick={() => { setPlaying(false); setReplay(null) }}>
              <RotateCcw size={14} aria-hidden="true" />
            </button>
          </span>
          {current && (
            <p className="w-full text-xs text-fg-soft" role="status">
              Replay step {(replay ?? 0) + 1} of {filtered.length}: recorded <Timestamp value={current.event_time} /> · {eventLabel(current.event_type)}.
              Replay shows stored events in recorded order; nothing is simulated.
            </p>
          )}
        </div>
      )}
      {interactive && filtered.length === 0 && <p className="px-1 py-6 text-center text-sm text-muted">No stored events match these filters.</p>}

      {items.length >= TIMELINE_LIMIT && (
        <p role="status" className="mb-4 flex items-start gap-2 rounded-lg border border-risk-medium/40 bg-risk-medium/10 px-3 py-2 text-xs text-risk-medium">
          <TriangleAlert size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
          The investigation API returns at most the first {TIMELINE_LIMIT} timeline rows. Later events exist only in
          the paginated events list (Live Monitoring, filtered by this session ID). This timeline is not complete.
        </p>
      )}
      <ol className="relative space-y-3" aria-label="Session timeline">
        <span aria-hidden="true" className="absolute bottom-3 left-[15px] top-3 w-px bg-line" />
        {items.map((item, index) => {
          const ssh = isSshTimelineItem(item)
          const visual = visualFor(item.event_type, ssh ? item.stage : null)
          const Icon = visual.icon
          const key = ssh ? `ssh-${item.event_id ?? item.sequence_number ?? index}-${index}` : `http-${item.event_key}`
          const isCurrent = current !== null && item === current
          return (
            <li key={key} className={`relative flex gap-3 animate-fade-in ${isCurrent ? 'rounded-lg ring-2 ring-accent/60' : ''}`}>
              <span
                aria-hidden="true"
                className="relative z-[1] mt-1 grid h-8 w-8 shrink-0 place-items-center rounded-full border bg-card"
                style={{ color: visual.color, borderColor: `${visual.color}66` }}
              >
                <Icon size={15} />
              </span>
              <div className="min-w-0 flex-1 rounded-lg border border-line-soft bg-surface/50 px-3.5 py-2.5">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span className="font-mono text-[11px] text-faint">
                    #{ssh ? item.sequence_number ?? index + 1 : index + 1}
                  </span>
                  {ssh && item.stage && (
                    <span className="chip" style={{ color: visual.color, borderColor: `${visual.color}44` }}>
                      {item.stage}
                    </span>
                  )}
                  <span className="text-[13px] font-medium text-fg">{eventLabel(item.event_type)}</span>
                  <span className="ml-auto flex items-center gap-3 text-[11.5px] text-muted">
                    <span className="font-mono text-teal" title="Elapsed since the first observed event">
                      {formatElapsed(firstTime, item.event_time)}
                    </span>
                    <Timestamp value={item.event_time} />
                  </span>
                </div>
                <p className="mt-1 font-mono text-[11px] text-faint">{item.event_type ?? 'Unknown event type'}</p>
                {ssh ? (
                  <>
                    {item.description && <p className="mt-1.5 text-[13px] text-fg-soft">{item.description}</p>}
                    {item.username && (
                      <p className="mt-1.5 text-xs text-muted">
                        Username: <span className="mono text-fg-soft">{item.username}</span>
                      </p>
                    )}
                    {item.command && (
                      <pre className="code-block mt-2" aria-label="Recorded command (not executed)">
                        <span className="select-none text-teal">$ </span>
                        {item.command}
                      </pre>
                    )}
                  </>
                ) : (
                  <p className="mt-1.5 text-[12.5px] text-fg-soft">{detailsSummary(item.details)}</p>
                )}
              </div>
            </li>
          )
        })}
      </ol>
    </div>
  )
}
