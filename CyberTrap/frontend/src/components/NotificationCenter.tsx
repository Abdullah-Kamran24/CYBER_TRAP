import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Bell, BellOff, Check, CheckCheck, Trash2, Volume2, VolumeX, X } from 'lucide-react'
import { notificationLink, useNotifications } from '../hooks/useNotifications'
import { usePreferences } from '../hooks/usePreferences'
import type { NotificationItem } from '../types/api'
import { formatDateTime, formatTimeOnly } from '../utils/format'
import { riskColor } from '../utils/risk'

export const SEVERITY_COLOR: Record<string, string> = {
  critical: '#E11D48',
  high: '#EA580C',
  medium: '#D97706',
  low: '#38BDF8',
  info: '#7D8FA9',
}

function detailLine(note: NotificationItem): string {
  const d = note.details ?? {}
  const parts: string[] = []
  if (typeof d.filename === 'string') parts.push(`File: ${d.filename}`)
  if (typeof d.token_id === 'string') parts.push(`Token: ${d.token_id}`)
  if (typeof d.command === 'string') parts.push(`$ ${d.command}`)
  if (typeof d.username === 'string' && !d.command) parts.push(`User: ${d.username}`)
  if (typeof d.path === 'string' && !d.filename && !d.token_id) parts.push(`${typeof d.method === 'string' ? d.method + ' ' : ''}${d.path}`)
  if (note.kind === 'risk' && typeof d.explanation === 'string') parts.push(d.explanation)
  return parts.join(' · ')
}

/** "Risk 55 · High" (score and classification stored with the notification). */
export function riskSummary(note: NotificationItem): { text: string; level: string } | null {
  const d = note.details ?? {}
  const level = typeof d.risk_level === 'string' ? d.risk_level : null
  if (!level) return null
  const score = typeof d.risk_score === 'number' ? d.risk_score : null
  const previous = typeof d.previous_score === 'number' ? d.previous_score : null
  const change = note.kind === 'risk' && previous !== null ? `${previous} → ` : ''
  return { text: `${score !== null ? `${change}${score} · ` : ''}${level}`, level }
}

function RiskChip({ note }: { note: NotificationItem }) {
  const risk = riskSummary(note)
  if (!risk) return null
  const color = riskColor(risk.level)
  return (
    <span className="shrink-0 rounded px-1.5 font-mono text-[10.5px] font-semibold" style={{ color, backgroundColor: `${color}22` }}
      title={note.kind === 'risk' ? 'Risk score before → after and classification' : 'Session risk score and classification when stored'}>
      {risk.text}
    </span>
  )
}

function NotificationRow({ note, onOpen, onRead, timeZone }: { note: NotificationItem; onOpen: () => void; onRead: () => void; timeZone: 'utc' | 'local' }) {
  const color = SEVERITY_COLOR[note.severity] ?? SEVERITY_COLOR.info
  return (
    <div className={`flex w-full border-b border-line-soft transition-colors hover:bg-raised ${note.read ? 'opacity-70' : ''}`} data-testid="notification-row">
    <button
      type="button"
      onClick={onOpen}
      className="flex min-w-0 flex-1 gap-3 px-4 py-3 text-left"
      title="Open the related session or attacker investigation"
    >
      <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full" style={{ backgroundColor: color }} aria-hidden="true" />
      <span className="min-w-0 flex-1">
        <span className="flex items-center gap-2">
          <span className="truncate text-[13px] font-semibold text-fg">{note.title}</span>
          {!note.read && <span className="rounded bg-accent/15 px-1.5 text-[10px] font-semibold uppercase text-accent">new</span>}
          <span className="flex-1" />
          <RiskChip note={note} />
        </span>
        <span className="mt-0.5 block truncate font-mono text-[11.5px] text-fg-soft">
          {note.protocol ?? '—'} · {note.source_ip ?? 'unknown source'}
          {note.session_id ? ` · ${note.session_id.slice(0, 18)}` : ''}
        </span>
        {detailLine(note) && <span className="mt-0.5 line-clamp-2 block text-[11.5px] text-muted">{detailLine(note)}</span>}
        <span className="mt-0.5 block text-[11px] text-faint">
          {note.event_type} · {note.event_time ? formatDateTime(note.event_time, timeZone) : '—'}
        </span>
      </span>
    </button>
    {!note.read && (
      <button type="button" className="btn btn-ghost btn-icon m-2 shrink-0 self-start" onClick={onRead} title="Mark as read" data-testid="notification-mark-read">
        <Check size={14} aria-hidden="true" />
        <span className="sr-only">Mark as read</span>
      </button>
    )}
    </div>
  )
}

/** Bell with unread badge, notification history and live toasts. */
export default function NotificationCenter() {
  const { items, unread, toasts, error, markRead, markAllRead, clearAll, dismissToast } = useNotifications()
  const { preferences, update } = usePreferences()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const [confirmClear, setConfirmClear] = useState(false)
  const panel = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return undefined
    const onKey = (event: KeyboardEvent) => event.key === 'Escape' && setOpen(false)
    const onClick = (event: MouseEvent) => {
      if (panel.current && !panel.current.contains(event.target as Node)) setOpen(false)
    }
    window.addEventListener('keydown', onKey)
    window.addEventListener('mousedown', onClick)
    return () => {
      window.removeEventListener('keydown', onKey)
      window.removeEventListener('mousedown', onClick)
    }
  }, [open])

  const openNote = (note: NotificationItem) => {
    markRead(note.id)
    setOpen(false)
    navigate(notificationLink(note))
  }

  return (
    <>
      <div className="relative" ref={panel}>
        <button
          type="button"
          className="btn btn-ghost btn-icon relative"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          aria-haspopup="dialog"
          aria-label={unread ? `${unread} unread notifications` : 'Notifications'}
          data-testid="notification-bell"
        >
          <Bell size={17} aria-hidden="true" />
          {unread > 0 && (
            <span className="absolute -right-0.5 -top-0.5 grid h-4 min-w-4 place-items-center rounded-full bg-risk-critical px-1 font-mono text-[10px] font-semibold text-white" data-testid="notification-count">
              {unread > 99 ? '99+' : unread}
            </span>
          )}
        </button>
        {open && (
          <div
            role="dialog"
            aria-label="Notifications"
            className="absolute right-0 top-11 z-50 w-[380px] max-w-[92vw] overflow-hidden rounded-xl border border-line bg-card shadow-2xl"
          >
            <div className="flex items-center gap-1 border-b border-line px-4 py-2.5">
              <p className="flex-1 text-[13px] font-semibold text-fg">
                Notifications <span className="font-normal text-muted">({unread} unread)</span>
              </p>
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                onClick={() => update({ soundEnabled: !preferences.soundEnabled })}
                aria-pressed={preferences.soundEnabled}
                title={preferences.soundEnabled ? 'Mute sound alert' : 'Unmute sound alert'}
              >
                {preferences.soundEnabled ? <Volume2 size={15} aria-hidden="true" /> : <VolumeX size={15} aria-hidden="true" />}
                <span className="sr-only">{preferences.soundEnabled ? 'Mute' : 'Unmute'}</span>
              </button>
              <button type="button" className="btn btn-ghost btn-icon" onClick={markAllRead} title="Mark all as read" disabled={!unread}>
                <CheckCheck size={15} aria-hidden="true" />
                <span className="sr-only">Mark all as read</span>
              </button>
              <button type="button" className="btn btn-ghost btn-icon" onClick={() => setConfirmClear(true)} title="Clear history" disabled={!items.length}>
                <Trash2 size={15} aria-hidden="true" />
                <span className="sr-only">Clear notification history</span>
              </button>
            </div>
            {confirmClear && (
              <div className="border-b border-line bg-raised px-4 py-3 text-xs text-fg-soft">
                Clear the notification history? Security events stay stored and visible in Live Monitoring.
                <div className="mt-2 flex gap-2">
                  <button type="button" className="btn btn-sm btn-primary" onClick={() => void clearAll().finally(() => setConfirmClear(false))}>
                    Clear history
                  </button>
                  <button type="button" className="btn btn-sm" onClick={() => setConfirmClear(false)}>Cancel</button>
                </div>
              </div>
            )}
            {error && <p className="px-4 py-2 text-xs text-risk-critical">{error}</p>}
            <div className="max-h-[60vh] overflow-y-auto">
              {items.length === 0 ? (
                <p className="flex items-center gap-2 px-4 py-8 text-sm text-muted">
                  <BellOff size={16} aria-hidden="true" /> No notifications. New events appear here as they are stored.
                </p>
              ) : (
                items.map((note) => (
                  <NotificationRow key={note.id} note={note} timeZone={preferences.timeZone} onOpen={() => openNote(note)} onRead={() => markRead(note.id)} />
                ))
              )}
            </div>
          </div>
        )}
      </div>

      {/* Live toasts for newly stored events */}
      <div className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-[360px] max-w-[92vw] flex-col gap-2" aria-live="polite">
        {toasts.map(({ key, note }) => {
          const color = SEVERITY_COLOR[note.severity] ?? SEVERITY_COLOR.info
          return (
            <div key={key} className="pointer-events-auto overflow-hidden rounded-xl border border-line bg-card shadow-2xl" style={{ borderLeft: `4px solid ${color}` }} role="status">
              <div className="flex items-start gap-2 px-3.5 py-3">
                <button type="button" className="min-w-0 flex-1 text-left" onClick={() => { dismissToast(key); openNote(note) }}>
                  <p className="text-[11px] font-semibold uppercase tracking-wide" style={{ color }}>{note.title}</p>
                  <p className="mt-1 font-mono text-[12px] text-fg">Source: {note.source_ip ?? 'unknown'}</p>
                  <p className="font-mono text-[12px] text-fg-soft">Event: {note.event_type}</p>
                  {detailLine(note) && <p className="truncate font-mono text-[12px] text-fg-soft">{detailLine(note)}</p>}
                  {note.session_id && <p className="truncate font-mono text-[12px] text-muted">Session: {note.session_id}</p>}
                  {riskSummary(note) && <p className="font-mono text-[12px] text-fg-soft">Risk: {riskSummary(note)?.text}</p>}
                  {note.event_time && <p className="font-mono text-[11px] text-faint">{formatTimeOnly(note.event_time, preferences.timeZone)}</p>}
                </button>
                <button type="button" className="btn btn-ghost btn-icon" onClick={() => dismissToast(key)} aria-label="Dismiss">
                  <X size={14} aria-hidden="true" />
                </button>
              </div>
            </div>
          )
        })}
      </div>
    </>
  )
}
