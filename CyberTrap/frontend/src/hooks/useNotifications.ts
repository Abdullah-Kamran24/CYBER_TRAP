import { createContext, createElement, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { endpoints } from '../api/endpoints'
import { useLiveEvents } from './useLiveEvents'
import { usePreferences } from './usePreferences'
import type { NotificationItem } from '../types/api'

/**
 * Administrator notifications.
 *
 * Every notification comes from the backend, which creates it only after the
 * event is stored in SQLite (one notification per stored event or alert).
 * New ones arrive over the shared live stream; the list is also re-read every
 * 30 seconds and after a reconnect, so nothing is missed if the stream drops.
 * Notifications are de-duplicated by their database id.
 *
 * "Clear" hides the notification history on the server; it never deletes
 * security events. Sound is off by default (Settings or the bell menu).
 */

export const MAX_NOTIFICATIONS = 200
const FALLBACK_POLL_MS = 30_000
const TOAST_MS = 6_000

export interface Toast {
  key: string
  note: NotificationItem
}

interface NotificationsValue {
  items: NotificationItem[]
  unread: number
  toasts: Toast[]
  loading: boolean
  error: string | null
  markRead: (id: number) => void
  markAllRead: () => void
  clearAll: () => Promise<void>
  dismissToast: (key: string) => void
  reload: () => void
}

const NotificationsContext = createContext<NotificationsValue>({
  items: [],
  unread: 0,
  toasts: [],
  loading: false,
  error: null,
  markRead: () => undefined,
  markAllRead: () => undefined,
  clearAll: async () => undefined,
  dismissToast: () => undefined,
  reload: () => undefined,
})

/** Merges notifications by id (newest first), keeping the read flag already known locally. */
export function mergeNotifications(current: NotificationItem[], incoming: NotificationItem[]): NotificationItem[] {
  const byId = new Map<number, NotificationItem>()
  for (const note of current) byId.set(note.id, note)
  for (const note of incoming) {
    const known = byId.get(note.id)
    byId.set(note.id, known ? { ...note, read: known.read || note.read } : note)
  }
  return [...byId.values()].sort((a, b) => b.id - a.id).slice(0, MAX_NOTIFICATIONS)
}

export function notificationLink(note: Pick<NotificationItem, 'session_id' | 'source_ip'>): string {
  if (note.session_id) return `/sessions/${encodeURIComponent(note.session_id)}`
  if (note.source_ip) return `/attackers/${encodeURIComponent(`ip:${note.source_ip}`)}`
  return '/monitoring'
}

let audioContext: AudioContext | null = null
function beep() {
  try {
    const Ctx = window.AudioContext ?? (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext
    if (!Ctx) return
    audioContext = audioContext ?? new Ctx()
    const oscillator = audioContext.createOscillator()
    const gain = audioContext.createGain()
    oscillator.type = 'sine'
    oscillator.frequency.value = 880
    gain.gain.setValueAtTime(0.0001, audioContext.currentTime)
    gain.gain.exponentialRampToValueAtTime(0.15, audioContext.currentTime + 0.02)
    gain.gain.exponentialRampToValueAtTime(0.0001, audioContext.currentTime + 0.25)
    oscillator.connect(gain).connect(audioContext.destination)
    oscillator.start()
    oscillator.stop(audioContext.currentTime + 0.3)
  } catch {
    // Audio is optional.
  }
}

export function NotificationsProvider({ children }: { children: ReactNode }) {
  const { messages, status } = useLiveEvents()
  const { preferences } = usePreferences()
  const [items, setItems] = useState<NotificationItem[]>([])
  const [toasts, setToasts] = useState<Toast[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const seen = useRef<Set<number>>(new Set())
  const soundRef = useRef(preferences.soundEnabled)
  soundRef.current = preferences.soundEnabled

  const reload = useCallback(() => setReloadKey((n) => n + 1), [])

  // Stored history (initial load, fallback polling, after reconnects).
  useEffect(() => {
    const controller = new AbortController()
    endpoints
      .notifications(controller.signal)
      .then((list) => {
        list.items.forEach((n) => seen.current.add(n.id))
        setItems((current) => {
          // Server is authoritative for what is still visible (cleared items disappear).
          const visible = new Set(list.items.map((n) => n.id))
          return mergeNotifications(current.filter((n) => visible.has(n.id) || n.id > Math.max(0, ...list.items.map((x) => x.id))), list.items)
        })
        setError(null)
      })
      .catch((err: Error & { kind?: string }) => {
        if (err.kind !== 'cancelled') setError(err.message)
      })
      .finally(() => setLoading(false))
    const timer = setInterval(() => setReloadKey((n) => n + 1), FALLBACK_POLL_MS)
    return () => {
      controller.abort()
      clearInterval(timer)
    }
  }, [reloadKey])

  // Re-read after the live stream reconnects.
  const previousStatus = useRef(status)
  useEffect(() => {
    if (previousStatus.current !== 'live' && status === 'live') reload()
    previousStatus.current = status
  }, [status, reload])

  // New notifications from the live stream.
  useEffect(() => {
    const fresh: NotificationItem[] = []
    for (const message of messages) {
      const note = message.notification
      if (message.kind !== 'notification' || !note || seen.current.has(note.id)) continue
      seen.current.add(note.id)
      fresh.push({ ...note, read: false })
    }
    if (!fresh.length) return
    setItems((current) => mergeNotifications(current, fresh))
    setToasts((current) =>
      [...fresh.slice(0, 3).map((note) => ({ key: `${note.id}-${Date.now()}`, note })), ...current].slice(0, 4),
    )
    if (soundRef.current) beep()
  }, [messages])

  // Toasts disappear on their own.
  useEffect(() => {
    if (!toasts.length) return undefined
    const timer = setTimeout(() => setToasts((current) => current.slice(0, -1)), TOAST_MS)
    return () => clearTimeout(timer)
  }, [toasts])

  const markRead = useCallback((id: number) => {
    setItems((current) => current.map((n) => (n.id === id ? { ...n, read: true } : n)))
    void endpoints.markNotificationsRead([id]).catch(() => undefined)
  }, [])

  const markAllRead = useCallback(() => {
    setItems((current) => current.map((n) => ({ ...n, read: true })))
    void endpoints.markNotificationsRead('all').catch(() => undefined)
  }, [])

  const clearAll = useCallback(async () => {
    await endpoints.clearNotifications()
    setItems([])
    setToasts([])
  }, [])

  const dismissToast = useCallback((key: string) => setToasts((current) => current.filter((t) => t.key !== key)), [])

  const unread = items.filter((n) => !n.read).length
  const value = useMemo<NotificationsValue>(
    () => ({ items, unread, toasts, loading, error, markRead, markAllRead, clearAll, dismissToast, reload }),
    [items, unread, toasts, loading, error, markRead, markAllRead, clearAll, dismissToast, reload],
  )
  return createElement(NotificationsContext.Provider, { value }, children)
}

export function useNotifications(): NotificationsValue {
  return useContext(NotificationsContext)
}
