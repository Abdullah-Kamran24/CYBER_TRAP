import { createContext, createElement, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useQueryClient, type Query } from '@tanstack/react-query'
import { LIVE_REFRESH_PREFIXES } from './useApi'
import { usePreferences } from './usePreferences'
import type { LiveKind, LiveMessage, LiveStatus } from '../types/events'

/**
 * One shared Server-Sent Events connection to /api/stream for the whole app.
 *
 * * New captured events, risk changes, attack-chain updates, ML results,
 *   attacker links and administrator notifications (created by the backend
 *   only for stored events) arrive without a page refresh; affected queries are
 *   refreshed (debounced) so every page shows the stored data.
 * * After a disconnect it reconnects with exponential backoff (1 s .. 30 s)
 *   and resumes from the last received event id, so nothing is skipped.
 * * Nothing is invented: messages are shown exactly as the backend stored them.
 */

export const STREAM_URL = '/api/stream'
export const MAX_MESSAGES = 300
const INVALIDATE_DELAY_MS = 800

const KNOWN_KINDS = new Set<LiveKind>([
  'ssh.connection', 'ssh.login.failed', 'ssh.login.success', 'ssh.command', 'ssh.client', 'ssh.session.closed', 'ssh.event',
  'http.request', 'http.probe', 'http.decoy', 'http.honeytoken', 'http.admin_login', 'http.event',
  'risk.updated', 'chain.updated', 'ml.updated', 'attacker.linked', 'notification',
])

export function nextBackoff(attempt: number): number {
  return Math.min(30_000, 1000 * 2 ** Math.max(0, attempt))
}

export function streamUrl(cursor: string | null): string {
  return cursor && /^\d+:\d+(:\d+)?$/.test(cursor) ? `${STREAM_URL}?cursor=${encodeURIComponent(cursor)}` : STREAM_URL
}

/** Validates one SSE payload. Unknown or malformed messages are dropped. */
export function parseMessage(data: string, id: string, receivedAt = new Date()): LiveMessage | null {
  let raw: unknown
  try {
    raw = JSON.parse(data)
  } catch {
    return null
  }
  if (!raw || typeof raw !== 'object') return null
  const value = raw as Record<string, unknown>
  if (typeof value.kind !== 'string' || !KNOWN_KINDS.has(value.kind as LiveKind)) return null
  if (value.kind === 'notification') {
    const note = value.notification as Record<string, unknown> | undefined
    if (!note || typeof note !== 'object' || typeof note.id !== 'number' || typeof note.title !== 'string') return null
    if (value.session_id === null || value.session_id === undefined) value.session_id = ''
  }
  if (typeof value.session_id !== 'string' || value.session_id.length > 128) return null
  const service = value.service === 'HTTP' ? 'HTTP' : 'SSH'
  return {
    ...(value as Partial<LiveMessage>),
    kind: value.kind as LiveKind,
    label: typeof value.label === 'string' ? value.label : value.kind,
    service,
    session_id: value.session_id,
    received_at: receivedAt.toISOString(),
    id: `${id}|${String(value.event_key ?? value.kind)}|${value.session_id}`,
  } as LiveMessage
}

interface LiveEventsValue {
  status: LiveStatus
  messages: LiveMessage[]
  lastMessageAt: string | null
  received: number
  clear: () => void
}

const LiveEventsContext = createContext<LiveEventsValue>({
  status: 'offline',
  messages: [],
  lastMessageAt: null,
  received: 0,
  clear: () => undefined,
})

export function LiveEventsProvider({ children }: { children: ReactNode }) {
  const { preferences } = usePreferences()
  const paused = preferences.pollingPaused
  const queryClient = useQueryClient()
  const [status, setStatus] = useState<LiveStatus>(paused ? 'paused' : 'connecting')
  const [messages, setMessages] = useState<LiveMessage[]>([])
  const [received, setReceived] = useState(0)
  const cursor = useRef<string | null>(null)
  const attempt = useRef(0)
  const invalidateTimer = useRef<ReturnType<typeof setTimeout> | null>(null)

  const scheduleRefresh = useCallback(() => {
    if (invalidateTimer.current) return
    invalidateTimer.current = setTimeout(() => {
      invalidateTimer.current = null
      void queryClient.invalidateQueries({
        predicate: (query: Query) => (LIVE_REFRESH_PREFIXES as readonly unknown[]).includes(query.queryKey[0]),
      })
    }, INVALIDATE_DELAY_MS)
  }, [queryClient])

  useEffect(() => {
    if (paused) {
      setStatus('paused')
      return undefined
    }
    if (typeof EventSource === 'undefined') {
      setStatus('offline')
      return undefined
    }
    let source: EventSource | null = null
    let retry: ReturnType<typeof setTimeout> | null = null
    let stopped = false

    const connect = () => {
      if (stopped) return
      setStatus(attempt.current === 0 ? 'connecting' : 'reconnecting')
      source = new EventSource(streamUrl(cursor.current))
      source.addEventListener('hello', (event) => {
        attempt.current = 0
        const id = (event as MessageEvent).lastEventId
        if (id) cursor.current = id
        setStatus('live')
      })
      source.addEventListener('cybertrap', (event) => {
        const message = event as MessageEvent<string>
        if (message.lastEventId) cursor.current = message.lastEventId
        const parsed = parseMessage(message.data, message.lastEventId || String(Date.now()))
        if (!parsed) return
        setMessages((current) => {
          if (current.some((m) => m.id === parsed.id)) return current
          return [parsed, ...current].slice(0, MAX_MESSAGES)
        })
        setReceived((n) => n + 1)
        scheduleRefresh()
      })
      source.addEventListener('bye', () => {
        // The server rotates long connections; reconnect at once from the same cursor.
        source?.close()
        attempt.current = 0
        retry = setTimeout(connect, 250)
      })
      source.onerror = () => {
        source?.close()
        if (stopped) return
        setStatus('reconnecting')
        const delay = nextBackoff(attempt.current)
        attempt.current += 1
        if (attempt.current > 6) setStatus('offline')
        retry = setTimeout(connect, delay)
      }
    }

    connect()
    return () => {
      stopped = true
      if (retry) clearTimeout(retry)
      source?.close()
    }
  }, [paused, scheduleRefresh])

  useEffect(() => () => {
    if (invalidateTimer.current) clearTimeout(invalidateTimer.current)
  }, [])

  const clear = useCallback(() => setMessages([]), [])
  const value = useMemo<LiveEventsValue>(
    () => ({ status, messages, lastMessageAt: messages[0]?.received_at ?? null, received, clear }),
    [status, messages, received, clear],
  )
  return createElement(LiveEventsContext.Provider, { value }, children)
}

export function useLiveEvents(): LiveEventsValue {
  return useContext(LiveEventsContext)
}
