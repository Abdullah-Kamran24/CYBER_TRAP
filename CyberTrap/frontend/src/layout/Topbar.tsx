import { useEffect, useState, type FormEvent } from 'react'
import { useIsFetching, useQueryClient } from '@tanstack/react-query'
import { useLocation, useNavigate } from 'react-router-dom'
import { LogOut, Menu, Pause, Play, RefreshCw, Search, UserCircle2 } from 'lucide-react'
import { findNavItem } from './navigation'
import { useHealth } from '../hooks/useApi'
import { useAuth } from '../hooks/useAuth'
import { usePreferences } from '../hooks/usePreferences'
import { formatTimeOnly } from '../utils/format'
import StatusBadge, { type StatusState } from '../components/StatusBadge'
import NotificationCenter from '../components/NotificationCenter'
import { useLiveEvents } from '../hooks/useLiveEvents'
import type { LiveStatus } from '../types/events'

const LIVE_BADGE: Record<LiveStatus, { state: StatusState; label: string }> = {
  live: { state: 'ok', label: 'Live' },
  connecting: { state: 'loading', label: 'Connecting' },
  reconnecting: { state: 'warn', label: 'Reconnecting' },
  offline: { state: 'down', label: 'Offline' },
  paused: { state: 'neutral', label: 'Paused' },
}

/** Tracks the time of the most recent successful API response across all queries. */
function useLastSuccessfulFetch(): number | null {
  const client = useQueryClient()
  const [last, setLast] = useState<number | null>(null)
  useEffect(() => {
    const cache = client.getQueryCache()
    const initial = Math.max(0, ...cache.getAll().map((q) => q.state.dataUpdatedAt))
    if (initial > 0) setLast(initial)
    return cache.subscribe((event) => {
      if (event.type === 'updated' && event.action.type === 'success') {
        setLast(event.query.state.dataUpdatedAt || Date.now())
      }
    })
  }, [client])
  return last
}

export default function Topbar({ onOpenMobile }: { onOpenMobile: () => void }) {
  const location = useLocation()
  const navigate = useNavigate()
  const client = useQueryClient()
  const fetching = useIsFetching()
  const health = useHealth()
  const { preferences, update } = usePreferences()
  const lastSuccess = useLastSuccessfulFetch()
  const [jump, setJump] = useState('')

  const live = useLiveEvents()
  const liveBadge = LIVE_BADGE[live.status]
  const auth = useAuth()

  const nav = findNavItem(location.pathname)
  const isSession = location.pathname.startsWith('/sessions/')
  const isAttacker = location.pathname.startsWith('/attackers/')
  const title = isSession ? 'Session Investigation' : isAttacker ? 'Attacker Profile' : nav?.label ?? 'Page not found'
  const subtitle = isSession
    ? 'Shared investigation view'
    : isAttacker
      ? 'Observed source: facts, inferences and risk (an IP is not a verified person)'
      : nav?.description ?? ''

  const apiState: 'ok' | 'warn' | 'down' | 'loading' = health.isPending
    ? 'loading'
    : health.isError
      ? 'down'
      : health.data?.status === 'ready'
        ? 'ok'
        : 'warn'

  const apiLabel =
    apiState === 'ok' ? 'API ready' : apiState === 'warn' ? 'Schema incomplete' : apiState === 'down' ? 'API offline' : 'Checking API'

  const refreshNow = () => {
    void client.refetchQueries({ type: 'active' })
  }

  const submitJump = (event: FormEvent) => {
    event.preventDefault()
    const id = jump.trim()
    if (!id || id.length > 128) return
    navigate(`/sessions/${encodeURIComponent(id)}`)
    setJump('')
  }

  return (
    <header
      data-app-topbar
      className="sticky top-0 z-20 flex h-16 shrink-0 items-center gap-3 border-b border-line bg-card/90 px-4 backdrop-blur md:px-6"
    >
      <button type="button" className="btn btn-ghost btn-icon md:hidden" onClick={onOpenMobile} aria-label="Open navigation">
        <Menu size={19} aria-hidden="true" />
      </button>

      <div className="min-w-0 flex-1">
        <p className="truncate text-[15px] font-semibold text-fg">{title}</p>
        <p className="hidden truncate text-xs text-muted sm:block">{subtitle}</p>
      </div>

      <form onSubmit={submitJump} role="search" className="relative hidden w-64 lg:block" aria-label="Open a session by ID">
        <Search size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-faint" aria-hidden="true" />
        <label htmlFor="session-jump" className="sr-only">
          Session ID
        </label>
        <input
          id="session-jump"
          className="input pl-9"
          placeholder="Open session by ID…"
          value={jump}
          maxLength={128}
          onChange={(e) => setJump(e.target.value)}
          autoComplete="off"
          spellCheck={false}
        />
      </form>

      <div className="flex items-center gap-2">
        <StatusBadge state={apiState} label={apiLabel} title="Backend connection (Flask API health)" />
        <span className="hidden sm:inline-flex">
          <StatusBadge state={liveBadge.state} label={liveBadge.label} title="Live event stream (/api/stream)" />
        </span>
        <NotificationCenter />

        <span className="hidden text-xs text-muted xl:inline" aria-live="polite">
          {lastSuccess ? (
            <>
              Last fetch <span className="font-mono text-fg-soft">{formatTimeOnly(new Date(lastSuccess).toISOString(), preferences.timeZone)}</span>
              {preferences.timeZone === 'utc' ? ' UTC' : ''}
            </>
          ) : (
            'No successful fetch yet'
          )}
        </span>

        <button
          type="button"
          className="btn btn-ghost btn-icon"
          onClick={() => update({ pollingPaused: !preferences.pollingPaused })}
          aria-pressed={preferences.pollingPaused}
          aria-label={preferences.pollingPaused ? 'Resume automatic refresh' : 'Pause automatic refresh'}
          title={preferences.pollingPaused ? 'Automatic refresh paused' : `Refreshing stored records every ${preferences.refreshSeconds}s`}
        >
          {preferences.pollingPaused ? <Play size={17} aria-hidden="true" /> : <Pause size={17} aria-hidden="true" />}
        </button>

        <button type="button" className="btn btn-primary" onClick={refreshNow} aria-label="Refresh data now">
          <RefreshCw size={15} aria-hidden="true" className={fetching > 0 ? 'animate-spin' : ''} />
          <span className="hidden sm:inline">Refresh</span>
        </button>

        <span className="hidden items-center gap-1.5 border-l border-line pl-3 text-xs text-fg-soft md:inline-flex" title="Signed-in administrator">
          <UserCircle2 size={16} aria-hidden="true" className="text-accent" />
          {auth.state?.username ?? 'admin'}
        </span>
        <button type="button" className="btn btn-ghost btn-icon" onClick={() => void auth.logout()} aria-label="Sign out" title="Sign out">
          <LogOut size={16} aria-hidden="true" />
        </button>
      </div>
    </header>
  )
}
