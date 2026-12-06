import { useCallback, useSyncExternalStore } from 'react'

/**
 * Local, non-sensitive UI preferences only. No session data, credentials,
 * logs or chat history are ever written to browser storage.
 */
export interface Preferences {
  refreshSeconds: 5 | 10 | 30
  pollingPaused: boolean
  timeZone: 'utc' | 'local'
  sidebarCollapsed: boolean
  theme: 'light' | 'dark'
  /** Sound alert for new notifications. Off by default. */
  soundEnabled: boolean
}

export const DEFAULT_PREFERENCES: Preferences = {
  refreshSeconds: 10,
  pollingPaused: false,
  timeZone: 'local',
  sidebarCollapsed: false,
  theme: 'dark',
  soundEnabled: false,
}

// v2: the SOC dark theme became the default (older stored choices are not carried over).
const STORAGE_KEY = 'cybertrap.ui.preferences.v2'
const listeners = new Set<() => void>()

/** Validates untrusted stored JSON and falls back to defaults field by field. */
export function validatePreferences(input: unknown): Preferences {
  const value = (input && typeof input === 'object' ? input : {}) as Record<string, unknown>
  return {
    refreshSeconds: value.refreshSeconds === 5 || value.refreshSeconds === 10 || value.refreshSeconds === 30
      ? value.refreshSeconds
      : DEFAULT_PREFERENCES.refreshSeconds,
    pollingPaused: typeof value.pollingPaused === 'boolean' ? value.pollingPaused : DEFAULT_PREFERENCES.pollingPaused,
    timeZone: value.timeZone === 'utc' || value.timeZone === 'local' ? value.timeZone : DEFAULT_PREFERENCES.timeZone,
    sidebarCollapsed:
      typeof value.sidebarCollapsed === 'boolean' ? value.sidebarCollapsed : DEFAULT_PREFERENCES.sidebarCollapsed,
    theme: value.theme === 'dark' || value.theme === 'light' ? value.theme : DEFAULT_PREFERENCES.theme,
    soundEnabled: typeof value.soundEnabled === 'boolean' ? value.soundEnabled : DEFAULT_PREFERENCES.soundEnabled,
  }
}

function read(): Preferences {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY)
    return raw ? validatePreferences(JSON.parse(raw)) : DEFAULT_PREFERENCES
  } catch {
    return DEFAULT_PREFERENCES
  }
}

let current: Preferences = typeof window === 'undefined' ? DEFAULT_PREFERENCES : read()

function write(next: Preferences) {
  current = next
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next))
  } catch {
    // Storage may be unavailable (private mode); preferences stay in memory.
  }
  listeners.forEach((listener) => listener())
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  const onStorage = (event: StorageEvent) => {
    if (event.key === STORAGE_KEY) {
      current = read()
      listener()
    }
  }
  window.addEventListener('storage', onStorage)
  return () => {
    listeners.delete(listener)
    window.removeEventListener('storage', onStorage)
  }
}

export function getPreferences(): Preferences {
  return current
}

export function usePreferences() {
  const preferences = useSyncExternalStore(subscribe, getPreferences, () => DEFAULT_PREFERENCES)

  const update = useCallback((patch: Partial<Preferences>) => {
    write(validatePreferences({ ...current, ...patch }))
  }, [])

  const reset = useCallback(() => {
    try {
      window.localStorage.removeItem(STORAGE_KEY)
    } catch {
      // ignore
    }
    write(DEFAULT_PREFERENCES)
  }, [])

  return { preferences, update, reset }
}
