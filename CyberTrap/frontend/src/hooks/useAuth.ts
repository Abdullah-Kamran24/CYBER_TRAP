import { createContext, createElement, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { endpoints } from '../api/endpoints'
import { UNAUTHORIZED_EVENT, type ApiError } from '../api/client'
import type { AuthState } from '../types/api'

/**
 * Administrator session for the private CyberTrap dashboard.
 *
 * The Flask API keeps the session in an HttpOnly cookie; the browser never
 * sees or stores a password or token. Any 401 from the API (expired session,
 * logout in another tab) returns the app to the login page.
 */

export type AuthStatus = 'checking' | 'authenticated' | 'anonymous' | 'unreachable'

interface AuthValue {
  status: AuthStatus
  state: AuthState | null
  error: string | null
  login: (username: string, password: string) => Promise<void>
  logout: () => Promise<void>
  recheck: () => void
}

const AuthContext = createContext<AuthValue>({
  status: 'checking',
  state: null,
  error: null,
  login: async () => undefined,
  logout: async () => undefined,
  recheck: () => undefined,
})

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const [status, setStatus] = useState<AuthStatus>('checking')
  const [state, setState] = useState<AuthState | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    endpoints
      .authMe(controller.signal)
      .then((me) => {
        setState(me)
        setError(null)
        setStatus(me.authenticated ? 'authenticated' : 'anonymous')
      })
      .catch((err: ApiError) => {
        if (err.kind === 'cancelled') return
        setError(err.message)
        setStatus('unreachable')
      })
    return () => controller.abort()
  }, [attempt])

  useEffect(() => {
    const onUnauthorized = () => {
      setStatus('anonymous')
      setState((current) => (current ? { ...current, authenticated: false, username: null } : current))
      queryClient.clear()
    }
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
  }, [queryClient])

  const login = useCallback(async (username: string, password: string) => {
    const result = await endpoints.login(username, password)
    queryClient.clear()
    setState((current) => ({
      auth_required: true,
      ...(current ?? {}),
      authenticated: true,
      username: result.username,
      setup_required: false,
    }))
    setStatus('authenticated')
  }, [queryClient])

  const logout = useCallback(async () => {
    try {
      await endpoints.logout()
    } finally {
      queryClient.clear()
      setState((current) => (current ? { ...current, authenticated: false, username: null } : current))
      setStatus('anonymous')
    }
  }, [queryClient])

  const recheck = useCallback(() => {
    setStatus('checking')
    setAttempt((n) => n + 1)
  }, [])

  const value = useMemo(() => ({ status, state, error, login, logout, recheck }), [status, state, error, login, logout, recheck])
  return createElement(AuthContext.Provider, { value }, children)
}

export function useAuth(): AuthValue {
  return useContext(AuthContext)
}
