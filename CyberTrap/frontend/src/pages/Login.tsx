import { useEffect, useState, type FormEvent } from 'react'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { Lock, ShieldHalf, TerminalSquare } from 'lucide-react'
import { useAuth } from '../hooks/useAuth'
import { usePreferences } from '../hooks/usePreferences'
import type { ApiError } from '../api/client'

/**
 * Administrator sign-in for the private CyberTrap dashboard.
 * Completely separate from the attacker-facing honeypot login: this page is
 * served only on the administrator machine (127.0.0.1) and talks to the
 * Flask API, which stores only password hashes.
 */
export default function Login() {
  const { status, state, error, login, recheck } = useAuth()
  const { preferences } = usePreferences()
  const navigate = useNavigate()
  const location = useLocation()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)
  const from = (location.state as { from?: string } | null)?.from ?? '/'

  useEffect(() => {
    document.documentElement.dataset.theme = preferences.theme
  }, [preferences.theme])

  if (status === 'authenticated') return <Navigate to={from} replace />

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (!username.trim() || !password) return
    setBusy(true)
    setMessage(null)
    try {
      await login(username.trim(), password)
      setPassword('')
      navigate(from, { replace: true })
    } catch (err) {
      const apiError = err as ApiError
      setMessage(apiError.status === 429 ? 'Too many attempts. Wait a minute and try again.' : apiError.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="grid min-h-screen place-items-center bg-surface px-4">
      <div className="w-full max-w-[420px]">
        <div className="mb-6 flex items-center gap-3">
          <span className="grid h-11 w-11 place-items-center rounded-xl bg-gradient-to-br from-accent to-accent2 text-white shadow">
            <ShieldHalf size={22} aria-hidden="true" />
          </span>
          <div>
            <h1 className="text-xl font-semibold text-fg">CyberTrap</h1>
            <p className="text-xs text-muted">Administrator console · private</p>
          </div>
        </div>

        <form className="card card-pad space-y-4" onSubmit={submit} aria-describedby="login-help">
          <div>
            <label htmlFor="admin-user" className="mb-1.5 block text-xs font-medium text-fg-soft">Username</label>
            <input id="admin-user" className="input" autoComplete="username" value={username} maxLength={64}
              onChange={(e) => setUsername(e.target.value)} autoFocus required />
          </div>
          <div>
            <label htmlFor="admin-pass" className="mb-1.5 block text-xs font-medium text-fg-soft">Password</label>
            <input id="admin-pass" className="input" type="password" autoComplete="current-password" value={password}
              maxLength={256} onChange={(e) => setPassword(e.target.value)} required />
          </div>
          {message && <p role="alert" className="rounded-md border border-risk-critical/40 bg-risk-critical/10 px-3 py-2 text-xs text-risk-critical">{message}</p>}
          {status === 'unreachable' && (
            <p role="alert" className="rounded-md border border-risk-medium/40 bg-risk-medium/10 px-3 py-2 text-xs text-fg-soft">
              {error ?? 'The CyberTrap API is not reachable.'}{' '}
              <button type="button" className="underline" onClick={recheck}>Retry</button>
            </p>
          )}
          <button type="submit" className="btn btn-primary w-full justify-center" disabled={busy || status === 'unreachable'}>
            <Lock size={15} aria-hidden="true" /> {busy ? 'Signing in…' : 'Sign in'}
          </button>
          <p id="login-help" className="text-[11.5px] leading-relaxed text-muted">
            Sessions use an HttpOnly cookie and expire after 8 hours. Sign-ins and sign-outs are recorded in the administrator audit log.
          </p>
        </form>

        {state?.setup_required && (
          <div className="card card-pad mt-4 text-xs text-fg-soft">
            <p className="mb-2 flex items-center gap-2 font-semibold text-fg"><TerminalSquare size={15} aria-hidden="true" /> No administrator account yet</p>
            <p>There are no default credentials. Create the first account on this machine:</p>
            <code className="mt-2 block rounded-md bg-[var(--code-bg)] px-3 py-2 font-mono text-[12px] text-[var(--code-fg)]">
              {state.setup_command ?? 'python3 -m backend.auth create-admin --username admin'}
            </code>
          </div>
        )}
      </div>
    </main>
  )
}
