import { lazy, Suspense, type ReactNode } from 'react'
import { Navigate, Route, Routes, useLocation } from 'react-router-dom'
import AppShell from './layout/AppShell'
import { AuthProvider, useAuth } from './hooks/useAuth'
import LoadingSkeleton from './components/LoadingSkeleton'

const Login = lazy(() => import('./pages/Login'))
const Overview = lazy(() => import('./pages/Overview'))
const Monitoring = lazy(() => import('./pages/Monitoring'))
const Attackers = lazy(() => import('./pages/Attackers'))
const AttackerDetail = lazy(() => import('./pages/AttackerDetail'))
const Sessions = lazy(() => import('./pages/Sessions'))
const AIDetection = lazy(() => import('./pages/AIDetection'))
const Honeypots = lazy(() => import('./pages/Honeypots'))
const Decoys = lazy(() => import('./pages/Decoys'))
const Chatbot = lazy(() => import('./pages/Chatbot'))
const Reports = lazy(() => import('./pages/Reports'))
const Settings = lazy(() => import('./pages/Settings'))
const SessionDetail = lazy(() => import('./pages/SessionDetail'))
const NotFound = lazy(() => import('./pages/NotFound'))

/** Old paths keep working and keep their query string. */
function Alias({ to }: { to: string }) {
  const location = useLocation()
  return <Navigate to={`${to}${location.search}`} replace />
}

/** The administrator dashboard is shown only to a signed-in administrator. */
function RequireAdmin({ children }: { children: ReactNode }) {
  const { status } = useAuth()
  const location = useLocation()
  if (status === 'checking') {
    return (
      <div className="mx-auto max-w-xl p-10" aria-busy="true" aria-label="Checking administrator session">
        <LoadingSkeleton variant="cards" />
      </div>
    )
  }
  if (status !== 'authenticated') {
    return <Navigate to="/login" replace state={{ from: `${location.pathname}${location.search}` }} />
  }
  return <>{children}</>
}

export default function App() {
  return (
    <AuthProvider>
      <Suspense fallback={null}>
        <Routes>
          <Route path="login" element={<Login />} />
          <Route
            element={
              <RequireAdmin>
                <AppShell />
              </RequireAdmin>
            }
          >
            <Route index element={<Overview />} />
            <Route path="monitoring" element={<Monitoring />} />
            <Route path="attackers" element={<Attackers />} />
            <Route path="attackers/:attackerId" element={<AttackerDetail />} />
            <Route path="sessions" element={<Sessions />} />
            <Route path="sessions/:sessionId" element={<SessionDetail />} />
            <Route path="ml" element={<AIDetection />} />
            <Route path="deception" element={<Decoys />} />
            <Route path="chatbot" element={<Chatbot />} />
            <Route path="reports" element={<Reports />} />
            <Route path="lab" element={<Honeypots />} />
            <Route path="settings" element={<Settings />} />
            {/* Earlier paths */}
            <Route path="ai" element={<Alias to="/ml" />} />
            <Route path="decoys" element={<Alias to="/deception" />} />
            <Route path="honeypots" element={<Alias to="/lab" />} />
            <Route path="*" element={<NotFound />} />
          </Route>
        </Routes>
      </Suspense>
    </AuthProvider>
  )
}
