import { Component, Suspense, useEffect, useRef, useState, type ErrorInfo, type ReactNode } from 'react'
import { Outlet, useLocation } from 'react-router-dom'
import Sidebar from './Sidebar'
import Topbar from './Topbar'
import LoadingSkeleton from '../components/LoadingSkeleton'
import ErrorState from '../components/ErrorState'
import { usePreferences } from '../hooks/usePreferences'
import { LiveEventsProvider } from '../hooks/useLiveEvents'
import { NotificationsProvider } from '../hooks/useNotifications'

class RouteErrorBoundary extends Component<{ children: ReactNode; resetKey: string }, { error: Error | null }> {
  state: { error: Error | null } = { error: null }

  static getDerivedStateFromError(error: Error) {
    return { error }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('Page render failed', error, info.componentStack)
  }

  componentDidUpdate(prev: { resetKey: string }) {
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null })
  }

  render() {
    if (this.state.error) {
      return (
        <ErrorState
          title="This page failed to render"
          message="An unexpected value was returned or a component crashed. Other pages still work. Details were written to the browser console."
          onRetry={() => this.setState({ error: null })}
        />
      )
    }
    return this.props.children
  }
}

function PageFallback() {
  return (
    <div className="space-y-4" aria-busy="true" aria-label="Loading page">
      <LoadingSkeleton variant="header" />
      <LoadingSkeleton variant="cards" />
      <LoadingSkeleton variant="table" />
    </div>
  )
}

export default function AppShell() {
  const { preferences, update } = usePreferences()
  const [mobileOpen, setMobileOpen] = useState(false)
  const location = useLocation()
  const collapsed = preferences.sidebarCollapsed

  // Dark SOC theme by default; the light palette is optional (Settings).
  useEffect(() => {
    document.documentElement.dataset.theme = preferences.theme
  }, [preferences.theme])

  // Close the mobile drawer on navigation and move focus to the main region
  // (skipped on first load so the skip link stays the first Tab stop).
  const lastPath = useRef(location.pathname)
  useEffect(() => {
    setMobileOpen(false)
    if (lastPath.current === location.pathname) return
    lastPath.current = location.pathname
    document.getElementById('main-content')?.focus({ preventScroll: true })
    window.scrollTo({ top: 0 })
  }, [location.pathname])

  useEffect(() => {
    if (!mobileOpen) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setMobileOpen(false)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [mobileOpen])

  return (
    <LiveEventsProvider>
    <NotificationsProvider>
    <div className="min-h-screen">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-[100] focus:rounded-md focus:bg-accent focus:px-3 focus:py-2 focus:text-surface"
      >
        Skip to content
      </a>

      <Sidebar
        collapsed={collapsed}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
        onToggleCollapsed={() => update({ sidebarCollapsed: !collapsed })}
      />

      {mobileOpen && (
        <button
          type="button"
          aria-label="Close navigation"
          className="fixed inset-0 z-30 bg-slate-900/40 md:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      <div
        className={`flex min-h-screen min-w-0 flex-col transition-[margin] duration-200 ${
          collapsed ? 'md:ml-[68px]' : 'md:ml-[245px]'
        }`}
        data-app-main
      >
        <Topbar onOpenMobile={() => setMobileOpen(true)} />
        <main id="main-content" tabIndex={-1} className="min-w-0 flex-1 p-4 outline-none md:p-6">
          <div className="mx-auto w-full max-w-[1600px]">
            <RouteErrorBoundary resetKey={location.pathname}>
              <Suspense fallback={<PageFallback />}>
                <Outlet />
              </Suspense>
            </RouteErrorBoundary>
          </div>
        </main>
        <footer className="no-print border-t border-line-soft px-4 py-3 text-xs text-faint md:px-6">
          CyberTrap · private administrator console · isolated laboratory · every figure comes from stored CyberTrap records
        </footer>
      </div>
    </div>
    </NotificationsProvider>
    </LiveEventsProvider>
  )
}
