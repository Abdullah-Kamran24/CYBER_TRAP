import { NavLink } from 'react-router-dom'
import { ChevronsLeft, ChevronsRight, ShieldHalf, X } from 'lucide-react'
import { NAV_GROUPS } from './navigation'

interface SidebarProps {
  collapsed: boolean
  mobileOpen: boolean
  onCloseMobile: () => void
  onToggleCollapsed: () => void
}

export default function Sidebar({ collapsed, mobileOpen, onCloseMobile, onToggleCollapsed }: SidebarProps) {
  // On mobile the drawer always shows full labels.
  const compact = collapsed && !mobileOpen

  return (
    <aside
      data-app-sidebar
      aria-label="Primary navigation"
      className={`fixed inset-y-0 left-0 z-40 flex flex-col border-r border-line bg-card transition-[transform,width] duration-200 ${
        mobileOpen ? 'translate-x-0' : '-translate-x-full'
      } w-[260px] md:translate-x-0 ${compact ? 'md:w-[68px]' : 'md:w-[245px]'}`}
    >
      <div className={`flex h-16 shrink-0 items-center gap-3 border-b border-line ${compact ? 'md:justify-center md:px-0' : ''} px-4`}>
        <span className="grid h-9 w-9 shrink-0 place-items-center rounded-xl bg-gradient-to-br from-accent to-accent2 text-white shadow-sm">
          <ShieldHalf size={19} aria-hidden="true" />
        </span>
        <div className={`min-w-0 ${compact ? 'md:hidden' : ''}`}>
          <p className="text-[15px] font-semibold leading-tight tracking-wide text-fg">CyberTrap</p>
          <p className="text-[11px] leading-tight text-muted">Security Intelligence</p>
        </div>
        <button
          type="button"
          className="btn btn-ghost btn-icon ml-auto md:hidden"
          onClick={onCloseMobile}
          aria-label="Close navigation"
        >
          <X size={18} aria-hidden="true" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-3" aria-label="Sections">
        {NAV_GROUPS.map((group) => (
          <div key={group.label} className="mb-3">
            <p className={`eyebrow mb-1.5 px-2 ${compact ? 'md:sr-only' : ''}`}>{group.label}</p>
            <ul className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon
                return (
                  <li key={item.to}>
                    <NavLink
                      to={item.to}
                      end={item.to === '/'}
                      title={compact ? item.label : undefined}
                      className={({ isActive }) =>
                        `group relative flex h-8 items-center gap-3 rounded-lg px-2.5 text-[13px] font-medium transition-colors ${
                          compact ? 'md:justify-center md:px-0' : ''
                        } ${
                          isActive
                            ? 'bg-soft-blue text-accent-strong'
                            : 'text-muted hover:bg-raised hover:text-fg-soft'
                        }`
                      }
                    >
                      {({ isActive }) => (
                        <>
                          {isActive && (
                            <span
                              aria-hidden="true"
                              className="absolute inset-y-1.5 left-0 w-[3px] rounded-r bg-accent"
                            />
                          )}
                          <Icon
                            size={17}
                            aria-hidden="true"
                            className={isActive ? 'text-accent' : 'text-faint group-hover:text-muted'}
                          />
                          <span className={`truncate ${compact ? 'md:sr-only' : ''}`}>{item.label}</span>
                          <span
                            className={`ml-auto font-mono text-[10px] text-faint ${compact ? 'md:hidden' : ''}`}
                            aria-hidden="true"
                          >
                            {item.number}
                          </span>
                        </>
                      )}
                    </NavLink>
                  </li>
                )
              })}
            </ul>
          </div>
        ))}
      </nav>

      <div className="shrink-0 border-t border-line p-3">
        <div className={`mb-2 rounded-xl border border-line-soft bg-surface px-3 py-2 ${compact ? 'md:hidden' : ''}`}>
          <p className="font-mono text-[10.5px] uppercase tracking-wider text-teal">Local lab mode</p>
          <p className="font-mono text-[10.5px] text-faint">api → 127.0.0.1:5000</p>
        </div>
        <button
          type="button"
          onClick={onToggleCollapsed}
          className="btn btn-ghost btn-sm hidden w-full md:inline-flex"
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          aria-pressed={collapsed}
        >
          {collapsed ? <ChevronsRight size={16} aria-hidden="true" /> : <ChevronsLeft size={16} aria-hidden="true" />}
          <span className={compact ? 'md:sr-only' : ''}>Collapse</span>
        </button>
      </div>
    </aside>
  )
}
