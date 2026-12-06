import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { ChevronRight } from 'lucide-react'

interface Crumb {
  label: string
  to?: string
}

interface PageHeaderProps {
  title: string
  description?: ReactNode
  eyebrow?: string
  actions?: ReactNode
  breadcrumb?: Crumb[]
}

export default function PageHeader({ title, description, eyebrow, actions, breadcrumb }: PageHeaderProps) {
  return (
    <div className="mb-6 flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
      <div className="min-w-0">
        {breadcrumb && breadcrumb.length > 0 && (
          <nav aria-label="Breadcrumb" className="mb-2">
            <ol className="flex flex-wrap items-center gap-1 text-xs text-muted">
              {breadcrumb.map((crumb, i) => (
                <li key={`${crumb.label}-${i}`} className="flex items-center gap-1">
                  {crumb.to ? (
                    <Link className="hover:text-accent" to={crumb.to}>
                      {crumb.label}
                    </Link>
                  ) : (
                    <span aria-current="page" className="max-w-[260px] truncate text-fg-soft">
                      {crumb.label}
                    </span>
                  )}
                  {i < breadcrumb.length - 1 && <ChevronRight size={13} aria-hidden="true" />}
                </li>
              ))}
            </ol>
          </nav>
        )}
        {eyebrow && <p className="eyebrow mb-1 text-accent/90">{eyebrow}</p>}
        <h1 className="text-[24px] font-semibold leading-tight tracking-tight text-fg md:text-[26px]">{title}</h1>
        {description && <div className="mt-1.5 max-w-3xl text-[13.5px] leading-relaxed text-muted">{description}</div>}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}
