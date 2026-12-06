import type { ReactNode } from 'react'
import { Inbox, type LucideIcon } from 'lucide-react'

interface EmptyStateProps {
  title: string
  message?: ReactNode
  icon?: LucideIcon
  action?: ReactNode
  compact?: boolean
}

export default function EmptyState({ title, message, icon: Icon = Inbox, action, compact }: EmptyStateProps) {
  return (
    <div
      className={`flex flex-col items-center justify-center text-center ${compact ? 'gap-2 px-4 py-8' : 'gap-3 px-6 py-14'}`}
      role="status"
    >
      <span className="grid h-11 w-11 place-items-center rounded-xl border border-line bg-surface text-faint" aria-hidden="true">
        <Icon size={20} />
      </span>
      <p className="text-sm font-semibold text-fg-soft">{title}</p>
      {message && <div className="max-w-md text-[13px] leading-relaxed text-muted">{message}</div>}
      {action && <div className="mt-1">{action}</div>}
    </div>
  )
}
