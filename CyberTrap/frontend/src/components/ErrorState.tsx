import { TriangleAlert, RotateCw } from 'lucide-react'
import { ApiError } from '../api/client'

interface ErrorStateProps {
  title?: string
  message?: string
  error?: unknown
  onRetry?: () => void
  compact?: boolean
}

function hintFor(error: unknown): string | null {
  if (!(error instanceof ApiError)) return null
  if (error.kind === 'network') return 'Terminal: cd ~/CyberTrap && source venv/bin/activate && python3 -m backend.app'
  if (error.kind === 'html') return 'Make sure Vite was started with the project vite.config.ts (it proxies /api to 127.0.0.1:5000).'
  if (error.status === 503) return 'Run ./run_pipeline.sh after exporting logs, then check /api/health for missing tables.'
  if (error.kind === 'timeout') return 'The API may be busy or the database locked. Try again in a moment.'
  return null
}

export default function ErrorState({ title = 'Could not load data', message, error, onRetry, compact }: ErrorStateProps) {
  const text = message ?? (error instanceof Error ? error.message : 'Unexpected error.')
  const hint = hintFor(error)
  return (
    <div
      role="alert"
      className={`flex flex-col items-center justify-center text-center ${compact ? 'gap-2 px-4 py-6' : 'gap-3 px-6 py-12'}`}
    >
      <span className="grid h-11 w-11 place-items-center rounded-xl border border-risk-critical/40 bg-risk-critical/10 text-risk-critical" aria-hidden="true">
        <TriangleAlert size={20} />
      </span>
      <p className="text-sm font-semibold text-fg">{title}</p>
      <p className="max-w-lg text-[13px] leading-relaxed text-muted">{text}</p>
      {hint && <p className="code-block max-w-lg text-left">{hint}</p>}
      {onRetry && (
        <button type="button" className="btn btn-sm mt-1" onClick={onRetry}>
          <RotateCw size={14} aria-hidden="true" /> Try again
        </button>
      )}
    </div>
  )
}
