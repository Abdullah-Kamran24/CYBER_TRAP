import type { ReactNode } from 'react'
import type { UseQueryResult } from '@tanstack/react-query'
import { TriangleAlert } from 'lucide-react'
import ErrorState from './ErrorState'
import LoadingSkeleton from './LoadingSkeleton'
import { formatTimeOnly } from '../utils/format'

interface QueryViewProps<T> {
  query: UseQueryResult<T, Error>
  children: (data: T) => ReactNode
  loading?: ReactNode
  errorTitle?: string
  compact?: boolean
}

/**
 * Renders loading, error and success states for a query.
 * When a background refresh fails but earlier data exists, the stale data stays
 * visible with a timestamped warning instead of being replaced by an error.
 */
export default function QueryView<T>({ query, children, loading, errorTitle, compact }: QueryViewProps<T>) {
  if (query.isPending) return <>{loading === undefined ? <LoadingSkeleton variant="table" rows={compact ? 3 : 6} /> : loading}</>
  if (query.isError && query.data === undefined) {
    return <ErrorState title={errorTitle} error={query.error} onRetry={() => void query.refetch()} compact={compact} />
  }
  return (
    <>
      {query.isError && query.data !== undefined && (
        <div role="status" className="mx-4 mt-3 flex items-start gap-2 rounded-lg border border-risk-medium/40 bg-risk-medium/10 px-3 py-2 text-xs text-risk-medium">
          <TriangleAlert size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
          <span>
            Refresh failed ({query.error.message}). Showing data from{' '}
            <span className="font-mono">{formatTimeOnly(new Date(query.dataUpdatedAt).toISOString())}</span>.
          </span>
        </div>
      )}
      {children(query.data as T)}
    </>
  )
}
