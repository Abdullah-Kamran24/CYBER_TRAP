interface LoadingSkeletonProps {
  variant?: 'header' | 'cards' | 'table' | 'chart' | 'block'
  rows?: number
  height?: number
}

export default function LoadingSkeleton({ variant = 'block', rows = 6, height = 220 }: LoadingSkeletonProps) {
  if (variant === 'header') {
    return (
      <div className="space-y-2" aria-hidden="true">
        <div className="skeleton h-7 w-64" />
        <div className="skeleton h-4 w-96 max-w-full" />
      </div>
    )
  }
  if (variant === 'cards') {
    return (
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4" aria-hidden="true">
        {Array.from({ length: 4 }).map((_, i) => (
          <div key={i} className="card card-pad space-y-3">
            <div className="skeleton h-4 w-28" />
            <div className="skeleton h-8 w-16" />
          </div>
        ))}
      </div>
    )
  }
  if (variant === 'table') {
    return (
      <div className="card card-pad space-y-3" aria-hidden="true">
        {Array.from({ length: rows }).map((_, i) => (
          <div key={i} className="skeleton h-6" style={{ width: `${92 - (i % 3) * 8}%` }} />
        ))}
      </div>
    )
  }
  if (variant === 'chart') {
    return <div className="skeleton w-full" style={{ height }} aria-hidden="true" />
  }
  return <div className="skeleton w-full" style={{ height }} aria-hidden="true" />
}
