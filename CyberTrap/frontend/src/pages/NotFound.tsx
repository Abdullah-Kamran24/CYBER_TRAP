import { Link, useLocation } from 'react-router-dom'
import { Compass } from 'lucide-react'
import EmptyState from '../components/EmptyState'

export default function NotFound() {
  const location = useLocation()
  return (
    <div className="card mt-6">
      <h1 className="sr-only">Page not found</h1>
      <EmptyState
        icon={Compass}
        title="Page not found"
        message={
          <>
            There is no console page at <span className="mono break-all text-fg-soft">{location.pathname}</span>. Use the
            navigation to choose a section.
          </>
        }
        action={
          <Link to="/" className="btn btn-primary">
            Back to overview
          </Link>
        }
      />
    </div>
  )
}
