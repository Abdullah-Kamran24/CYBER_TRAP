import axios, { AxiosError, type AxiosResponse } from 'axios'

/**
 * Axios instance for the local Flask API.
 * Relative base URL: Vite proxies /api to http://127.0.0.1:5000 in dev and preview.
 */
export const api = axios.create({
  baseURL: '/api',
  timeout: 10_000,
  headers: { Accept: 'application/json' },
  withCredentials: false,
})

/** Fired when the API answers 401 (session expired or logged out) so the app can show the login page. */
export const UNAUTHORIZED_EVENT = 'cybertrap:unauthorized'

api.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = (error as AxiosError | undefined)?.response?.status
    const url = String((error as AxiosError | undefined)?.config?.url ?? '')
    if (status === 401 && !url.startsWith('/auth/') && typeof window !== 'undefined') {
      window.dispatchEvent(new Event(UNAUTHORIZED_EVENT))
    }
    return Promise.reject(error)
  },
)

export type ApiErrorKind = 'network' | 'timeout' | 'http' | 'html' | 'parse' | 'cancelled'

export class ApiError extends Error {
  readonly kind: ApiErrorKind
  readonly status: number | null

  constructor(message: string, kind: ApiErrorKind, status: number | null = null) {
    super(message)
    this.name = 'ApiError'
    this.kind = kind
    this.status = status
  }

  /** Transient failures may be retried once for GET requests. 4xx never retry. */
  get transient(): boolean {
    if (this.kind === 'network' || this.kind === 'timeout') return true
    if (this.kind === 'http' && this.status !== null) return this.status >= 500 && this.status !== 503
    return false
  }
}

function looksLikeHtml(response: AxiosResponse | undefined): boolean {
  if (!response) return false
  const type = String(response.headers?.['content-type'] ?? '')
  if (type.includes('text/html')) return true
  return typeof response.data === 'string' && /^\s*<(!doctype|html)/i.test(response.data)
}

function messageFromBody(data: unknown): string | null {
  if (data && typeof data === 'object' && 'error' in data) {
    const value = (data as { error: unknown }).error
    if (typeof value === 'string' && value.trim()) return value
  }
  return null
}

/** Convert any thrown value into a consistent ApiError. */
export function normalizeError(error: unknown): ApiError {
  if (error instanceof ApiError) return error
  if (axios.isCancel(error)) return new ApiError('Request cancelled.', 'cancelled')

  if (error instanceof AxiosError || axios.isAxiosError(error)) {
    const err = error as AxiosError
    if (err.code === 'ECONNABORTED' || err.code === 'ETIMEDOUT') {
      return new ApiError('The API did not respond within 10 seconds.', 'timeout')
    }
    if (err.code === 'ERR_CANCELED') return new ApiError('Request cancelled.', 'cancelled')
    const response = err.response
    if (!response) {
      return new ApiError(
        'Cannot reach the CyberTrap API. Start Flask with "python3 -m backend.app" on 127.0.0.1:5000.',
        'network',
      )
    }
    if (looksLikeHtml(response)) {
      return new ApiError(
        'Received HTML instead of JSON. Check the Vite /api proxy and that Flask is running on port 5000.',
        'html',
        response.status,
      )
    }
    const fromBody = messageFromBody(response.data)
    if (response.status === 503) {
      return new ApiError(fromBody ?? 'Database unavailable or schema incomplete. Run the pipeline.', 'http', 503)
    }
    return new ApiError(fromBody ?? `Request failed with HTTP ${response.status}.`, 'http', response.status)
  }

  if (error instanceof Error) return new ApiError(error.message, 'parse')
  return new ApiError('Unexpected error.', 'parse')
}

/** Ensures the payload is a JSON object/array and not an HTML fallback page. */
export function ensureJson<T>(response: AxiosResponse<T>): T {
  if (looksLikeHtml(response)) {
    throw new ApiError(
      'Received HTML instead of JSON. Check the Vite /api proxy and that Flask is running on port 5000.',
      'html',
      response.status,
    )
  }
  if (response.data === null || typeof response.data !== 'object') {
    throw new ApiError('The API returned an unexpected response format.', 'parse', response.status)
  }
  return response.data
}

/** Encode an ID for a single path segment. */
export function encodeSegment(value: string): string {
  return encodeURIComponent(value)
}

/**
 * Builds query params, dropping empty values and anything not in the allow-list
 * so that unsupported filters are never sent to the server.
 */
export function buildParams(
  input: Record<string, unknown> | undefined,
  allowed: readonly string[],
): Record<string, string | number> {
  const result: Record<string, string | number> = {}
  if (!input) return result
  for (const key of allowed) {
    const value = input[key]
    if (value === undefined || value === null) continue
    if (typeof value === 'string') {
      const trimmed = value.trim()
      if (trimmed) result[key] = trimmed
    } else if (typeof value === 'number' && Number.isFinite(value)) {
      result[key] = value
    }
  }
  if (typeof result.limit === 'number') result.limit = Math.min(200, Math.max(1, Math.trunc(result.limit)))
  if (typeof result.offset === 'number') result.offset = Math.min(1_000_000, Math.max(0, Math.trunc(result.offset)))
  return result
}

/** Runtime check for the paginated envelope. */
export function isPage(value: unknown): value is { items: unknown[]; total: number; limit: number; offset: number } {
  if (!value || typeof value !== 'object') return false
  const v = value as Record<string, unknown>
  return Array.isArray(v.items) && typeof v.total === 'number' && typeof v.limit === 'number' && typeof v.offset === 'number'
}
