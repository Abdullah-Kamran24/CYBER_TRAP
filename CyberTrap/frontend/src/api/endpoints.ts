import { api, ApiError, buildParams, encodeSegment, ensureJson, isPage, normalizeError } from './client'
import type {
  RiskHistoryEntry,
  Chain,
  ChatRequest,
  ChatResponse,
  Dashboard,
  DeceptionEvent,
  DeceptionEventFilters,
  DeceptionSummary,
  Device,
  Evaluation,
  EventFilters,
  EventRecord,
  Geo,
  Health,
  Investigation,
  MLResult,
  Page,
  PageParams,
  Risk,
  RiskFilters,
  Session,
  SessionFilters,
  Similarity,
  Comparison,
  Fingerprints,
  LabStatus,
  MapSummary,
  MlStatus,
  Overview,
  ReportType,
  HttpChain,
} from '../types/api'
import type {
  AuditEntry,
  AuthState,
  DeceptionAlert,
  DeceptionOverview,
  NotificationList,
  ReportSummary,
  RiskConfig,
} from '../types/api'
import type { AttackerDetail, AttackerList, LabRun } from '../types/attacker'

const PAGE_KEYS = ['limit', 'offset'] as const
const SESSION_KEYS = [...PAGE_KEYS, 'service', 'session_id', 'risk_level', 'q', 'attacker'] as const
const EVENT_KEYS = [...PAGE_KEYS, 'service', 'session_id', 'event_type', 'category', 'risk_level', 'q'] as const
const RISK_KEYS = [...PAGE_KEYS, 'service', 'session_id'] as const
const DECEPTION_EVENT_KEYS = [...PAGE_KEYS, 'session_id', 'event_type'] as const

async function get<T>(path: string, params?: Record<string, string | number>, signal?: AbortSignal): Promise<T> {
  try {
    const response = await api.get<T>(path, { params, signal })
    return ensureJson(response)
  } catch (error) {
    throw normalizeError(error)
  }
}

async function post<T>(path: string, body: unknown = {}): Promise<T> {
  try {
    const response = await api.post<T>(path, body, { headers: { 'Content-Type': 'application/json' } })
    return ensureJson(response)
  } catch (error) {
    throw normalizeError(error)
  }
}

async function getBlob(path: string, params: Record<string, string>, expected: string): Promise<Blob> {
  try {
    const response = await api.get<Blob>(path, { params, responseType: 'blob', timeout: 30_000 })
    const contentType = String(response.headers?.['content-type'] ?? '')
    if (response.status !== 200 || !contentType.includes(expected)) {
      throw new ApiError(`The server did not return ${expected}.`, 'parse', response.status)
    }
    return response.data
  } catch (error) {
    throw normalizeError(error)
  }
}

async function getPage<T>(
  path: string,
  input: object | undefined,
  allowed: readonly string[],
  signal?: AbortSignal,
): Promise<Page<T>> {
  const data = await get<Page<T>>(path, buildParams(input as Record<string, unknown> | undefined, allowed), signal)
  if (!isPage(data)) throw new ApiError('The API returned an unexpected page format.', 'parse')
  return data
}

/**
 * Fetches pages sequentially until every record (or the safety cap) is retrieved.
 * Used only where an aggregate explicitly needs the full set; the UI shows the scope.
 */
export async function fetchAllPages<T>(
  fetchPage: (params: PageParams, signal?: AbortSignal) => Promise<Page<T>>,
  options: { signal?: AbortSignal; pageSize?: number; maxRecords?: number } = {},
): Promise<{ items: T[]; total: number; complete: boolean }> {
  const pageSize = options.pageSize ?? 200
  const maxRecords = options.maxRecords ?? 2000
  const items: T[] = []
  let total = 0
  let offset = 0
  for (;;) {
    const page = await fetchPage({ limit: pageSize, offset }, options.signal)
    total = page.total
    items.push(...page.items)
    offset += page.items.length
    if (page.items.length === 0 || offset >= total || items.length >= maxRecords) break
  }
  return { items, total, complete: items.length >= total }
}

export const endpoints = {
  /* ------------------------------------------------ administrator session */

  authMe: (signal?: AbortSignal) => get<AuthState>('/auth/me', undefined, signal),

  login: (username: string, password: string) =>
    post<{ authenticated: boolean; username: string }>('/auth/login', { username, password }),

  logout: () => post<{ authenticated: boolean }>('/auth/logout'),

  auditLog: (params?: PageParams, signal?: AbortSignal) =>
    get<{ items: AuditEntry[]; total: number; limit: number; offset: number }>(
      '/audit', buildParams(params as Record<string, unknown> | undefined, PAGE_KEYS), signal,
    ),

  /* ------------------------------------------------------ notifications */

  notifications: (signal?: AbortSignal) => get<NotificationList>('/notifications', { limit: 100 }, signal),

  markNotificationsRead: (ids: number[] | 'all') =>
    post<{ updated: number }>('/notifications/read', ids === 'all' ? { all: true } : { ids }),

  clearNotifications: () => post<{ cleared: number; note: string }>('/notifications/clear'),

  /* -------------------------------------------- deception, risk, reports */

  deceptionOverview: (signal?: AbortSignal) => get<DeceptionOverview>('/deception/overview', undefined, signal),

  deceptionAlerts: (filters: { alert_type?: string; protocol?: string; source_ip?: string; limit?: number; offset?: number }, signal?: AbortSignal) =>
    getPage<DeceptionAlert>('/deception/alerts', filters, ['limit', 'offset', 'alert_type', 'protocol', 'source_ip'], signal),

  riskConfig: (signal?: AbortSignal) => get<RiskConfig>('/risk/config', undefined, signal),

  /** Before-and-after attacker risk changes, newest first (Update 5). */
  riskChanges: (limit = 20, signal?: AbortSignal) =>
    get<{ items: RiskHistoryEntry[] }>('/risk/changes', buildParams({ limit }, ['limit']), signal),

  reportSummary: (range: { from?: string; to?: string }, signal?: AbortSignal) =>
    get<ReportSummary>('/reports/summary', buildParams(range, ['from', 'to']), signal),

  reportSummaryBlob: (format: 'pdf' | 'csv', range: { from?: string; to?: string }) =>
    getBlob('/reports/summary/export', { format, ...(buildParams(range, ['from', 'to']) as Record<string, string>) },
      format === 'pdf' ? 'application/pdf' : 'text/csv'),

  labAction: (action: 'start' | 'stop' | 'refresh', target?: 'cowrie' | 'http' | 'ingress') =>
    post<{ ok: boolean; action: string; target?: string; output: string }>('/lab/actions', { action, target, confirm: true }),

  /** Health returns 503 with a JSON body when tables are missing; both are valid data. */
  async health(signal?: AbortSignal): Promise<Health> {
    try {
      const response = await api.get<Health>('/health', {
        signal,
        validateStatus: (status) => status === 200 || status === 503,
      })
      const data = ensureJson(response)
      if (!('status' in data)) throw new ApiError('Unexpected health response.', 'parse', response.status)
      return data
    } catch (error) {
      throw normalizeError(error)
    }
  },

  dashboard: (signal?: AbortSignal) => get<Dashboard>('/dashboard', undefined, signal),

  sessions: (filters?: SessionFilters, signal?: AbortSignal) =>
    getPage<Session>('/sessions', filters, SESSION_KEYS, signal),

  session: (sessionId: string, signal?: AbortSignal) =>
    get<Investigation>(`/sessions/${encodeSegment(sessionId)}`, undefined, signal),

  events: (filters?: EventFilters, signal?: AbortSignal) =>
    getPage<EventRecord>('/events', filters, EVENT_KEYS, signal),

  devices: (params?: PageParams, signal?: AbortSignal) => getPage<Device>('/devices', params, PAGE_KEYS, signal),

  geolocation: (params?: PageParams, signal?: AbortSignal) =>
    getPage<Geo>('/geolocation', params, PAGE_KEYS, signal),

  attackChains: (params?: PageParams, signal?: AbortSignal) =>
    getPage<Chain>('/attack-chains', params, PAGE_KEYS, signal),

  behavior: (params?: PageParams, signal?: AbortSignal) =>
    getPage<Similarity>('/behavior', params, PAGE_KEYS, signal),

  mlResults: (params?: PageParams, signal?: AbortSignal) =>
    getPage<MLResult>('/ml/results', params, PAGE_KEYS, signal),

  mlEvaluation: (signal?: AbortSignal) => get<Evaluation>('/ml/evaluation', undefined, signal),

  risks: (filters?: RiskFilters, signal?: AbortSignal) => getPage<Risk>('/risks', filters, RISK_KEYS, signal),

  deception: (signal?: AbortSignal) => get<DeceptionSummary>('/deception', undefined, signal),

  honeytokens: (params?: PageParams, signal?: AbortSignal) =>
    getPage<DeceptionEvent>('/honeytokens', params, PAGE_KEYS, signal),

  /** All HTTP decoy events (decoy downloads, probes, admin login attempts, honeytokens…). */
  deceptionEvents: (filters?: DeceptionEventFilters, signal?: AbortSignal) =>
    getPage<DeceptionEvent>('/deception/events', filters, DECEPTION_EVENT_KEYS, signal),

  map: (params?: PageParams, signal?: AbortSignal) => getPage<Geo>('/map', params, PAGE_KEYS, signal),

  /* ------------------------------------------------ newer endpoints (Phase 6) */

  overview: (signal?: AbortSignal) => get<Overview>('/overview', undefined, signal),

  sessionEvents: (sessionId: string, params?: PageParams, signal?: AbortSignal) =>
    getPage<EventRecord>(`/sessions/${encodeSegment(sessionId)}/events`, params, PAGE_KEYS, signal),

  compare: (a: string, b: string, signal?: AbortSignal) => get<Comparison>('/compare', { a, b }, signal),

  attackers: (signal?: AbortSignal) => get<AttackerList>('/attackers', undefined, signal),

  attacker: (id: string, signal?: AbortSignal) => get<AttackerDetail>(`/attackers/${encodeSegment(id)}`, undefined, signal),

  labRuns: (signal?: AbortSignal) => get<{ items: LabRun[]; total: number }>('/lab/runs', undefined, signal),

  labStatus: (signal?: AbortSignal) => get<LabStatus>('/lab/status', undefined, signal),

  fingerprints: (signal?: AbortSignal) => get<Fingerprints>('/fingerprints', undefined, signal),

  mlStatus: (signal?: AbortSignal) => get<MlStatus>('/ml/status', undefined, signal),

  mapSummary: (signal?: AbortSignal) => get<MapSummary>('/map/summary', undefined, signal),

  httpChains: (params?: PageParams, signal?: AbortSignal) =>
    getPage<Pick<HttpChain, 'session_id' | 'start_time' | 'end_time' | 'total_events'> & {
      service: 'HTTP'; probes: number; decoy_accesses: number; honeytoken_triggers: number; admin_logins: number
    }>('/attack-chains/http', params, PAGE_KEYS, signal),

  reports: (signal?: AbortSignal) => get<{ items: ReportType[] }>('/reports', undefined, signal),

  /** Downloads a CSV or JSON export after checking the content type. */
  async exportBlob(type: string, format: 'csv' | 'json'): Promise<Blob> {
    try {
      const response = await api.get<Blob>('/reports/export', { params: { type, format }, responseType: 'blob' })
      const contentType = String(response.headers?.['content-type'] ?? '')
      const expected = format === 'csv' ? 'text/csv' : 'application/json'
      if (response.status !== 200 || !contentType.includes(expected)) {
        throw new ApiError(`The export endpoint did not return ${format.toUpperCase()}.`, 'parse', response.status)
      }
      return response.data
    } catch (error) {
      throw normalizeError(error)
    }
  },

  /** Never retried automatically. */
  async chatbot(request: ChatRequest): Promise<ChatResponse> {
    const question = request.question.trim()
    if (question.length < 1 || question.length > 500) {
      throw new ApiError('Questions must be between 1 and 500 characters.', 'http', 400)
    }
    const body: ChatRequest = { question }
    const sid = request.session_id?.trim()
    if (sid) {
      if (sid.length > 128) throw new ApiError('Session ID must be 128 characters or fewer.', 'http', 400)
      body.session_id = sid
    }
    try {
      const response = await api.post<ChatResponse>('/chatbot', body, {
        headers: { 'Content-Type': 'application/json' },
      })
      const data = ensureJson(response)
      if (typeof data.answer !== 'string') throw new ApiError('Unexpected chatbot response.', 'parse')
      return { ...data, evidence: Array.isArray(data.evidence) ? data.evidence : [] }
    } catch (error) {
      throw normalizeError(error)
    }
  },

  /** Downloads the JSON attachment as a Blob after verifying the response. */
  async reportBlob(sessionId: string): Promise<Blob> {
    try {
      const response = await api.get<Blob>(`/reports/${encodeSegment(sessionId)}`, { responseType: 'blob' })
      const type = String(response.headers?.['content-type'] ?? '')
      if (response.status !== 200 || !type.includes('application/json')) {
        throw new ApiError('The report endpoint did not return a JSON attachment.', 'parse', response.status)
      }
      return response.data
    } catch (error) {
      if (axiosBlobError(error)) {
        const text = await (error as { response: { data: Blob } }).response.data.text().catch(() => '')
        try {
          const parsed = JSON.parse(text) as { error?: string }
          const status = (error as { response: { status: number } }).response.status
          throw new ApiError(parsed.error ?? `Report request failed with HTTP ${status}.`, 'http', status)
        } catch (inner) {
          if (inner instanceof ApiError) throw inner
        }
      }
      throw normalizeError(error)
    }
  },
}

function axiosBlobError(error: unknown): boolean {
  const response = (error as { response?: { data?: unknown } } | null)?.response
  return !!response && typeof Blob !== 'undefined' && response.data instanceof Blob
}
