import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useCallback, useState } from 'react'
import { endpoints, fetchAllPages } from '../api/endpoints'
import type { DeceptionEventFilters, EventFilters, PageParams, RiskFilters, SessionFilters } from '../types/api'
import { usePreferences } from './usePreferences'

export const queryKeys = {
  health: ['health'] as const,
  dashboard: ['dashboard'] as const,
  sessions: (filters: SessionFilters) => ['sessions', filters] as const,
  session: (id: string) => ['session', id] as const,
  events: (filters: EventFilters) => ['events', filters] as const,
  devices: (params: PageParams) => ['devices', params] as const,
  geolocation: (params: PageParams) => ['geolocation', params] as const,
  geolocationAll: ['geolocation', 'all'] as const,
  attackChains: (params: PageParams) => ['attack-chains', params] as const,
  behavior: (params: PageParams) => ['behavior', params] as const,
  mlResults: (params: PageParams) => ['ml-results', params] as const,
  mlResultsAll: ['ml-results', 'all'] as const,
  mlEvaluation: ['ml-evaluation'] as const,
  risks: (filters: RiskFilters) => ['risks', filters] as const,
  deception: ['deception'] as const,
  honeytokens: (params: PageParams) => ['honeytokens', params] as const,
  deceptionEvents: (filters: DeceptionEventFilters) => ['deception-events', filters] as const,
  map: (params: PageParams) => ['map', params] as const,
  mapAll: ['map', 'all'] as const,
  overview: ['overview'] as const,
  attackers: ['attackers'] as const,
  attacker: (id: string) => ['attacker', id] as const,
  labRuns: ['lab-runs'] as const,
  labStatus: ['lab-status'] as const,
  fingerprints: ['fingerprints'] as const,
  mlStatus: ['ml-status'] as const,
  mapSummary: ['map-summary'] as const,
  compare: (a: string, b: string) => ['compare', a, b] as const,
  httpChains: (params: PageParams) => ['http-chains', params] as const,
  reports: ['reports'] as const,
  auth: ['auth'] as const,
  notifications: ['notifications'] as const,
  deceptionOverview: ['deception-overview'] as const,
  deceptionAlerts: (filters: object) => ['deception-alerts', filters] as const,
  riskConfig: ['risk-config'] as const,
  reportSummary: (range: object) => ['report-summary', range] as const,
  audit: (params: PageParams) => ['audit', params] as const,
}

/** Query-key prefixes refreshed when the live stream reports new data. */
export const LIVE_REFRESH_PREFIXES = [
  'dashboard', 'overview', 'sessions', 'events', 'session', 'risks', 'attack-chains', 'http-chains', 'ml-results',
  'ml-status', 'attackers', 'attacker', 'deception', 'deception-events', 'honeytokens',
  'behavior', 'devices', 'fingerprints', 'geolocation', 'map', 'map-summary', 'lab-runs',
  'deception-overview', 'deception-alerts', 'report-summary',
] as const

/**
 * Poll interval from preferences. TanStack Query pauses interval refetches
 * while the tab is hidden (refetchIntervalInBackground defaults to false).
 */
export function usePollInterval(): number | false {
  const { preferences } = usePreferences()
  return preferences.pollingPaused ? false : preferences.refreshSeconds * 1000
}

const polled = (interval: number | false) => ({
  refetchInterval: interval,
  refetchIntervalInBackground: false,
})

/* ---------------------------------------------------------- polled queries */

export function useHealth() {
  const interval = usePollInterval()
  return useQuery({
    queryKey: queryKeys.health,
    queryFn: ({ signal }) => endpoints.health(signal),
    ...polled(interval),
  })
}

export function useDashboard() {
  const interval = usePollInterval()
  return useQuery({
    queryKey: queryKeys.dashboard,
    queryFn: ({ signal }) => endpoints.dashboard(signal),
    ...polled(interval),
  })
}

export function useSessions(filters: SessionFilters, options: { poll?: boolean } = {}) {
  const interval = usePollInterval()
  return useQuery({
    queryKey: queryKeys.sessions(filters),
    queryFn: ({ signal }) => endpoints.sessions(filters, signal),
    placeholderData: keepPreviousData,
    ...polled(options.poll === false ? false : interval),
  })
}

export function useEvents(filters: EventFilters, options: { poll?: boolean } = {}) {
  const interval = usePollInterval()
  return useQuery({
    queryKey: queryKeys.events(filters),
    queryFn: ({ signal }) => endpoints.events(filters, signal),
    placeholderData: keepPreviousData,
    ...polled(options.poll === false ? false : interval),
  })
}

export function useRisks(filters: RiskFilters) {
  const interval = usePollInterval()
  return useQuery({
    queryKey: queryKeys.risks(filters),
    queryFn: ({ signal }) => endpoints.risks(filters, signal),
    placeholderData: keepPreviousData,
    ...polled(interval),
  })
}

export function useDeception() {
  const interval = usePollInterval()
  return useQuery({
    queryKey: queryKeys.deception,
    queryFn: ({ signal }) => endpoints.deception(signal),
    ...polled(interval),
  })
}

export function useHoneytokens(params: PageParams) {
  const interval = usePollInterval()
  return useQuery({
    queryKey: queryKeys.honeytokens(params),
    queryFn: ({ signal }) => endpoints.honeytokens(params, signal),
    placeholderData: keepPreviousData,
    ...polled(interval),
  })
}

export function useDeceptionEvents(filters: DeceptionEventFilters) {
  const interval = usePollInterval()
  return useQuery({
    queryKey: queryKeys.deceptionEvents(filters),
    queryFn: ({ signal }) => endpoints.deceptionEvents(filters, signal),
    placeholderData: keepPreviousData,
    ...polled(interval),
  })
}

/* -------------------------------------------- on-demand / manual refresh */

export function useInvestigation(sessionId: string | undefined) {
  return useQuery({
    queryKey: queryKeys.session(sessionId ?? ''),
    queryFn: ({ signal }) => endpoints.session(sessionId as string, signal),
    enabled: !!sessionId,
  })
}

export function useDevices(params: PageParams) {
  return useQuery({
    queryKey: queryKeys.devices(params),
    queryFn: ({ signal }) => endpoints.devices(params, signal),
    placeholderData: keepPreviousData,
  })
}

export function useGeolocation(params: PageParams) {
  return useQuery({
    queryKey: queryKeys.geolocation(params),
    queryFn: ({ signal }) => endpoints.geolocation(params, signal),
    placeholderData: keepPreviousData,
  })
}

/** Full geolocation set (capped at 2000 rows) for map aggregates. */
export function useAllGeolocation() {
  return useQuery({
    queryKey: queryKeys.geolocationAll,
    queryFn: ({ signal }) => fetchAllPages((p, s) => endpoints.geolocation(p, s), { signal }),
  })
}

export function useAllMapPoints() {
  return useQuery({
    queryKey: queryKeys.mapAll,
    queryFn: ({ signal }) => fetchAllPages((p, s) => endpoints.map(p, s), { signal }),
  })
}

export function useAttackChains(params: PageParams) {
  return useQuery({
    queryKey: queryKeys.attackChains(params),
    queryFn: ({ signal }) => endpoints.attackChains(params, signal),
    placeholderData: keepPreviousData,
  })
}

export function useBehavior(params: PageParams) {
  return useQuery({
    queryKey: queryKeys.behavior(params),
    queryFn: ({ signal }) => endpoints.behavior(params, signal),
    placeholderData: keepPreviousData,
  })
}

export function useMlResults(params: PageParams) {
  return useQuery({
    queryKey: queryKeys.mlResults(params),
    queryFn: ({ signal }) => endpoints.mlResults(params, signal),
    placeholderData: keepPreviousData,
  })
}

export function useMlEvaluation() {
  return useQuery({
    queryKey: queryKeys.mlEvaluation,
    queryFn: ({ signal }) => endpoints.mlEvaluation(signal),
  })
}

/* -------------------------------------------------------------- pagination */

export function usePagination(pageSize = 25) {
  const [offset, setOffset] = useState(0)
  const [limit, setLimit] = useState(pageSize)
  const reset = useCallback(() => setOffset(0), [])
  const changeLimit = useCallback((next: number) => {
    setLimit(next)
    setOffset(0)
  }, [])
  return { offset, limit, setOffset, setLimit: changeLimit, reset, params: { limit, offset } }
}

/* ------------------------------------------------- newer endpoints (Phase 6) */

export function useOverview() {
  const interval = usePollInterval()
  return useQuery({ queryKey: queryKeys.overview, queryFn: ({ signal }) => endpoints.overview(signal), ...polled(interval) })
}

export function useAttackers() {
  const interval = usePollInterval()
  return useQuery({ queryKey: queryKeys.attackers, queryFn: ({ signal }) => endpoints.attackers(signal), ...polled(interval) })
}

export function useAttacker(id: string | undefined) {
  return useQuery({
    queryKey: queryKeys.attacker(id ?? ''),
    queryFn: ({ signal }) => endpoints.attacker(id as string, signal),
    enabled: !!id,
  })
}

export function useLabRuns() {
  const interval = usePollInterval()
  return useQuery({ queryKey: queryKeys.labRuns, queryFn: ({ signal }) => endpoints.labRuns(signal), ...polled(interval) })
}

export function useLabStatus() {
  const interval = usePollInterval()
  return useQuery({ queryKey: queryKeys.labStatus, queryFn: ({ signal }) => endpoints.labStatus(signal), ...polled(interval) })
}

export function useFingerprints() {
  return useQuery({ queryKey: queryKeys.fingerprints, queryFn: ({ signal }) => endpoints.fingerprints(signal) })
}

export function useMlStatus() {
  return useQuery({ queryKey: queryKeys.mlStatus, queryFn: ({ signal }) => endpoints.mlStatus(signal) })
}

export function useMapSummary() {
  return useQuery({ queryKey: queryKeys.mapSummary, queryFn: ({ signal }) => endpoints.mapSummary(signal) })
}

export function useComparison(a: string | undefined, b: string | undefined) {
  return useQuery({
    queryKey: queryKeys.compare(a ?? '', b ?? ''),
    queryFn: ({ signal }) => endpoints.compare(a as string, b as string, signal),
    enabled: !!a && !!b && a !== b,
  })
}

export function useHttpChains(params: PageParams) {
  return useQuery({
    queryKey: queryKeys.httpChains(params),
    queryFn: ({ signal }) => endpoints.httpChains(params, signal),
    placeholderData: keepPreviousData,
  })
}

export function useReports() {
  return useQuery({ queryKey: queryKeys.reports, queryFn: ({ signal }) => endpoints.reports(signal) })
}

/* ------------------------------------------- deception, risk config, reports */

export function useDeceptionOverview() {
  const interval = usePollInterval()
  return useQuery({ queryKey: queryKeys.deceptionOverview, queryFn: ({ signal }) => endpoints.deceptionOverview(signal), ...polled(interval) })
}

export function useDeceptionAlerts(filters: { alert_type?: string; protocol?: string; limit?: number; offset?: number }) {
  const interval = usePollInterval()
  return useQuery({
    queryKey: queryKeys.deceptionAlerts(filters),
    queryFn: ({ signal }) => endpoints.deceptionAlerts(filters, signal),
    placeholderData: keepPreviousData,
    ...polled(interval),
  })
}

export function useRiskConfig() {
  return useQuery({ queryKey: queryKeys.riskConfig, queryFn: ({ signal }) => endpoints.riskConfig(signal), staleTime: 60_000 })
}

export function useRiskChanges(limit = 20) {
  const interval = usePollInterval()
  return useQuery({ queryKey: ['risk-changes', limit], queryFn: ({ signal }) => endpoints.riskChanges(limit, signal), ...polled(interval) })
}

export function useReportSummary(range: { from?: string; to?: string }) {
  return useQuery({ queryKey: queryKeys.reportSummary(range), queryFn: ({ signal }) => endpoints.reportSummary(range, signal) })
}

export function useAuditLog(params: PageParams) {
  return useQuery({
    queryKey: queryKeys.audit(params),
    queryFn: ({ signal }) => endpoints.auditLog(params, signal),
    placeholderData: keepPreviousData,
  })
}
