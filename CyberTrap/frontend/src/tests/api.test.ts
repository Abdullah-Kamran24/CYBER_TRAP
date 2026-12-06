import { describe, expect, it } from 'vitest'
import { AxiosError, AxiosHeaders, type AxiosResponse } from 'axios'
import { ApiError, buildParams, encodeSegment, ensureJson, isPage, normalizeError } from '../api/client'
import { fetchAllPages } from '../api/endpoints'
import { detailsSummary, formatDateTime, formatElapsed, formatPercent, formatSigned, normalizeDetails, normalizeReasons, parseTime, toDisplayText } from '../utils/format'
import { reportFilename, safeFilenamePart } from '../utils/download'
import { validatePreferences, DEFAULT_PREFERENCES } from '../hooks/usePreferences'
import { aggregateCountries, groupPoints, hasCoordinates, kmToMeters, mapNameCandidates } from '../utils/geo'
import type { Geo } from '../types/api'

function response<T>(data: T, status = 200, contentType = 'application/json'): AxiosResponse<T> {
  return { data, status, statusText: '', headers: { 'content-type': contentType }, config: { headers: new AxiosHeaders() } }
}

describe('API envelope decoding', () => {
  it('recognises the paginated envelope', () => {
    expect(isPage({ items: [], total: 0, limit: 50, offset: 0 })).toBe(true)
    expect(isPage({ items: {}, total: 0, limit: 50, offset: 0 })).toBe(false)
    expect(isPage(null)).toBe(false)
  })

  it('rejects HTML returned instead of JSON (proxy misconfiguration)', () => {
    expect(() => ensureJson(response('<!doctype html><html></html>', 200, 'text/html'))).toThrow(ApiError)
  })

  it('accepts JSON objects', () => {
    expect(ensureJson(response({ ok: 1 }))).toEqual({ ok: 1 })
  })
})

describe('error normalisation', () => {
  it('uses the backend error field', () => {
    const err = new AxiosError('fail', 'ERR_BAD_REQUEST', undefined, undefined, response({ error: 'Session not found' }, 404))
    const normalized = normalizeError(err)
    expect(normalized.message).toBe('Session not found')
    expect(normalized.status).toBe(404)
    expect(normalized.transient).toBe(false)
  })

  it('treats network errors as transient and 4xx as permanent', () => {
    expect(normalizeError(new AxiosError('Network Error', 'ERR_NETWORK')).kind).toBe('network')
    expect(normalizeError(new AxiosError('Network Error', 'ERR_NETWORK')).transient).toBe(true)
    expect(normalizeError(new AxiosError('timeout', 'ECONNABORTED')).kind).toBe('timeout')
  })

  it('reports 503 schema problems without retrying', () => {
    const err = new AxiosError('x', 'ERR_BAD_RESPONSE', undefined, undefined, response({ error: 'Database unavailable or schema incomplete.' }, 503))
    const normalized = normalizeError(err)
    expect(normalized.status).toBe(503)
    expect(normalized.transient).toBe(false)
  })
})

describe('query parameters', () => {
  it('drops unsupported and empty filters', () => {
    expect(buildParams({ service: 'SSH', risk_level: 'High', foo: 'bar', session_id: '  ' }, ['service', 'session_id'])).toEqual({ service: 'SSH' })
  })

  it('clamps limit and offset to the API range', () => {
    expect(buildParams({ limit: 999, offset: -5 }, ['limit', 'offset'])).toEqual({ limit: 200, offset: 0 })
  })

  it('URL-encodes session IDs for path segments', () => {
    expect(encodeSegment('a/b c?d')).toBe('a%2Fb%20c%3Fd')
  })
})

describe('pagination helper', () => {
  it('fetches every page until total', async () => {
    const all = Array.from({ length: 450 }, (_, i) => i)
    const result = await fetchAllPages(async ({ limit = 200, offset = 0 }) => ({ items: all.slice(offset, offset + limit), total: all.length, limit, offset }))
    expect(result.items).toHaveLength(450)
    expect(result.complete).toBe(true)
  })

  it('respects the safety cap and marks the result incomplete', async () => {
    const result = await fetchAllPages(async ({ limit = 200, offset = 0 }) => ({ items: Array(limit).fill(offset), total: 10_000, limit, offset }), { maxRecords: 400 })
    expect(result.items).toHaveLength(400)
    expect(result.complete).toBe(false)
  })
})

describe('formatting: null vs zero', () => {
  it('keeps zero as zero and null as missing', () => {
    expect(toDisplayText(0)).toBe('0')
    expect(toDisplayText(null)).toBe('—')
    expect(formatPercent(0)).toBe('0.0%')
    expect(formatPercent(null)).toBe('—')
  })

  it('multiplies evaluation fractions but not similarity percentages', () => {
    expect(formatPercent(0.7533, { fraction: true })).toBe('75.3%')
    expect(formatPercent(75.3)).toBe('75.3%')
  })

  it('formats signed decision scores', () => {
    expect(formatSigned(-0.06631)).toBe('−0.0663')
    expect(formatSigned(0.12)).toBe('+0.1200')
    expect(formatSigned(null)).toBe('—')
  })

  it('parses UTC timestamps and formats in UTC', () => {
    expect(parseTime('2026-11-28T13:07:17.285966+00:00')).toBe(Date.UTC(2026, 10, 28, 13, 7, 17, 285))
    expect(formatDateTime('2026-11-28T13:07:17+00:00', 'utc')).toBe('2026-11-28 13:07:17 UTC')
    expect(formatDateTime(null, 'utc')).toBe('Not available')
  })

  it('computes elapsed time from the first event', () => {
    expect(formatElapsed('2026-11-27T19:05:56.309+00:00', '2026-11-27T19:08:28.977+00:00')).toBe('+00:02:32.668')
  })

  it('normalises reasons from arrays, JSON strings and text', () => {
    expect(normalizeReasons(['a', 'b'])).toEqual(['a', 'b'])
    expect(normalizeReasons('["x"]')).toEqual(['x'])
    expect(normalizeReasons('plain')).toEqual(['plain'])
    expect(normalizeReasons(null)).toEqual([])
  })

  it('normalises details and redacts secrets', () => {
    expect(normalizeDetails({ token_id: 'T1' })).toEqual({ token_id: 'T1' })
    expect(normalizeDetails('{"a":1}')).toEqual({ a: 1 })
    expect(detailsSummary({ password: 'hunter2', filename: 'f.txt' })).toBe('Password: [redacted] · Filename: f.txt')
    expect(detailsSummary({})).toBe('No details recorded')
  })
})

describe('downloads', () => {
  it('builds safe filenames', () => {
    expect(safeFilenamePart('../../etc/passwd')).toBe('etc_passwd')
    expect(reportFilename('HTTP_abc', new Date('2026-11-28T00:00:00Z'))).toBe('cybertrap-investigation-HTTP_abc-2026-11-28.json')
  })
})

describe('preferences validation', () => {
  it('falls back to defaults for invalid stored values', () => {
    expect(validatePreferences({ refreshSeconds: 7, timeZone: 'mars', pollingPaused: 'yes' })).toEqual(DEFAULT_PREFERENCES)
    expect(validatePreferences({ refreshSeconds: 30, timeZone: 'utc' }).refreshSeconds).toBe(30)
  })
})

describe('geography helpers', () => {
  const geo = (over: Partial<Geo>): Geo => ({
    session_id: 's', source_ip: '203.0.113.5', ip_type: 'Public', country: null, country_code: null, region: null, city: null,
    latitude: null, longitude: null, accuracy_radius: null, asn: null, organization: null, geo_status: 'Estimated',
    asn_status: null, provider: null, lookup_time: null, ...over,
  })

  it('treats 0 as a valid coordinate', () => {
    expect(hasCoordinates({ latitude: 0, longitude: 0 })).toBe(true)
    expect(hasCoordinates({ latitude: null, longitude: 0 })).toBe(false)
    expect(hasCoordinates({ latitude: 91, longitude: 0 })).toBe(false)
  })

  it('maps ISO codes to Natural Earth names', () => {
    expect(mapNameCandidates({ country: 'United States', country_code: 'US' })).toContain('unitedstatesofamerica')
  })

  it('aggregates countries and groups coincident points', () => {
    const rows = [
      geo({ session_id: 'a', country: 'Germany', country_code: 'DE', latitude: 51, longitude: 9, accuracy_radius: 100 }),
      geo({ session_id: 'b', country: 'Germany', country_code: 'DE', latitude: 51, longitude: 9, source_ip: '203.0.113.6' }),
      geo({ session_id: 'c', geo_status: 'Non public IP' }),
    ]
    expect(aggregateCountries(rows)).toMatchObject([{ key: 'DE', count: 2, sources: 2 }])
    const groups = groupPoints(rows)
    expect(groups).toHaveLength(1)
    expect(groups[0].records).toHaveLength(2)
    expect(kmToMeters(groups[0].accuracyKm)).toBe(100_000)
  })
})
