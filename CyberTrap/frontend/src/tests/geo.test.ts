import { describe, expect, it } from 'vitest'
import { geoBreakdown, isNonPublicIp } from '../utils/geo'
import type { Geo } from '../types/api'

function geo(over: Partial<Geo>): Geo {
  return {
    session_id: 's', source_ip: '203.0.113.5', ip_type: 'Public', country: null, country_code: null, region: null,
    city: null, latitude: null, longitude: null, accuracy_radius: null, asn: null, organization: null,
    geo_status: 'Estimated', asn_status: null, provider: null, lookup_time: null, ...over,
  }
}

describe('Private / non-public metric', () => {
  it('counts only addresses the backend classified as non-public', () => {
    expect(isNonPublicIp({ ip_type: 'Private or reserved' })).toBe(true)
    expect(isNonPublicIp({ ip_type: 'Shared address space (CGNAT)' })).toBe(true)
    expect(isNonPublicIp({ ip_type: 'Loopback' })).toBe(true)
    expect(isNonPublicIp({ ip_type: 'Public' })).toBe(false)
    expect(isNonPublicIp({ ip_type: null })).toBe(false)
  })

  it('never counts a public IP without coordinates as private', () => {
    const breakdown = geoBreakdown([
      geo({ ip_type: 'Private or reserved', geo_status: 'Non public IP' }),
      geo({ ip_type: 'Public', geo_status: 'Estimated', latitude: 51, longitude: 9 }),
      geo({ ip_type: 'Public', geo_status: 'Not found' }),
      geo({ ip_type: 'Public', geo_status: 'Country only' }),
      geo({ ip_type: 'Invalid or unavailable', geo_status: 'Non public IP' }),
    ])
    expect(breakdown).toEqual({ nonPublic: 1, publicMapped: 1, publicWithoutEstimate: 2, unknown: 1 })
  })
})
