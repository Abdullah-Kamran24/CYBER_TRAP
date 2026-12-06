import type { Geo } from '../types/api'

/**
 * Geography helpers for the Global Threat Map.
 * Locations are estimated network geography from GeoLite2, never a precise device location.
 */

export function normalizeName(value: string): string {
  return value
    .normalize('NFD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '')
}

/**
 * ISO 3166-1 alpha-2 → Natural Earth (world-atlas countries-110m) names.
 * Matching by code avoids differences between GeoLite2 and Natural Earth names.
 */
const ISO_TO_NE: Record<string, string[]> = {
  AE: ['United Arab Emirates'], AF: ['Afghanistan'], AL: ['Albania'], AM: ['Armenia'], AO: ['Angola'],
  AQ: ['Antarctica'], AR: ['Argentina'], AT: ['Austria'], AU: ['Australia'], AZ: ['Azerbaijan'],
  BA: ['Bosnia and Herz.', 'Bosnia and Herzegovina'], BD: ['Bangladesh'], BE: ['Belgium'], BF: ['Burkina Faso'],
  BG: ['Bulgaria'], BI: ['Burundi'], BJ: ['Benin'], BN: ['Brunei'], BO: ['Bolivia'], BR: ['Brazil'],
  BS: ['Bahamas'], BT: ['Bhutan'], BW: ['Botswana'], BY: ['Belarus'], BZ: ['Belize'], CA: ['Canada'],
  CD: ['Dem. Rep. Congo', 'Democratic Republic of the Congo'], CF: ['Central African Rep.', 'Central African Republic'],
  CG: ['Congo', 'Republic of the Congo'], CH: ['Switzerland'], CI: ["Côte d'Ivoire", 'Ivory Coast'], CL: ['Chile'],
  CM: ['Cameroon'], CN: ['China'], CO: ['Colombia'], CR: ['Costa Rica'], CU: ['Cuba'], CY: ['Cyprus'],
  CZ: ['Czechia', 'Czech Rep.', 'Czech Republic'], DE: ['Germany'], DJ: ['Djibouti'], DK: ['Denmark'],
  DO: ['Dominican Rep.', 'Dominican Republic'], DZ: ['Algeria'], EC: ['Ecuador'], EE: ['Estonia'], EG: ['Egypt'],
  EH: ['W. Sahara', 'Western Sahara'], ER: ['Eritrea'], ES: ['Spain'], ET: ['Ethiopia'], FI: ['Finland'],
  FJ: ['Fiji'], FK: ['Falkland Is.', 'Falkland Islands'], FR: ['France'], GA: ['Gabon'], GB: ['United Kingdom'],
  GE: ['Georgia'], GH: ['Ghana'], GL: ['Greenland'], GM: ['Gambia'], GN: ['Guinea'], GQ: ['Eq. Guinea', 'Equatorial Guinea'],
  GR: ['Greece'], GT: ['Guatemala'], GW: ['Guinea-Bissau'], GY: ['Guyana'], HN: ['Honduras'], HR: ['Croatia'],
  HT: ['Haiti'], HU: ['Hungary'], ID: ['Indonesia'], IE: ['Ireland'], IL: ['Israel'], IN: ['India'], IQ: ['Iraq'],
  IR: ['Iran'], IS: ['Iceland'], IT: ['Italy'], JM: ['Jamaica'], JO: ['Jordan'], JP: ['Japan'], KE: ['Kenya'],
  KG: ['Kyrgyzstan'], KH: ['Cambodia'], KP: ['North Korea'], KR: ['South Korea'], KW: ['Kuwait'], KZ: ['Kazakhstan'],
  LA: ['Laos'], LB: ['Lebanon'], LK: ['Sri Lanka'], LR: ['Liberia'], LS: ['Lesotho'], LT: ['Lithuania'],
  LU: ['Luxembourg'], LV: ['Latvia'], LY: ['Libya'], MA: ['Morocco'], MD: ['Moldova'], ME: ['Montenegro'],
  MG: ['Madagascar'], MK: ['Macedonia', 'North Macedonia'], ML: ['Mali'], MM: ['Myanmar'], MN: ['Mongolia'],
  MR: ['Mauritania'], MW: ['Malawi'], MX: ['Mexico'], MY: ['Malaysia'], MZ: ['Mozambique'], NA: ['Namibia'],
  NC: ['New Caledonia'], NE: ['Niger'], NG: ['Nigeria'], NI: ['Nicaragua'], NL: ['Netherlands'], NO: ['Norway'],
  NP: ['Nepal'], NZ: ['New Zealand'], OM: ['Oman'], PA: ['Panama'], PE: ['Peru'], PG: ['Papua New Guinea'],
  PH: ['Philippines'], PK: ['Pakistan'], PL: ['Poland'], PR: ['Puerto Rico'], PS: ['Palestine'], PT: ['Portugal'],
  PY: ['Paraguay'], QA: ['Qatar'], RO: ['Romania'], RS: ['Serbia'], RU: ['Russia'], RW: ['Rwanda'],
  SA: ['Saudi Arabia'], SB: ['Solomon Is.', 'Solomon Islands'], SD: ['Sudan'], SE: ['Sweden'], SI: ['Slovenia'],
  SK: ['Slovakia'], SL: ['Sierra Leone'], SN: ['Senegal'], SO: ['Somalia'], SR: ['Suriname'],
  SS: ['S. Sudan', 'South Sudan'], SV: ['El Salvador'], SY: ['Syria'], SZ: ['eSwatini', 'Eswatini', 'Swaziland'],
  TD: ['Chad'], TF: ['Fr. S. Antarctic Lands'], TG: ['Togo'], TH: ['Thailand'], TJ: ['Tajikistan'],
  TL: ['Timor-Leste'], TM: ['Turkmenistan'], TN: ['Tunisia'], TR: ['Turkey', 'Türkiye'], TT: ['Trinidad and Tobago'],
  TW: ['Taiwan'], TZ: ['Tanzania'], UA: ['Ukraine'], UG: ['Uganda'], US: ['United States of America', 'United States'],
  UY: ['Uruguay'], UZ: ['Uzbekistan'], VE: ['Venezuela'], VN: ['Vietnam', 'Viet Nam'], VU: ['Vanuatu'],
  XK: ['Kosovo'], YE: ['Yemen'], ZA: ['South Africa'], ZM: ['Zambia'], ZW: ['Zimbabwe'],
}

/** Candidate normalised map names for a geolocation record. */
export function mapNameCandidates(geo: Pick<Geo, 'country' | 'country_code'>): string[] {
  const out = new Set<string>()
  const code = geo.country_code?.toUpperCase()
  if (code && ISO_TO_NE[code]) ISO_TO_NE[code].forEach((n) => out.add(normalizeName(n)))
  if (geo.country) out.add(normalizeName(geo.country))
  return [...out]
}

export function hasCoordinates(geo: Pick<Geo, 'latitude' | 'longitude'>): boolean {
  const { latitude: lat, longitude: lon } = geo
  return (
    typeof lat === 'number' && typeof lon === 'number' && Number.isFinite(lat) && Number.isFinite(lon) &&
    lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180
  )
}

export interface CountryAggregate {
  key: string
  country: string
  code: string | null
  count: number
  sources: number
  candidates: string[]
}

/** Session counts per estimated country. Records without a country are excluded. */
export function aggregateCountries(geos: Geo[]): CountryAggregate[] {
  const map = new Map<string, CountryAggregate & { ips: Set<string> }>()
  for (const g of geos) {
    if (!g.country && !g.country_code) continue
    const key = (g.country_code || g.country || '').toUpperCase()
    let entry = map.get(key)
    if (!entry) {
      entry = {
        key,
        country: g.country || g.country_code || 'Unknown',
        code: g.country_code ?? null,
        count: 0,
        sources: 0,
        candidates: mapNameCandidates(g),
        ips: new Set(),
      }
      map.set(key, entry)
    }
    entry.count += 1
    if (g.source_ip) entry.ips.add(g.source_ip)
  }
  return [...map.values()]
    .map(({ ips, ...rest }) => ({ ...rest, sources: ips.size }))
    .sort((a, b) => b.count - a.count || a.country.localeCompare(b.country))
}

export interface CountedItem {
  label: string
  count: number
}

export function topBy(geos: Geo[], pick: (g: Geo) => string | null | undefined, limit = 5): CountedItem[] {
  const counts = new Map<string, number>()
  for (const g of geos) {
    const label = pick(g)
    if (!label) continue
    counts.set(label, (counts.get(label) ?? 0) + 1)
  }
  return [...counts.entries()]
    .map(([label, count]) => ({ label, count }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
    .slice(0, limit)
}

export function organizationLabel(g: Geo): string | null {
  if (!g.organization && !g.asn) return null
  const asn = g.asn !== null && g.asn !== undefined && g.asn !== '' ? `AS${String(g.asn).replace(/^AS/i, '')}` : null
  return [asn, g.organization].filter(Boolean).join(' · ')
}

/** Groups coincident points so markers at identical coordinates are drawn once. */
export interface PointGroup {
  key: string
  latitude: number
  longitude: number
  accuracyKm: number | null
  records: Geo[]
}

export function groupPoints(geos: Geo[]): PointGroup[] {
  const groups = new Map<string, PointGroup>()
  for (const g of geos) {
    if (!hasCoordinates(g)) continue
    const lat = g.latitude as number
    const lon = g.longitude as number
    const key = `${lat.toFixed(3)},${lon.toFixed(3)}`
    let group = groups.get(key)
    if (!group) {
      group = { key, latitude: lat, longitude: lon, accuracyKm: null, records: [] }
      groups.set(key, group)
    }
    group.records.push(g)
    if (typeof g.accuracy_radius === 'number' && g.accuracy_radius > 0) {
      group.accuracyKm = Math.max(group.accuracyKm ?? 0, g.accuracy_radius)
    }
  }
  return [...groups.values()].sort((a, b) => b.records.length - a.records.length)
}

/** Kilometres → metres for Leaflet circles. */
export function kmToMeters(km: number | null | undefined): number | null {
  return typeof km === 'number' && Number.isFinite(km) && km > 0 ? km * 1000 : null
}

/* ------------------------------------------------------------------ colour */

export const EMPTY_FILL = '#DCE4F0'
const STOPS: [number, string][] = [
  [0, '#F6D3DA'],
  [0.35, '#EEA6B4'],
  [0.7, '#E76F83'],
  [1, '#C8435C'],
]

function hexToRgb(hex: string): [number, number, number] {
  const n = parseInt(hex.slice(1), 16)
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255]
}

/** Sequential heat colour for 0..1 (logarithmic input expected). */
export function heatColor(t: number): string {
  const x = Math.max(0, Math.min(1, t))
  for (let i = 1; i < STOPS.length; i++) {
    const [p1, c1] = STOPS[i]
    const [p0, c0] = STOPS[i - 1]
    if (x <= p1) {
      const f = (x - p0) / (p1 - p0 || 1)
      const a = hexToRgb(c0)
      const b = hexToRgb(c1)
      const mix = a.map((v, j) => Math.round(v + (b[j] - v) * f))
      return `rgb(${mix[0]} ${mix[1]} ${mix[2]})`
    }
  }
  return STOPS[STOPS.length - 1][1]
}

/** ip_type values that mean "no public geography by design" (from backend ip_geolocation.classify_ip). */
const NON_PUBLIC_TYPES = new Set([
  'private or reserved',
  'loopback',
  'link local',
  'multicast',
  'documentation (reserved)',
  'shared address space (cgnat)',
  'non public',
])

/** True only for addresses the backend classified as non-public (private, loopback, CGNAT…). */
export function isNonPublicIp(geo: Pick<Geo, 'ip_type'>): boolean {
  return typeof geo.ip_type === 'string' && NON_PUBLIC_TYPES.has(geo.ip_type.trim().toLowerCase())
}

export interface GeoBreakdown {
  /** Private, loopback, link-local, CGNAT, documentation and other non-public addresses. */
  nonPublic: number
  /** Public IPs that have an estimated location with valid coordinates. */
  publicMapped: number
  /** Public IPs where GeoLite2 returned no estimate or incomplete coordinates. */
  publicWithoutEstimate: number
  /** Missing or invalid IP, or an IP type this console does not recognise. */
  unknown: number
}

/** Splits geolocation records by IP class without guessing: a public IP is never counted as private. */
export function geoBreakdown(geos: Geo[]): GeoBreakdown {
  const result: GeoBreakdown = { nonPublic: 0, publicMapped: 0, publicWithoutEstimate: 0, unknown: 0 }
  for (const geo of geos) {
    if (isNonPublicIp(geo)) result.nonPublic += 1
    else if (geo.ip_type === 'Public') {
      if (geo.geo_status === 'Estimated' && hasCoordinates(geo)) result.publicMapped += 1
      else result.publicWithoutEstimate += 1
    } else result.unknown += 1
  }
  return result
}
