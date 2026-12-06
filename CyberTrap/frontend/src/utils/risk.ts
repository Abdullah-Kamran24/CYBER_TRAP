/**
 * Risk display helpers. The backend's risk_level is authoritative; these helpers
 * only normalise labels and colours for display. They never recalculate a score.
 */

export type RiskKey = 'low' | 'medium' | 'high' | 'critical' | 'unassessed'

export const RISK_ORDER: RiskKey[] = ['critical', 'high', 'medium', 'low', 'unassessed']

export const RISK_LABEL: Record<RiskKey, string> = {
  low: 'Low',
  medium: 'Medium',
  high: 'High',
  critical: 'Critical',
  unassessed: 'Unassessed',
}

export const RISK_COLOR: Record<RiskKey, string> = {
  // Mid tones readable on the dark SOC theme and on the optional light theme (also used for chart marks).
  low: '#16A34A',
  medium: '#D97706',
  high: '#EA580C',
  critical: '#E11D48',
  unassessed: '#7D8FA9',
}

/**
 * Documented score bands (backend/detection/risk_config.py; used for legends and
 * explanations, never to reclassify a stored level).
 */
export const RISK_BANDS: { key: Exclude<RiskKey, 'unassessed'>; min: number; max: number }[] = [
  { key: 'low', min: 0, max: 20 },
  { key: 'medium', min: 21, max: 40 },
  { key: 'high', min: 41, max: 70 },
  { key: 'critical', min: 71, max: 100 },
]

/** The value the API filter expects (database values are capitalised). */
export const RISK_FILTER_VALUES = ['Critical', 'High', 'Medium', 'Low'] as const

export function riskKey(level: unknown): RiskKey {
  if (typeof level !== 'string') return 'unassessed'
  const v = level.trim().toLowerCase()
  if (v === 'low' || v === 'medium' || v === 'high' || v === 'critical') return v
  return 'unassessed'
}

export function riskLabel(level: unknown): string {
  return RISK_LABEL[riskKey(level)]
}

export function riskColor(level: unknown): string {
  return RISK_COLOR[riskKey(level)]
}

/** Scores are capped at 100 for display bars. Null stays null (unassessed). */
export function capScore(score: unknown): number | null {
  if (typeof score !== 'number' || !Number.isFinite(score)) return null
  return Math.max(0, Math.min(100, score))
}

/** True when rule + ML points exceeded 100 before the backend capped the total. */
export function wasCapped(ruleScore: unknown, mlPoints: unknown): boolean {
  const rule = typeof ruleScore === 'number' ? ruleScore : 0
  const ml = typeof mlPoints === 'number' ? mlPoints : 0
  return rule + ml > 100
}

export type ScoreDirection = 'unusual' | 'typical' | 'boundary' | 'unknown'

/** Isolation Forest decision_score: negative = unusual relative to training data. */
export function scoreDirection(score: unknown): ScoreDirection {
  if (typeof score !== 'number' || !Number.isFinite(score)) return 'unknown'
  if (score < 0) return 'unusual'
  if (score > 0) return 'typical'
  return 'boundary'
}

export function similarityKey(level: unknown): 'strong' | 'moderate' | 'weak' | 'unknown' {
  if (typeof level !== 'string') return 'unknown'
  const v = level.toLowerCase()
  if (v.includes('high') || v.includes('strong') || v.includes('very')) return 'strong'
  if (v.includes('medium') || v.includes('moderate')) return 'moderate'
  if (v.includes('low') || v.includes('weak')) return 'weak'
  return 'unknown'
}

export interface EvidenceItem {
  rule: string
  title: string
  points: number
  evidence: string[]
}

/** Validates per-rule evidence from the API (older backends return nothing). */
export function normalizeEvidence(value: unknown): EvidenceItem[] {
  if (!Array.isArray(value)) return []
  return value
    .filter((item): item is Record<string, unknown> => !!item && typeof item === 'object' && !Array.isArray(item))
    .map((item) => ({
      rule: typeof item.rule === 'string' ? item.rule : 'rule',
      title: typeof item.title === 'string' ? item.title : String(item.rule ?? 'Rule'),
      points: typeof item.points === 'number' && Number.isFinite(item.points) ? item.points : 0,
      evidence: Array.isArray(item.evidence) ? item.evidence.map((line) => String(line)) : [],
    }))
}

/** Highest risk level among several sessions (used for grouped map markers). */
export function maxRiskLevel(levels: unknown[]): RiskKey {
  let best: RiskKey = 'unassessed'
  for (const level of levels) {
    const key = riskKey(level)
    if (key === 'unassessed') continue
    if (best === 'unassessed' || RISK_ORDER.indexOf(key) < RISK_ORDER.indexOf(best)) best = key
  }
  return best
}

/** Plain-language reason for a stored classification, e.g. "55 is in the High band (41–70)". */
export function classificationReason(score: unknown, level: unknown): string | null {
  const value = capScore(score)
  const key = riskKey(level)
  if (value === null || key === 'unassessed') return null
  const band = RISK_BANDS.find((b) => b.key === key)
  if (!band) return null
  const inBand = value >= band.min && value <= band.max
  return inBand
    ? `Classified ${RISK_LABEL[key]} because the final score ${value} is in the ${RISK_LABEL[key]} band (${band.min}–${band.max}).`
    : `Stored as ${RISK_LABEL[key]} (score ${value}); bands: 0–20 Low · 21–40 Medium · 41–70 High · 71–100 Critical.`
}
