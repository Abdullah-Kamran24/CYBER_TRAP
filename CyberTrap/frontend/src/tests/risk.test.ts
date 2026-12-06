import { describe, expect, it } from 'vitest'
import { capScore, maxRiskLevel, normalizeEvidence, riskColor, riskKey, riskLabel, scoreDirection, wasCapped, RISK_BANDS } from '../utils/risk'

describe('risk labels', () => {
  it('normalises database levels', () => {
    expect(riskKey('High')).toBe('high')
    expect(riskKey('CRITICAL')).toBe('critical')
    expect(riskLabel('medium')).toBe('Medium')
  })

  it('treats null and unknown levels as unassessed, never low', () => {
    expect(riskKey(null)).toBe('unassessed')
    expect(riskKey('')).toBe('unassessed')
    expect(riskLabel(undefined)).toBe('Unassessed')
    expect(riskColor(null)).toBe('#7D8FA9')
  })

  it('documents the four bands', () => {
    expect(RISK_BANDS.map((b) => [b.min, b.max])).toEqual([
      [0, 20],
      [21, 40],
      [41, 70],
      [71, 100],
    ])
  })
})

describe('scores', () => {
  it('caps display scores at 0..100 and keeps null', () => {
    expect(capScore(130)).toBe(100)
    expect(capScore(-4)).toBe(0)
    expect(capScore(0)).toBe(0)
    expect(capScore(null)).toBeNull()
  })

  it('detects when rule + ML points exceeded the cap', () => {
    expect(wasCapped(95, 15)).toBe(true)
    expect(wasCapped(50, 15)).toBe(false)
    expect(wasCapped(100, null)).toBe(false)
  })

  it('interprets signed Isolation Forest scores', () => {
    expect(scoreDirection(-0.066)).toBe('unusual')
    expect(scoreDirection(0.2)).toBe('typical')
    expect(scoreDirection(0)).toBe('boundary')
    expect(scoreDirection(null)).toBe('unknown')
  })
})

describe('risk evidence and map risk', () => {
  it('validates per-rule evidence from the API', () => {
    expect(normalizeEvidence(null)).toEqual([])
    expect(normalizeEvidence('oops')).toEqual([])
    expect(
      normalizeEvidence([{ rule: 'tool_download', title: 'Download', points: 25, evidence: ['10:00 $ wget x'] }, 7]),
    ).toEqual([{ rule: 'tool_download', title: 'Download', points: 25, evidence: ['10:00 $ wget x'] }])
  })

  it('picks the highest risk level for grouped markers', () => {
    expect(maxRiskLevel(['Low', 'High', null, 'Medium'])).toBe('high')
    expect(maxRiskLevel([null, undefined])).toBe('unassessed')
    expect(maxRiskLevel(['Critical', 'Low'])).toBe('critical')
  })
})
