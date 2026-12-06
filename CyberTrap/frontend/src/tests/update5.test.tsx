import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import type { NotificationItem, RiskHistoryEntry } from '../types/api'
import { classificationReason } from '../utils/risk'
import { pipelineState } from '../components/monitoring/PipelineRiskPanel'
import RiskChangeList from '../components/RiskChangeList'

const markRead = vi.fn()
const items: NotificationItem[] = [
  {
    id: 12, kind: 'risk', title: 'High-risk session', severity: 'high', protocol: 'HTTP', event_type: 'risk.high',
    source_ip: '192.168.1.11', session_id: 'HTTP_abc', event_time: '2026-12-01T10:00:00Z',
    details: { risk_score: 50, risk_level: 'High', previous_score: 20, previous_level: 'Low', rule: 'honeytoken',
      explanation: 'Score 20 (Low) -> 50 (High), +30. +30 Used the planted fake API key (honeytoken).' },
    read: false,
  },
]

vi.mock('../hooks/useNotifications', () => ({
  useNotifications: () => ({
    items, unread: 1, toasts: [], loading: false, error: null,
    markRead, markAllRead: vi.fn(), clearAll: vi.fn(), dismissToast: vi.fn(), reload: vi.fn(),
  }),
  notificationLink: (n: NotificationItem) => `/sessions/${n.session_id}`,
}))

import NotificationCenter, { riskSummary } from '../components/NotificationCenter'

describe('Update 5 risk explanations', () => {
  it('explains a classification with the configured bands', () => {
    expect(classificationReason(55, 'High')).toBe('Classified High because the final score 55 is in the High band (41–70).')
    expect(classificationReason(20, 'Low')).toContain('Low band (0–20)')
    expect(classificationReason(null, 'High')).toBeNull()
  })

  it('shows before-and-after changes with rule, event and session', () => {
    const history: RiskHistoryEntry[] = [{
      id: 3, source_ip: '192.168.1.11', risk_score: 50, risk_level: 'High', assessed_at: '2026-12-01T10:00:05Z',
      previous_score: 20, previous_level: 'Medium', score_change: 30, trigger_rule: 'honeytoken',
      trigger_reason: 'Used the planted fake API key (honeytoken).', trigger_event_type: 'honeytoken.triggered',
      trigger_session_id: 'HTTP_abc', explanation: 'Score 20 (Medium) -> 50 (High), +30.',
    }]
    render(<MemoryRouter><RiskChangeList items={history} /></MemoryRouter>)
    expect(screen.getByText('+30')).toBeInTheDocument()
    expect(screen.getByText('honeytoken.triggered')).toBeInTheDocument()
    expect(screen.getByText(/planted fake API key/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'HTTP_abc' })).toHaveAttribute('href', '/sessions/HTTP_abc')
    expect(screen.getByRole('link', { name: '192.168.1.11' })).toHaveAttribute('href', '/attackers/ip%3A192.168.1.11')
  })

  it('shows an empty state instead of invented changes', () => {
    render(<MemoryRouter><RiskChangeList items={[]} /></MemoryRouter>)
    expect(screen.getByText('No risk changes recorded yet')).toBeInTheDocument()
  })
})

describe('Update 5 pipeline state', () => {
  const base = { checked_at: new Date().toISOString(), last_run_at: '', interval_seconds: 5 }
  it('maps the status file to plain language', () => {
    expect(pipelineState(null).label).toBe('Not started')
    expect(pipelineState({ ...base, state: 'stopped' }).state).toBe('down')
    expect(pipelineState({ ...base, state: 'idle', stale: true }).label).toBe('Not responding')
    expect(pipelineState({ ...base, state: 'failed', last_error: 'database is locked' }).help).toContain('database is locked')
    expect(pipelineState({ ...base, state: 'idle', stale: false }).state).toBe('ok')
  })
})

describe('Update 5 notifications', () => {
  it('shows score, classification and the change for risk notifications, and marks one as read', async () => {
    expect(riskSummary(items[0])).toEqual({ text: '20 → 50 · High', level: 'High' })
    render(<MemoryRouter><NotificationCenter /></MemoryRouter>)
    await userEvent.click(screen.getByTestId('notification-bell'))
    expect(screen.getByText('20 → 50 · High')).toBeInTheDocument()
    expect(screen.getByText(/192\.168\.1\.11/)).toBeInTheDocument()
    expect(screen.getByText(/HTTP_abc/)).toBeInTheDocument()
    await userEvent.click(screen.getByTestId('notification-mark-read'))
    expect(markRead).toHaveBeenCalledWith(12)
  })
})
