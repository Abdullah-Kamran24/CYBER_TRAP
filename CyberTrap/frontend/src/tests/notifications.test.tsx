import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import type { NotificationItem } from '../types/api'

const markAllRead = vi.fn()
const clearAll = vi.fn(async () => undefined)
const items: NotificationItem[] = [
  {
    id: 7, kind: 'alert', title: 'HTTP decoy downloaded', severity: 'high', protocol: 'HTTP', event_type: 'decoy.downloaded',
    source_ip: '192.168.1.11', session_id: 'HTTP_0123', event_time: '2026-12-01T10:00:00Z',
    details: { filename: 'customer_records.csv', decoy_id: 'DEC-HTTP-002', risk_level: 'High' }, read: false,
  },
  {
    id: 6, kind: 'alert', title: 'Honeytoken triggered', severity: 'critical', protocol: 'HTTP', event_type: 'honeytoken.triggered',
    source_ip: '192.168.1.11', session_id: 'HTTP_0456', event_time: '2026-12-01T09:59:00Z', details: { token_id: 'HT-001' }, read: true,
  },
]

vi.mock('../hooks/useNotifications', () => ({
  useNotifications: () => ({
    items, unread: 1, toasts: [{ key: 't7', note: items[0] }], loading: false, error: null,
    markRead: vi.fn(), markAllRead, clearAll, dismissToast: vi.fn(), reload: vi.fn(),
  }),
  notificationLink: (n: NotificationItem) => `/sessions/${n.session_id}`,
}))

import NotificationCenter from '../components/NotificationCenter'

describe('NotificationCenter', () => {
  it('shows the unread badge, history with real event values, and a live toast', async () => {
    render(<MemoryRouter><NotificationCenter /></MemoryRouter>)
    expect(screen.getByTestId('notification-count')).toHaveTextContent('1')
    // Toast for the newest stored event.
    expect(screen.getAllByText(/customer_records\.csv/).length).toBeGreaterThan(0)
    await userEvent.click(screen.getByTestId('notification-bell'))
    expect(screen.getByRole('dialog', { name: 'Notifications' })).toBeInTheDocument()
    expect(screen.getAllByText('Honeytoken triggered').length).toBeGreaterThan(0)
    expect(screen.getAllByText(/Token: HT-001/).length).toBeGreaterThan(0)
    await userEvent.click(screen.getByTitle('Mark all as read'))
    expect(markAllRead).toHaveBeenCalled()
  })

  it('asks before clearing and explains that events are kept', async () => {
    render(<MemoryRouter><NotificationCenter /></MemoryRouter>)
    await userEvent.click(screen.getByTestId('notification-bell'))
    await userEvent.click(screen.getByTitle('Clear history'))
    expect(screen.getByText(/Security events stay stored/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Clear history' }))
    expect(clearAll).toHaveBeenCalled()
  })
})
