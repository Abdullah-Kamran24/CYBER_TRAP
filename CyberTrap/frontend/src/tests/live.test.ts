import { describe, expect, it } from 'vitest'
import { nextBackoff, parseMessage, streamUrl, MAX_MESSAGES } from '../hooks/useLiveEvents'
import { ALL_NAV_ITEMS, findNavItem } from '../layout/navigation'
import { validatePreferences } from '../hooks/usePreferences'
import { mergeNotifications, notificationLink } from '../hooks/useNotifications'
import { filterTimeline, replayStep, timelineCategory, timelineSeverity } from '../components/Timeline'
import { isCapture } from '../types/events'
import type { NotificationItem, TimelineItem } from '../types/api'

describe('live stream helpers', () => {
  it('parses a stored event message and rejects malformed or unknown ones', () => {
    const message = parseMessage(
      JSON.stringify({ kind: 'ssh.command', label: 'Shell command', service: 'SSH', session_id: 'a1b2c3d4e5f6', command: 'whoami', event_key: '7' }),
      '7:0',
      new Date('2026-01-01T00:00:00Z'),
    )
    expect(message?.kind).toBe('ssh.command')
    expect(message?.command).toBe('whoami')
    expect(message?.received_at).toBe('2026-01-01T00:00:00.000Z')
    expect(message?.id).toContain('7:0')
    expect(parseMessage('not json', '1:1')).toBeNull()
    expect(parseMessage(JSON.stringify({ kind: 'shell.exec', session_id: 'x' }), '1:1')).toBeNull()
    expect(parseMessage(JSON.stringify({ kind: 'ssh.command', session_id: 'x'.repeat(200) }), '1:1')).toBeNull()
  })

  it('treats unknown services as SSH and keeps HTTP', () => {
    expect(parseMessage(JSON.stringify({ kind: 'http.decoy', service: 'HTTP', session_id: 'HTTP_1' }), '0:1')?.service).toBe('HTTP')
    expect(parseMessage(JSON.stringify({ kind: 'ssh.connection', service: 'FTP', session_id: 's' }), '1:0')?.service).toBe('SSH')
  })

  it('backs off exponentially up to 30 seconds', () => {
    expect([0, 1, 2, 3, 10].map(nextBackoff)).toEqual([1000, 2000, 4000, 8000, 30000])
  })

  it('resumes from a valid cursor only', () => {
    expect(streamUrl(null)).toBe('/api/stream')
    expect(streamUrl('12:34')).toBe('/api/stream?cursor=12%3A34')
    expect(streamUrl('12:34:5')).toBe('/api/stream?cursor=12%3A34%3A5')
    expect(streamUrl('12:34&x=1')).toBe('/api/stream')
    expect(streamUrl('1:2:3:4')).toBe('/api/stream')
    expect(MAX_MESSAGES).toBeGreaterThan(50)
  })

  it('separates captured events from analysis updates', () => {
    expect(isCapture({ kind: 'http.honeytoken' })).toBe(true)
    expect(isCapture({ kind: 'risk.updated' })).toBe(false)
    expect(isCapture({ kind: 'ml.updated' })).toBe(false)
  })
})

describe('notifications', () => {
  const note = (id: number, extra: Partial<NotificationItem> = {}): NotificationItem => ({
    id, kind: 'event', title: 'SSH login failed', severity: 'low', protocol: 'SSH', event_type: 'cowrie.login.failed',
    source_ip: '192.168.1.11', session_id: 'abc123', event_time: '2026-12-01T10:00:00Z', details: {}, read: false, ...extra,
  })

  it('accepts stored notifications from the stream and rejects malformed ones', () => {
    const parsed = parseMessage(JSON.stringify({ kind: 'notification', label: 'x', service: 'SSH', session_id: null, event_key: 'n5', notification: note(5) }), '1:1:5')
    expect(parsed?.notification?.id).toBe(5)
    expect(parseMessage(JSON.stringify({ kind: 'notification', session_id: 'a', notification: { title: 'no id' } }), '1:1:5')).toBeNull()
    expect(isCapture({ kind: 'notification' })).toBe(false)
  })

  it('de-duplicates by id, keeps newest first and remembers read state', () => {
    const merged = mergeNotifications([note(1, { read: true }), note(2)], [note(1), note(3), note(2)])
    expect(merged.map((n) => n.id)).toEqual([3, 2, 1])
    expect(merged.find((n) => n.id === 1)?.read).toBe(true)
  })

  it('opens the session, otherwise the source profile', () => {
    expect(notificationLink({ session_id: 'HTTP_1', source_ip: '1.2.3.4' })).toBe('/sessions/HTTP_1')
    expect(notificationLink({ session_id: null, source_ip: '1.2.3.4' })).toBe('/attackers/ip%3A1.2.3.4')
  })
})

describe('investigation timeline', () => {
  const ssh = (command: string | null, event_type = 'cowrie.command.input'): TimelineItem => ({
    sequence_number: 1, event_time: '2026-12-01T10:00:00Z', stage: null, description: null, event_type, username: null, command,
  })
  const http = (event_type: string): TimelineItem => ({ event_key: event_type, event_time: '2026-12-01T10:00:01Z', event_type, details: {} })

  it('classifies stored events without changing them', () => {
    expect(timelineCategory(ssh('cat admin_passwords.txt'))).toBe('decoy')
    expect(timelineCategory(ssh('ls -la admin_passwords.txt'))).toBe('command')
    expect(timelineCategory(ssh(null, 'cowrie.login.failed'))).toBe('login')
    expect(timelineCategory(http('honeytoken.triggered'))).toBe('honeytoken')
    expect(timelineSeverity(http('honeytoken.triggered'))).toBe('critical')
    expect(timelineSeverity(http('decoy.downloaded'))).toBe('high')
    expect(timelineSeverity(ssh(null, 'cowrie.session.connect'))).toBe('info')
  })

  it('filters by type and minimum severity', () => {
    const items = [ssh(null, 'cowrie.session.connect'), ssh(null, 'cowrie.login.failed'), http('decoy.accessed'), http('honeytoken.triggered')]
    expect(filterTimeline(items, 'all', 'high')).toHaveLength(2)
    expect(filterTimeline(items, 'login', 'info')).toHaveLength(1)
  })

  it('replay steps stay inside the recorded events', () => {
    expect(replayStep(0, -1, 5)).toBe(0)
    expect(replayStep(3, 1, 5)).toBe(4)
    expect(replayStep(4, 1, 5)).toBe(4)
    expect(replayStep(-1, 1, 0)).toBe(0)
  })
})

describe('navigation and preferences', () => {
  it('has exactly the ten dashboard sections and keeps the earlier paths working', () => {
    expect(ALL_NAV_ITEMS.map((i) => i.label)).toEqual([
      'Dashboard', 'Live Monitoring', 'Attackers', 'Sessions', 'AI/ML Detection', 'Deception Events',
      'Investigation Chatbot', 'Reports', 'Lab Management', 'Settings',
    ])
    expect(findNavItem('/ai')?.label).toBe('AI/ML Detection')
    expect(findNavItem('/decoys')?.label).toBe('Deception Events')
    expect(findNavItem('/attackers/RUN_1-A')?.label).toBe('Attackers')
    expect(findNavItem('/threat-intel')).toBeUndefined()
  })

  it('defaults to the dark SOC theme with sound off and validates stored values', () => {
    expect(validatePreferences({}).theme).toBe('dark')
    expect(validatePreferences({}).soundEnabled).toBe(false)
    expect(validatePreferences({ theme: 'light' }).theme).toBe('light')
    expect(validatePreferences({ theme: 'neon', soundEnabled: 'yes' })).toMatchObject({ theme: 'dark', soundEnabled: false })
  })
})
