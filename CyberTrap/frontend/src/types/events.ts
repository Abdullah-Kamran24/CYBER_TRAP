/** Live stream messages from /api/stream (Server-Sent Events). */

export type LiveKind =
  | 'ssh.connection'
  | 'ssh.login.failed'
  | 'ssh.login.success'
  | 'ssh.command'
  | 'ssh.client'
  | 'ssh.session.closed'
  | 'ssh.event'
  | 'http.request'
  | 'http.probe'
  | 'http.decoy'
  | 'http.honeytoken'
  | 'http.admin_login'
  | 'http.event'
  | 'risk.updated'
  | 'chain.updated'
  | 'ml.updated'
  | 'attacker.linked'
  | 'notification'

export interface LiveMessage {
  kind: LiveKind
  label: string
  service: 'SSH' | 'HTTP'
  session_id: string
  /** Present for captured events. */
  event_time?: string | null
  event_type?: string
  event_key?: string
  source_ip?: string | null
  username?: string | null
  command?: string | null
  client_version?: string | null
  path?: string | null
  filename?: string | null
  /** Present for risk.updated. */
  risk_score?: number
  risk_level?: string | null
  previous_score?: number | null
  /** Present for chain.updated. */
  total_events?: number
  stage_count?: number
  /** Present for ml.updated (only sent once an ML result row exists). */
  is_anomaly?: boolean
  decision_score?: number | null
  model_version?: string | null
  predicted_at?: string | null
  /** Present for attacker.linked. */
  lab_attacker_id?: string
  /** Present for notification: the stored administrator notification. */
  notification?: import('./api').NotificationItem
  /** Added by the client when received. */
  received_at: string
  id: string
}

export type LiveStatus = 'connecting' | 'live' | 'reconnecting' | 'offline' | 'paused'

export const CAPTURE_KINDS: LiveKind[] = [
  'ssh.connection', 'ssh.login.failed', 'ssh.login.success', 'ssh.command', 'ssh.client', 'ssh.session.closed',
  'ssh.event', 'http.request', 'http.probe', 'http.decoy', 'http.honeytoken', 'http.admin_login', 'http.event',
]

export function isCapture(message: Pick<LiveMessage, 'kind'>): boolean {
  return CAPTURE_KINDS.includes(message.kind)
}
