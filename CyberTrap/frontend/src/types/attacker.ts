/**
 * Lab attackers and source-IP groups (/api/attackers).
 * A lab attacker is a SIMULATION identity (or the approved demo laptop),
 * never a verified real-world person.
 */
import type { AttackerRisk, DeceptionAlert, Device, EventRecord, Nullable, Session } from './api'

export type AttackerKind = 'lab_attacker' | 'source_ip_group' | 'pending_attribution'

export interface Attacker {
  id: string
  kind: AttackerKind
  name: string
  attacker_type: Nullable<string>
  profile: Nullable<string>
  category: Nullable<string>
  source_ip: Nullable<string>
  source_identifier: Nullable<string>
  client_fingerprint: Nullable<string>
  lab_run_id: Nullable<string>
  run_name: Nullable<string>
  active_from: Nullable<string>
  active_until: Nullable<string>
  error: Nullable<string>
  session_count: number
  ssh_sessions: number
  http_sessions: number
  event_count: number
  highest_risk: Nullable<number>
  highest_risk_level: Nullable<string>
  first_seen: Nullable<string>
  last_seen: Nullable<string>
  session_ids: string[]
  ml_anomalies: number
  clients: string[]
  /** Observed-attacker risk for the source IP (evidence of all its sessions, each type counted once). */
  attacker_risk_score?: Nullable<number>
  attacker_risk_level?: Nullable<string>
  protocols?: string[]
  /** Failed SSH + HTTP logins across the attacker's sessions (Update 5). */
  failed_logins?: number
}

export interface AttackerProfile {
  observed: {
    source_ip: Nullable<string>
    ip_type: string
    protocols: string[]
    first_seen: Nullable<string>
    last_seen: Nullable<string>
    total_sessions: number
    total_events: number
    failed_logins: number
    ssh_client_versions: string[]
    ssh_hassh: string[]
    user_agents: string[]
    http_paths: { path: Nullable<string>; count: number }[]
    geolocation?: { country: Nullable<string>; region: Nullable<string>; city: Nullable<string>; organization: Nullable<string>; note: string }
  }
  inferred: string[]
  unavailable: string[]
  note: string
}

export interface AttackerList {
  items: Attacker[]
  total: number
  note: string
}

export interface AttackerDetail extends Attacker {
  sessions: Session[]
  fingerprints: Device[]
  stages: { stage: string; count: number }[]
  http_activity: { event_type: string; count: number }[]
  commands: { session_id: string; event_time: Nullable<string>; command: string }[]
  logins: { event_type: string; username: Nullable<string>; count: number }[]
  source_profile?: AttackerProfile
  attacker_risk?: Nullable<AttackerRisk>
  deception_alerts?: DeceptionAlert[]
  timeline?: EventRecord[]
  note: string
}

export interface LabRun {
  id: string
  name: Nullable<string>
  scenario: Nullable<string>
  started_at: Nullable<string>
  ended_at: Nullable<string>
  status: 'running' | 'completed' | 'failed' | 'unknown'
  description: Nullable<string>
  created_at: string
  attacker_count: number
}

/** Short link to the lab attacker on an investigation (newer backends). */
export interface LabAttackerLink {
  id: string
  attacker_name: string
  attacker_type: Nullable<string>
  simulation_profile: Nullable<string>
  source_ip: Nullable<string>
  client_fingerprint: Nullable<string>
  lab_run_id: Nullable<string>
  run_name: Nullable<string>
  gateway_ip: Nullable<string>
}
