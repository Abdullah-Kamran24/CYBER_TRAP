/**
 * CyberTrap Flask API contracts.
 *
 * Verified against backend/app.py and backend/api/queries.py (Phase 8) and the
 * live responses of a local copy of the project database. Every field the
 * backend can leave empty is typed as Nullable. Absent optional fields are
 * treated defensively by the UI.
 */

import type { LabAttackerLink } from './attacker'

export type Nullable<T> = T | null

export type ServiceName = 'SSH' | 'HTTP'

/** Values stored in the database are capitalised: Low, Medium, High, Critical. */
export type RiskLevelValue = 'Low' | 'Medium' | 'High' | 'Critical'

export interface Page<T> {
  items: T[]
  total: number
  limit: number
  offset: number
}

export interface ApiErrorBody {
  error: string
}

/* ------------------------------------------------------------------ health */

export interface Health {
  status: 'ready' | 'incomplete' | string
  missing_tables: string[]
  model_file_exists: boolean
  mode: string
}

/* --------------------------------------------------------------- dashboard */

export interface Session {
  session_id: string
  source_ip: Nullable<string>
  service: ServiceName | string
  first_seen: Nullable<string>
  last_seen: Nullable<string>
  risk_score: Nullable<number>
  risk_level: Nullable<string>
  /* Present on /api/sessions from newer backends (enriched list). */
  lab_attacker_id?: Nullable<string>
  attacker_name?: Nullable<string>
  /** Gateway address when the session arrived through the LAN ingress (source_ip is then the real client). */
  gateway_ip?: Nullable<string>
  ml_is_anomaly?: Nullable<number>
  ml_score?: Nullable<number>
  stage_count?: Nullable<number>
  duration_seconds?: Nullable<number>
  event_count?: Nullable<number>
  client?: Nullable<string>
}

export interface DashboardStats {
  total_sessions: number
  unique_sources: number
  total_events: number
  failed_logins: number
  high_risk_sessions: number
  unassessed_sessions: number
  anomalies: number
  honeytoken_triggers: number
  /** Failed logins, risky commands, decoy downloads, probes and honeytokens. Optional on older backends. */
  suspicious_events?: number
  failed_logins_ssh?: number
  failed_logins_http?: number
  /** Update 5: deduplicated decoy alerts and per-level session counts. */
  decoy_accesses?: number
  decoy_downloads?: number
  high_only_sessions?: number
  critical_risk_sessions?: number
  ssh_sessions?: number
}

export interface Dashboard {
  stats: DashboardStats
  by_service: { service: string; count: number }[]
  by_risk: { risk_level: string; count: number }[]
  recent_sessions: Session[]
}

/* ------------------------------------------------------------------ events */

export type JsonObject = Record<string, unknown>

export interface EventRecord {
  session_id: string
  event_type: string
  event_time: Nullable<string>
  service: ServiceName | string
  source_ip: Nullable<string>
  username: Nullable<string>
  command: Nullable<string>
  client_version: Nullable<string>
  details: Nullable<JsonObject | string>
  /** SSH: stringified database id. HTTP: generated event identifier. */
  event_key: string
  /** Session risk (included by /api/events). */
  risk_level?: Nullable<string>
  risk_score?: Nullable<number>
  /** Attack-chain stage of SSH commands (included by /api/events). */
  stage?: Nullable<string>
}

/* ----------------------------------------------------------------- devices */

export interface Device {
  session_id: string
  source_ip: Nullable<string>
  protocol: Nullable<string>
  client_family: Nullable<string>
  client_version: Nullable<string>
  hassh: Nullable<string>
  fingerprint_id: Nullable<string>
  operating_system: Nullable<string>
  physical_device: Nullable<string>
  mac_address: Nullable<string>
  fingerprint_basis: Nullable<string>
  /** Negotiated SSH algorithms and terminal size (newer pipeline versions). */
  kex_algorithms?: Nullable<string>
  host_key_algorithms?: Nullable<string>
  encryption_algorithms?: Nullable<string>
  mac_algorithms?: Nullable<string>
  compression_algorithms?: Nullable<string>
  terminal_size?: Nullable<string>
  characteristics?: Nullable<string>
}

/** HTTP investigations only expose the user agent. */
export interface HttpDevice {
  user_agent: Nullable<string>
}

/* ------------------------------------------------------------- geolocation */

export interface Geo {
  session_id: string
  source_ip: Nullable<string>
  ip_type: Nullable<string>
  country: Nullable<string>
  country_code: Nullable<string>
  region: Nullable<string>
  city: Nullable<string>
  latitude: Nullable<number>
  longitude: Nullable<number>
  /** Kilometres. */
  accuracy_radius: Nullable<number>
  asn: Nullable<number | string>
  organization: Nullable<string>
  geo_status: Nullable<string>
  asn_status: Nullable<string>
  provider: Nullable<string>
  lookup_time: Nullable<string>
  /** Present on /api/map rows: the session's stored risk. */
  risk_score?: Nullable<number>
  risk_level?: Nullable<string>
}

/* ------------------------------------------------------------ attack chain */

export interface Chain {
  session_id: string
  start_time: Nullable<string>
  end_time: Nullable<string>
  duration_seconds: Nullable<number>
  total_events: Nullable<number>
  failed_logins: Nullable<number>
  successful_logins: Nullable<number>
  command_count: Nullable<number>
  unique_usernames: Nullable<number>
  stage_count: Nullable<number>
  stages: Nullable<string[]>
  summary: Nullable<string>
  session_status: Nullable<string>
  updated_at: Nullable<string>
}

export interface SshTimelineItem {
  event_id?: Nullable<number>
  sequence_number: Nullable<number>
  event_time: Nullable<string>
  stage: Nullable<string>
  description: Nullable<string>
  event_type: Nullable<string>
  username: Nullable<string>
  command: Nullable<string>
}

export interface HttpTimelineItem {
  event_key: string
  event_time: Nullable<string>
  event_type: Nullable<string>
  details: Nullable<JsonObject | string>
}

export type TimelineItem = SshTimelineItem | HttpTimelineItem

/* ---------------------------------------------------------------- behavior */

export const FEATURE_NAMES = [
  'total_events',
  'failed_logins',
  'successful_logins',
  'unique_usernames',
  'command_count',
  'unique_commands',
  'duration_seconds',
  'stage_count',
  'average_command_interval',
] as const

export type FeatureName = (typeof FEATURE_NAMES)[number]

/** The backend stores the vector as a keyed object; older data may be an array. */
export type FeatureVector =
  | Partial<Record<FeatureName, Nullable<number>>>
  | Nullable<number>[]

export interface BehaviorProfile {
  session_id: string
  feature_vector: Nullable<FeatureVector>
  command_sequence: Nullable<string[]>
  username_set: Nullable<string[]>
  activity_sequence: Nullable<string[]>
  behavior_signature: Nullable<string>
  updated_at: Nullable<string>
  /** Readable patterns such as repeated login attempts and discovery commands. */
  behavior_patterns?: Nullable<string[]>
}

export interface Similarity {
  id: number
  session_a: string
  session_b: string
  /** All similarity values are already percentages 0..100. */
  similarity_score: Nullable<number>
  numerical_similarity: Nullable<number>
  command_similarity: Nullable<number>
  username_similarity: Nullable<number>
  activity_similarity: Nullable<number>
  technical_match: Nullable<0 | 1 | number>
  similarity_level: Nullable<string>
  compared_at: Nullable<string>
}

/* ---------------------------------------------------------------------- ML */

export interface MLResult {
  session_id: string
  model_version: Nullable<string>
  /** Signed Isolation Forest decision score. Negative means unusual. Not a probability. */
  decision_score: Nullable<number>
  is_anomaly: Nullable<0 | 1 | number>
  explanation: Nullable<string>
  updated_at: Nullable<string>
  /** Features furthest from the training baseline, as readable strings. */
  top_features?: Nullable<string[]>
  /** Origin of the training data, e.g. "synthetic". */
  data_origin?: Nullable<string>
}

export interface ClassMetrics {
  precision: number
  recall: number
  'f1-score': number
  support: number
}

export interface Evaluation {
  origin?: Nullable<string>
  training_rows?: Nullable<number>
  test_rows?: Nullable<number>
  model_version?: Nullable<string>
  sklearn_version?: Nullable<string>
  /** [[TN, FP], [FN, TP]] */
  confusion_matrix?: Nullable<number[][]>
  metrics?: {
    accuracy?: number
    '0'?: ClassMetrics
    '1'?: ClassMetrics
    'macro avg'?: ClassMetrics
    'weighted avg'?: ClassMetrics
    [key: string]: unknown
  }
  [key: string]: unknown
}

/* -------------------------------------------------------------------- risk */

export interface RiskEvidence {
  rule: string
  title: string
  points: number
  evidence: string[]
}

export interface Risk {
  session_id: string
  service: ServiceName | string
  rule_score: Nullable<number>
  ml_points: Nullable<number>
  risk_score: Nullable<number>
  risk_level: Nullable<string>
  /** Usually a decoded string array; older rows may hold a plain string. */
  reasons: Nullable<string[] | string>
  updated_at: Nullable<string>
  /** Per-rule evidence: which stored events triggered each rule. */
  evidence?: Nullable<RiskEvidence[]>
}

/* --------------------------------------------------------------- deception */

export interface DeceptionSummary {
  stats: { sessions: number; decoy_accesses: number; honeytoken_triggers: number }
  files: { filename: Nullable<string>; count: number }[]
  levels: { level: Nullable<number>; count: number }[]
}

export interface DeceptionAssessment {
  session_id: string
  total_events: Nullable<number>
  decoy_accesses: Nullable<number>
  unique_decoys: Nullable<number>
  honeytoken_triggers: Nullable<number>
  max_deception_level: Nullable<number>
  risk_score: Nullable<number>
  risk_level: Nullable<string>
  reasons: Nullable<string[] | string>
  updated_at: Nullable<string>
  evidence?: Nullable<RiskEvidence[]>
}

export interface DeceptionEvent {
  event_key: string
  session_id: string
  event_type: string
  event_time: Nullable<string>
  details: Nullable<JsonObject | string>
  /** Included by /api/deception/events. */
  source_ip?: Nullable<string>
}

/* ----------------------------------------------------------- investigation */

export interface Investigation {
  session: Session
  risk: Nullable<Risk>
  device: Nullable<Device | HttpDevice>
  geolocation: Nullable<Geo>
  chain: Nullable<Chain>
  behavior: Nullable<BehaviorProfile>
  ml: Nullable<MLResult>
  deception: Nullable<DeceptionAssessment>
  timeline: TimelineItem[]
  /** Cross-service evidence from the same source IP (newer backends). */
  related?: {
    ssh_sessions: Session[]
    http_events: (DeceptionEvent & { session_id: string })[]
    /** How the related items were matched (shared source IP within a time window). Never proof of identity. */
    correlation?: CorrelationInfo
  }
  /** Lab simulation identity linked to this session (newer backends). */
  lab_attacker?: Nullable<LabAttackerLink>
  /** Chronological HTTP attack chain (HTTP sessions, newer backends). */
  http_chain?: Nullable<HttpChain>
  /** De-duplicated decoy and honeytoken alerts for this session. */
  deception_alerts?: DeceptionAlert[]
  /** Earlier assessments of this session (newest first, only when the score changed). */
  risk_history?: RiskHistoryEntry[]
}

export interface HttpChainStep {
  sequence_number: number
  event_time: Nullable<string>
  event_type: string
  stage: string
  description: string
  event_key: Nullable<string>
}

export interface HttpChain {
  session_id: string
  service: 'HTTP'
  start_time: Nullable<string>
  end_time: Nullable<string>
  total_events: number
  stages: string[]
  stage_count: number
  steps: HttpChainStep[]
  summary: string
}

/* ------------------------------------------------------- newer endpoints */

export interface LabStatusFile {
  checked_at: string
  network: { name: string; exists: boolean; internal: boolean }
  containers: { name: string; exists: boolean; running: boolean; lab_ip: string; networks?: string; isolated: boolean }[]
  remote_access: boolean
  isolated: boolean
}

export interface LivePipelineStatus {
  state: string
  checked_at: string
  last_run_at: string
  interval_seconds: number
  pid?: number
  runs?: number
  failures?: number
  last_error?: string
  last_error_at?: string
  /** True when the status was not refreshed recently: the loop is probably not running. */
  stale?: boolean
}

export interface RemoteAccessStatus {
  enabled: boolean
  mode: 'lan' | 'public' | 'disabled' | string
  lan_ip?: Nullable<string>
  client_ip?: Nullable<string>
  enabled_at?: Nullable<string>
  public_ports?: number[]
}

export interface PublicIpStatus {
  checked_at: string
  public_ip: Nullable<string>
  public_ip_class: string
  service: Nullable<string>
  lan_ip: Nullable<string>
  lan_ip_class: string
  interface: Nullable<string>
  router: Nullable<string>
  local_ips: string[]
  cgnat: string
  reachable_verified: boolean
  note: string
}

export interface LabStatus {
  lab: Nullable<LabStatusFile>
  live_pipeline: Nullable<LivePipelineStatus>
  remote_access?: RemoteAccessStatus
  public_ip?: Nullable<PublicIpStatus>
  pending_attribution?: Nullable<number>
  note: string
  database?: Nullable<{ status: string; migration_version?: Nullable<number>; last_event?: Nullable<string>; size_bytes?: Nullable<number>; error?: string }>
  backend?: { status: string; checked_at: string }
  last_collection?: Nullable<string>
  controls_enabled?: boolean
}

export interface Overview extends Dashboard {
  stats: DashboardStats & {
    critical_sessions: number
    high_sessions: number
    decoy_alerts?: number
    successful_logins: number
    decoy_accesses: number
    active_connections: number
    lab_attackers: number
  }
  categories: { category: string; service: string; count: number }[]
  activity: { bucket: string; ssh: number; http: number }[]
  latest_events: EventRecord[]
  lab: LabStatus
  recent_attackers?: { source_ip: string; risk_score: number; risk_level: string; session_count: number; first_seen: Nullable<string>; last_seen: Nullable<string> }[]
  recent_alerts?: NotificationItem[]
  events_by_protocol?: { SSH: number; HTTP: number }
}

export interface MlStatus {
  model_name: string
  model_version: Nullable<string>
  sklearn_version: Nullable<string>
  training_origin: Nullable<string>
  disclaimer: Nullable<string>
  metrics: Record<string, unknown>
  model_file: { exists: boolean; size_bytes: Nullable<number>; modified_at: Nullable<string> }
  results: { scored_sessions: number; anomalies: number; latest_prediction: Nullable<string>; model_versions: string[]; unscored_sessions: number }
  status: string
  limitations: string[]
}

export interface MapSummary {
  total_records: number
  unique_ips: number
  public_ips: number
  non_public_ips: number
  public_with_coordinates: number
  country_only: number
  public_without_match: number
  invalid_or_unavailable: number
  database_problems: number
  by_status: { status: string; count: number }[]
  by_type: { ip_type: string; count: number }[]
  http_sources: { ip_type: string; count: number }[]
  note: string
}

export interface FingerprintMatch {
  level: string
  matched: string[]
  different: string[]
  explanation: string
}

export interface Comparison {
  session_a: Session & { lab_attacker?: Nullable<LabAttackerLink> }
  session_b: Session & { lab_attacker?: Nullable<LabAttackerLink> }
  verdict: string
  evidence: string[]
  fingerprint: FingerprintMatch
  commands: { overlap: string[]; similarity: Nullable<number>; count_a: number; count_b: number }
  http_paths: { overlap: string[] }
  authentication: { usernames_a: string[]; usernames_b: string[]; failed_a: number; failed_b: number; similarity: Nullable<number> }
  timing: { average_command_interval_a: Nullable<number>; average_command_interval_b: Nullable<number>; similarity: Nullable<number> }
  behaviour: Nullable<Partial<Similarity> & { computed_on_request?: boolean }>
  services: { a: string; b: string; same_service: boolean }
  ip_relationship: { relation: string; a: Nullable<string>; b: Nullable<string> }
  note: string
}

export interface FingerprintGroup {
  fingerprint_id?: Nullable<string>
  client_family?: Nullable<string>
  client_version?: Nullable<string>
  hassh?: Nullable<string>
  fingerprint_basis?: Nullable<string>
  user_agent?: Nullable<string>
  session_count: number
  source_count: number
  sessions: string[]
  sources: string[]
  match_confidence: string
}

export interface Fingerprints {
  ssh: FingerprintGroup[]
  http: FingerprintGroup[]
  note: string
}

export interface ReportType {
  type: string
  description: string
  formats: ('csv' | 'json')[]
  url: string
}

export interface CorrelationInfo {
  basis: string
  window_hours: number
  note: string
}

/* ----------------------------------------------------------------- chatbot */

export interface ChatRequest {
  question: string
  session_id?: string
}

export interface ChatResponse {
  answer: string
  evidence: JsonObject[]
  session_id?: string
}

/* ------------------------------------------------------------ query params */

export interface PageParams {
  limit?: number
  offset?: number
}

export interface SessionFilters extends PageParams {
  service?: string
  session_id?: string
  risk_level?: string
  /** Free-text search over session ID, source IP and attacker name. */
  q?: string
  /** Lab attacker ID. */
  attacker?: string
}

export type EventCategory = 'failed_login' | 'suspicious' | 'decoy' | 'honeytoken'

export interface EventFilters extends PageParams {
  service?: string
  session_id?: string
  event_type?: string
  /** Server-side category filter (never changes stored records). */
  category?: EventCategory
  risk_level?: 'High' | 'Critical' | 'High+'
  /** Search by source IP or session ID. */
  q?: string
}

export interface DeceptionEventFilters extends PageParams {
  session_id?: string
  event_type?: string
}

export interface RiskFilters extends PageParams {
  service?: string
  session_id?: string
}

/* ------------------------------------------------------------ type guards */

export function isSshTimelineItem(item: TimelineItem): item is SshTimelineItem {
  return 'stage' in item || 'sequence_number' in item || 'command' in item
}

export function isHttpDevice(device: Device | HttpDevice): device is HttpDevice {
  return 'user_agent' in device && !('fingerprint_id' in device)
}

/* ------------------------------------------- notifications, auth, deception */

export type NotificationSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical'

export interface NotificationItem {
  id: number
  source_key?: string
  kind: string
  title: string
  severity: NotificationSeverity | string
  protocol: Nullable<string>
  event_type: Nullable<string>
  source_ip: Nullable<string>
  session_id: Nullable<string>
  event_time: Nullable<string>
  details: JsonObject
  created_at?: string
  read?: boolean
}

export interface NotificationList {
  items: NotificationItem[]
  unread: number
  total: number
}

export interface AuthState {
  authenticated: boolean
  username: Nullable<string>
  auth_required: boolean
  setup_required?: boolean
  setup_command?: Nullable<string>
}

export interface DeceptionAlert {
  alert_key: string
  alert_type: 'decoy.accessed' | 'decoy.downloaded' | 'honeytoken.triggered' | string
  protocol: ServiceName | string
  session_id: string
  source_ip: Nullable<string>
  decoy_id: Nullable<string>
  filename: Nullable<string>
  token_id: Nullable<string>
  token_type: Nullable<string>
  request_path: Nullable<string>
  first_seen: string
  last_seen: string
  repeat_count: number
  details: JsonObject
  /** Update 5: the rule's points and the session's stored risk. */
  risk_points?: Nullable<number>
  session_risk_score?: Nullable<number>
  session_risk_level?: Nullable<string>
}

export interface DecoyDefinition {
  decoy_id: string
  protocol: ServiceName | string
  filename: string
  location: string
  description: string
  accesses: number
  downloads: number
  last_seen: Nullable<string>
}

export interface HoneytokenDefinition {
  token_id: string
  token_type: string
  status: string
  planted_in: string[]
  monitored_endpoint: string
  trigger: string
  triggers: number
  presentations: number
  last_triggered: Nullable<string>
}

export interface DeceptionOverview {
  decoys: DecoyDefinition[]
  honeytokens: HoneytokenDefinition[]
  totals: { decoy_accesses: number; decoy_downloads: number; honeytoken_triggers: number; sources: number }
  note: string
}

export interface RuleChange {
  rule: string
  points: number
  reason?: string
}

/** One before-and-after risk change (Update 5 fields are absent on older rows). */
export interface RiskHistoryEntry {
  id?: number
  risk_score: number
  risk_level: string
  assessed_at: string
  factors?: { rule: string; points: number }[]
  previous_score?: Nullable<number>
  previous_level?: Nullable<string>
  score_change?: Nullable<number>
  trigger_rule?: Nullable<string>
  trigger_reason?: Nullable<string>
  trigger_event_type?: Nullable<string>
  trigger_session_id?: Nullable<string>
  trigger_event_time?: Nullable<string>
  rules_added?: RuleChange[]
  rules_removed?: RuleChange[]
  explanation?: Nullable<string>
  source_ip?: string
}

export interface AttackerRiskFactor {
  rule: string
  title: string
  points: number
  sessions: string[]
  protocols: string[]
  evidence: string[]
}

export interface AttackerRisk {
  source_ip: string
  risk_score: number
  risk_level: string
  factors: {
    factors: AttackerRiskFactor[]
    context: { rule: string; title: string; sessions: string[]; evidence: string[] }[]
    raw_points: number
    capped: boolean
    window_days: number
    sessions_in_window: string[]
  }
  session_count: number
  first_seen: Nullable<string>
  last_seen: Nullable<string>
  assessed_at: string
  history?: RiskHistoryEntry[]
}

export interface RiskConfig {
  thresholds: { level: string; min: number; max: number }[]
  weights: Record<string, number>
  attacker_window_days: number
  note: string
  failed_logins?: { repeated_threshold: number; burst_threshold: number; burst_window_seconds: number; explanation: string }
  rules?: Record<string, { event_type: string; reason: string; points: number }>
}

export interface ReportSummary {
  generated_at: string
  range: { from: Nullable<string>; to: Nullable<string>; first_event: Nullable<string>; last_event: Nullable<string> }
  totals: {
    events: number; ssh_events: number; http_events: number; unique_sources: number; sessions: number
    failed_logins: number; high_risk_sessions: number; critical_sessions: number; ml_anomalies: number
    deception_events: number; honeytoken_triggers: number
  }
  alerts: { alert_type: string; protocol: string; count: number }[]
  top_sources: { source_ip: Nullable<string>; events: number; risk_score: Nullable<number>; risk_level: Nullable<string> }[]
  top_sessions: {
    session_id: string; service: string; source_ip: Nullable<string>; risk_score: Nullable<number>
    risk_level: Nullable<string>; first_seen: Nullable<string>; last_seen: Nullable<string>; reasons: string[]
    rules?: { rule: string; title: string; points: number }[]
  }[]
  deception?: {
    alert_type: string; protocol: string; session_id: Nullable<string>; source_ip: Nullable<string>
    decoy_id: Nullable<string>; filename: Nullable<string>; token_id: Nullable<string>; first_seen: string
    last_seen: Nullable<string>; repeat_count: Nullable<number>
    session_risk_score: Nullable<number>; session_risk_level: Nullable<string>
  }[]
  risk_changes?: RiskHistoryEntry[]
  note: string
}

export interface AuditEntry {
  id: number
  occurred_at: string
  username: Nullable<string>
  action: string
  outcome: string
  client_ip: Nullable<string>
  details: JsonObject
}
