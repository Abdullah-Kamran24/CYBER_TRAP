import type { Page, Route } from '@playwright/test'

/**
 * Isolated API fixtures. Every /api request is intercepted, so E2E tests never
 * touch the real SQLite database and do not need Flask running.
 * The shapes mirror real responses captured from the Phase 8 backend.
 */

export const SSH_ID = '5c7fe2839b1f'
export const HTTP_ID = 'HTTP_84ab80ecf85a4b70b0a957fc16f492d1'
export const XSS = '<img src=x onerror=alert(1)>'

const sshSession = {
  session_id: SSH_ID,
  source_ip: '172.20.0.3',
  service: 'SSH',
  first_seen: '2026-11-27T19:05:56.309535+00:00',
  last_seen: '2026-11-27T19:08:28.977627+00:00',
  risk_score: 65,
  risk_level: 'High',
}
const httpSession = {
  session_id: HTTP_ID,
  source_ip: '172.20.0.4',
  service: 'HTTP',
  first_seen: '2026-11-28T13:07:17.285966+00:00',
  last_seen: '2026-11-28T13:07:17.300206+00:00',
  risk_score: 100,
  risk_level: 'Critical',
}

function toPage<T>(items: T[], url: URL) {
  return {
  items,
  total: items.length,
  limit: Number(url.searchParams.get('limit') ?? 50),
  offset: Number(url.searchParams.get('offset') ?? 0),
  }
}

const labAttacker = {
  id: 'RUN_E2E-A',
  kind: 'lab_attacker',
  name: 'Attacker A',
  attacker_type: 'Shell reconnaissance',
  profile: 'reconnaissance',
  category: 'reconnaissance',
  source_ip: '172.20.0.3',
  source_identifier: 'cybertrap_attacker_run_e2e_a',
  client_fingerprint: 'SSH-2.0-PuTTY_Release_0.81',
  lab_run_id: 'RUN_E2E',
  run_name: 'E2E run',
  active_from: '2026-11-27T19:05:50+00:00',
  active_until: '2026-11-27T19:08:40+00:00',
  error: null,
  session_count: 1,
  ssh_sessions: 1,
  http_sessions: 0,
  event_count: 25,
  highest_risk: 65,
  highest_risk_level: 'High',
  first_seen: sshSession.first_seen,
  last_seen: sshSession.last_seen,
  session_ids: [SSH_ID],
  ml_anomalies: 1,
  clients: ['SSH-2.0-PuTTY_Release_0.81'],
  attacker_risk_score: 60,
  attacker_risk_level: 'High',
  protocols: ['SSH'],
}
const ipGroup = {
  ...labAttacker,
  id: 'ip:172.20.0.4',
  kind: 'source_ip_group',
  name: 'Source 172.20.0.4',
  attacker_type: 'Unlinked sessions grouped by source IP',
  profile: null,
  category: null,
  source_ip: '172.20.0.4',
  source_identifier: null,
  client_fingerprint: null,
  lab_run_id: null,
  run_name: null,
  session_count: 1,
  ssh_sessions: 0,
  http_sessions: 1,
  event_count: 14,
  highest_risk: 100,
  highest_risk_level: 'Critical',
  session_ids: [HTTP_ID],
  ml_anomalies: 0,
  clients: [],
}

export const fixtures = {
  health: { status: 'ready', missing_tables: [], model_file_exists: true, mode: 'local_lab' },
  dashboard: {
    stats: {
      total_sessions: 2,
      unique_sources: 2,
      total_events: 27,
      failed_logins: 0,
      high_risk_sessions: 2,
      unassessed_sessions: 0,
      anomalies: 1,
      honeytoken_triggers: 1,
      suspicious_events: 9,
    },
    by_service: [
      { service: 'HTTP', count: 1 },
      { service: 'SSH', count: 1 },
    ],
    by_risk: [
      { risk_level: 'Critical', count: 1 },
      { risk_level: 'High', count: 1 },
    ],
    recent_sessions: [httpSession, sshSession],
  },
  sessions: [httpSession, sshSession],
  events: [
    {
      session_id: SSH_ID,
      event_type: 'cowrie.command.input',
      event_time: '2026-11-27T19:07:35.000000+00:00',
      service: 'SSH',
      source_ip: '172.20.0.3',
      username: null,
      command: XSS,
      client_version: null,
      details: null,
      event_key: '7',
    },
    {
      session_id: HTTP_ID,
      event_type: 'http.honeytoken.triggered',
      event_time: '2026-11-28T13:07:17.300206+00:00',
      service: 'HTTP',
      source_ip: '172.20.0.4',
      username: null,
      command: null,
      client_version: null,
      details: { token_id: 'DEMO_TOKEN_001' },
      event_key: '530da38ff85547bba21e8d271caaed53',
    },
  ],
  investigation: {
    session: sshSession,
    risk: {
      session_id: SSH_ID,
      service: 'SSH',
      rule_score: 50,
      ml_points: 15,
      risk_score: 65,
      risk_level: 'High',
      reasons: ['System discovery sequence: +15', 'Successful login to the decoy: +20', 'ML anomaly flag (synthetic baseline): +15'],
      evidence: [
        { rule: 'decoy_login', title: 'Successful login to the decoy', points: 20, evidence: ["19:06:41 login accepted for 'admin'"] },
        { rule: 'discovery', title: 'System discovery sequence', points: 15, evidence: ['19:07:35 $ whoami', '19:07:40 $ uname -a'] },
        { rule: 'ml_anomaly', title: 'Isolation Forest anomaly (synthetic training data)', points: 15, evidence: ['Decision score -0.0663 (below 0 is unusual)'] },
      ],
      updated_at: '2026-11-28T13:46:05.156969+00:00',
    },
    device: {
      session_id: SSH_ID,
      source_ip: '172.20.0.3',
      protocol: 'SSH',
      client_family: 'OpenSSH',
      client_version: 'SSH-2.0-OpenSSH_10.3',
      hassh: 'eeca2460550b9ded084ecf2f70a75356',
      fingerprint_id: 'CT_1fa1180c',
      operating_system: 'Unknown',
      physical_device: 'Unknown',
      mac_address: null,
      fingerprint_basis: 'Version and HASSH',
    },
    geolocation: null,
    chain: {
      session_id: SSH_ID,
      start_time: sshSession.first_seen,
      end_time: sshSession.last_seen,
      duration_seconds: 152.668,
      total_events: 3,
      failed_logins: 0,
      successful_logins: 1,
      command_count: 1,
      unique_usernames: 1,
      stage_count: 3,
      stages: ['Connection', 'Authentication', 'Identity discovery'],
      summary: 'Observed session contained 3 events.',
      session_status: 'Closed',
      updated_at: '2026-11-28T13:46:03.797975+00:00',
    },
    behavior: null,
    ml: {
      session_id: SSH_ID,
      model_version: 'synthetic_v1',
      decision_score: -0.0663,
      is_anomaly: 1,
      explanation: 'Session differs from the synthetic training baseline.',
      updated_at: '2026-11-28T13:46:05.156969+00:00',
    },
    deception: null,
    related: {
      correlation: {
        basis: 'source_ip_within_window',
        window_hours: 24,
        note: 'Possible correlation only: the sessions share a source IP address and were active within 24 hours of each other. A shared IP address is not proof of the same attacker (for example NAT, a shared lab client or a proxy).',
      },
      ssh_sessions: [],
      http_events: [
        {
          session_id: HTTP_ID,
          event_key: 'rel1',
          event_type: 'http.decoy.accessed',
          event_time: '2026-11-28T13:07:17.300206+00:00',
          details: { filename: 'admin_panel_backup.txt', path: '/documents/admin_panel_backup.txt' },
        },
      ],
    },
    timeline: [
      { event_id: 1, event_time: '2026-11-27T19:05:56.309535+00:00', sequence_number: 1, stage: 'Connection', description: 'SSH connection established', event_type: 'cowrie.session.connect', username: null, command: null },
      { event_id: 4, event_time: '2026-11-27T19:06:41.000000+00:00', sequence_number: 2, stage: 'Authentication', description: 'Decoy login accepted', event_type: 'cowrie.login.success', username: 'admin', command: null },
      { event_id: 7, event_time: '2026-11-27T19:07:35.000000+00:00', sequence_number: 3, stage: 'Identity discovery', description: 'Observed command', event_type: 'cowrie.command.input', username: null, command: XSS },
    ],
  },
  mlResults: [
    { session_id: SSH_ID, model_version: 'synthetic_v1', decision_score: -0.0663, is_anomaly: 1, explanation: 'Session differs from the synthetic training baseline.', updated_at: '2026-11-28T13:46:05Z' },
  ],
  evaluation: {
    origin: 'synthetic',
    training_rows: 600,
    test_rows: 300,
    model_version: 'synthetic_v1',
    sklearn_version: '1.8.0',
    confusion_matrix: [
      [143, 7],
      [67, 83],
    ],
    metrics: {
      '0': { precision: 0.681, recall: 0.9533, 'f1-score': 0.7944, support: 150 },
      '1': { precision: 0.9222, recall: 0.5533, 'f1-score': 0.6917, support: 150 },
      accuracy: 0.7533,
    },
  },
  attackers: { items: [labAttacker, ipGroup], total: 2, note: 'Lab attacker IDs are simulation identities (or the approved demo laptop), not real people.' },
  attackerDetail: {
    ...labAttacker,
    sessions: [{ ...sshSession, lab_attacker_id: 'RUN_E2E-A', attacker_name: 'Attacker A', event_count: 25, duration_seconds: 152 }],
    fingerprints: [],
    stages: [{ stage: 'Identity discovery', count: 2 }, { stage: 'Credential access', count: 1 }],
    source_profile: {
      observed: {
        source_ip: '172.20.0.3', ip_type: 'Private or reserved', protocols: ['SSH'], first_seen: sshSession.first_seen, last_seen: sshSession.last_seen,
        total_sessions: 1, total_events: 25, failed_logins: 2, ssh_client_versions: ['SSH-2.0-OpenSSH_9.6p1'], ssh_hassh: ['ec7378c1a92f5a8dde7e8b7a1ddf33d1'],
        user_agents: [], http_paths: [],
      },
      inferred: ['SSH client banner suggests OpenSSH (the banner can be changed by the client).'],
      unavailable: ['Real identity of the person (not observable by a honeypot)', 'Physical device and MAC address (not visible across routed networks)', 'Geolocation (private or lab address, or no GeoIP estimate)'],
      note: 'An IP address can be shared by several people or devices (NAT, VPN, lab gateway).',
    },
    attacker_risk: {
      source_ip: '172.20.0.3', risk_score: 60, risk_level: 'High', session_count: 1, first_seen: sshSession.first_seen, last_seen: sshSession.last_seen, assessed_at: '2026-11-28T13:10:00+00:00',
      factors: {
        factors: [
          { rule: 'credential_access', title: 'Suspicious command: sensitive credential file accessed', points: 20, sessions: [SSH_ID], protocols: ['SSH'], evidence: [`${SSH_ID}: 19:07:40 $ cat /etc/passwd`] },
          { rule: 'ssh_decoy_access', title: 'SSH decoy file accessed', points: 20, sessions: [SSH_ID], protocols: ['SSH'], evidence: [`${SSH_ID}: 19:07:41 DEC-SSH-001 /root/admin_passwords.txt`] },
          { rule: 'failed_single', title: 'Failed login', points: 5, sessions: [SSH_ID], protocols: ['SSH'], evidence: [] },
        ],
        context: [], raw_points: 45, capped: false, window_days: 30, sessions_in_window: [SSH_ID],
      },
      history: [{ risk_score: 60, risk_level: 'High', assessed_at: '2026-11-28T13:10:00+00:00' }],
    },
    deception_alerts: [],
    timeline: [],
    http_activity: [],
    commands: [{ session_id: SSH_ID, event_time: sshSession.first_seen, command: 'cat /etc/passwd' }],
    logins: [{ event_type: 'cowrie.login.success', username: 'root', count: 1 }],
    note: 'Lab attacker IDs are simulation identities (or the approved demo laptop), not real people.',
  },
  labStatus: {
    lab: {
      checked_at: '2026-11-28T13:10:00Z',
      network: { name: 'cybertrap_lab', exists: true, internal: true },
      containers: [
        { name: 'cybertrap_cowrie', exists: true, running: true, lab_ip: '172.20.0.2', networks: 'cybertrap_lab', isolated: true },
        { name: 'cybertrap_http', exists: true, running: true, lab_ip: '172.20.0.5', networks: 'cybertrap_lab', isolated: true },
      ],
      remote_access: false,
      isolated: true,
    },
    live_pipeline: { state: 'idle', checked_at: '2026-11-28T13:10:00Z', last_run_at: '2026-11-28T13:09:55Z', interval_seconds: 5 },
    database: { status: 'ok', migration_version: 10, last_event: '2026-11-28T13:07:17+00:00', size_bytes: 524288 },
    backend: { status: 'ok', checked_at: '2026-11-28T13:10:00Z' },
    last_collection: '2026-11-28T13:09:55Z',
    controls_enabled: false,
    remote_access: { enabled: false, mode: 'disabled' },
    public_ip: {
      checked_at: '2026-11-28T13:00:00+00:00', public_ip: '100.72.14.9', public_ip_class: 'cgnat-shared', service: 'https://api.ipify.org',
      lan_ip: '192.168.1.25', lan_ip_class: 'private', interface: 'wlo1', router: '192.168.1.1', local_ips: ['192.168.1.25'],
      cgnat: 'likely', reachable_verified: false, note: 'The public IP belongs to the internet connection.',
    },
    pending_attribution: 0,
    note: 'Container status is written by the lab scripts.',
  },
  labRuns: {
    items: [{ id: 'RUN_E2E', name: 'E2E run', scenario: 'all', started_at: '2026-11-27T19:05:50+00:00', ended_at: '2026-11-27T19:08:40+00:00', status: 'completed', description: '1 attacker', created_at: '2026-11-27T19:05:50+00:00', attacker_count: 1 }],
    total: 1,
  },
  topology: {
    generated_at: '2026-11-28T13:10:00Z',
    lab_status_checked_at: '2026-11-28T13:10:00Z',
    note: 'Built from stored sessions.',
    nodes: [
      { id: 'cowrie', type: 'honeypot', label: 'Cowrie SSH honeypot', service: 'SSH', container: 'cybertrap_cowrie', ip: '172.20.0.2', port: 2222, status: 'running', events: 25, sessions: 1, last_event: sshSession.last_seen },
      { id: 'http', type: 'honeypot', label: 'HTTP decoy', service: 'HTTP', container: 'cybertrap_http', ip: '172.20.0.5', port: 8080, status: 'running', events: 14, sessions: 1, last_event: httpSession.last_seen },
      { id: 'collector', type: 'pipeline', label: 'Event collector', status: 'data' },
      { id: 'database', type: 'pipeline', label: 'SQLite database', status: 'data' },
      { id: 'analysis', type: 'pipeline', label: 'Analysis engine', status: 'data' },
      { id: 'dashboard', type: 'pipeline', label: 'Dashboard', status: 'data' },
      { id: 'RUN_E2E-A', type: 'attacker', label: 'Attacker A', kind: 'lab_attacker', profile: 'reconnaissance', ip: '172.20.0.3', sessions: 1, events: 25, risk_score: 65, risk_level: 'High', last_event: sshSession.last_seen, via_gateway: false },
    ],
    edges: [
      { source: 'RUN_E2E-A', target: 'cowrie', kind: 'attack', service: 'SSH', sessions: 1, events: 25, risk_score: 65, risk_level: 'High', session_ids: [SSH_ID], last_event: sshSession.last_seen, via_gateway: false },
      { source: 'cowrie', target: 'collector', kind: 'data', label: 'Cowrie JSON log' },
      { source: 'collector', target: 'database', kind: 'data', label: 'normalised events' },
    ],
  },
  mapSummary: {
    total_records: 1, unique_ips: 1, public_ips: 0, non_public_ips: 1, public_with_coordinates: 0, country_only: 0,
    public_without_match: 0, invalid_or_unavailable: 0, database_problems: 0,
    by_status: [{ status: 'Non public IP', count: 1 }], by_type: [{ ip_type: 'Private or reserved', count: 1 }],
    http_sources: [{ ip_type: 'Private or reserved', count: 1 }],
    note: 'Private lab addresses have no public geography and are never given coordinates.',
  },
  mlStatus: {
    model_name: 'Isolation Forest (scikit-learn)', model_version: 'synthetic_v1', sklearn_version: '1.8.0', training_origin: 'synthetic',
    disclaimer: 'Trained and evaluated on SYNTHETIC sessions.', metrics: {},
    model_file: { exists: true, size_bytes: 1000, modified_at: '2026-11-27T10:00:00Z' },
    results: { scored_sessions: 1, anomalies: 1, latest_prediction: '2026-11-28T13:09:58Z', model_versions: ['synthetic_v1'], unscored_sessions: 0 },
    status: 'ready',
    limitations: ['An anomaly flag adds at most 15 points and can never by itself raise a session to Critical.'],
  },
  fingerprints: { ssh: [], http: [], note: 'A fingerprint never identifies a person.' },
  reports: {
    items: ['sessions', 'events', 'risks', 'attackers', 'deception', 'ml'].map((type) => ({
      type, description: `${type} export`, formats: ['csv', 'json'], url: `/api/reports/export?type=${type}&format=csv`,
    })),
  },
  comparison: {
    session_a: { ...sshSession, lab_attacker: null },
    session_b: { ...httpSession, lab_attacker: null },
    verdict: 'No supporting evidence of a relationship in the stored data.',
    evidence: [],
    fingerprint: { level: 'Insufficient evidence', matched: [], different: [], explanation: 'Fingerprints describe client software.' },
    commands: { overlap: [], similarity: null, count_a: 3, count_b: 0 },
    http_paths: { overlap: [] },
    authentication: { usernames_a: ['root'], usernames_b: [], failed_a: 0, failed_b: 0, similarity: null },
    timing: { average_command_interval_a: 1.2, average_command_interval_b: null, similarity: null },
    behaviour: null,
    services: { a: 'SSH', b: 'HTTP', same_service: false },
    ip_relationship: { relation: 'Same /24 network (for example the same lab network)', a: '172.20.0.3', b: '172.20.0.4' },
    note: 'Potentially related activity is shown with its supporting evidence; not proof that the same person was involved.',
  },
  deception: {
    stats: { sessions: 1, decoy_accesses: 3, honeytoken_triggers: 1 },
    files: [
      { filename: 'server_config.txt', count: 1 },
      { filename: 'financial_report.txt', count: 1 },
      { filename: 'employee_records.txt', count: 1 },
    ],
    levels: [{ level: 3, count: 1 }],
  },
}

const notifications = [
  {
    id: 12, source_key: 'alert:x', kind: 'alert', title: 'HTTP decoy downloaded', severity: 'high', protocol: 'HTTP',
    event_type: 'decoy.downloaded', source_ip: '172.20.0.4', session_id: HTTP_ID, event_time: '2026-11-28T13:07:17.300206+00:00',
    details: { decoy_id: 'DEC-HTTP-002', filename: 'customer_records.csv', risk_level: 'Critical', risk_score: 100 },
    created_at: '2026-11-28T13:07:20+00:00', read: false,
  },
  {
    id: 11, source_key: 'ssh:4', kind: 'event', title: 'SSH login failed', severity: 'low', protocol: 'SSH',
    event_type: 'cowrie.login.failed', source_ip: '172.20.0.3', session_id: SSH_ID, event_time: '2026-11-27T19:06:00+00:00',
    details: { username: 'root', risk_level: 'High', risk_score: 65 }, created_at: '2026-11-27T19:06:05+00:00', read: true,
  },
]

export const deceptionOverview = {
  decoys: [
    { decoy_id: 'DEC-HTTP-001', protocol: 'HTTP', filename: 'database_backup.sql', location: '/portal/documents/database_backup.sql', description: 'Fake operations database dump (contains HT-001)', accesses: 1, downloads: 1, last_seen: '2026-11-28T13:07:17+00:00' },
    { decoy_id: 'DEC-HTTP-002', protocol: 'HTTP', filename: 'customer_records.csv', location: '/portal/documents/customer_records.csv', description: 'Fake customer export', accesses: 0, downloads: 1, last_seen: '2026-11-28T13:07:17+00:00' },
    { decoy_id: 'DEC-SSH-001', protocol: 'SSH', filename: 'admin_passwords.txt', location: '/root/admin_passwords.txt', description: 'Fake admin password list in Cowrie', accesses: 1, downloads: 0, last_seen: '2026-11-27T19:07:40+00:00' },
  ],
  honeytokens: [
    { token_id: 'HT-001', token_type: 'API credential', status: 'Active', planted_in: ['DEC-HTTP-001 database_backup.sql (api_credentials table)', 'DEC-SSH-003 /root/config.txt'], monitored_endpoint: 'HTTP honeypot /api/v1/integrations/status', trigger: 'Only when the key is presented to the monitored endpoint (viewing or downloading the file does not trigger it).', triggers: 1, presentations: 2, last_triggered: '2026-11-28T13:07:17+00:00' },
  ],
  totals: { decoy_accesses: 2, decoy_downloads: 2, honeytoken_triggers: 1, sources: 2 },
  note: 'A decoy access means a fake file was opened or downloaded. A honeytoken trigger means the fake API key was actually presented to the monitored endpoint.',
}

const deceptionAlerts = [
  { alert_key: 'a1', alert_type: 'honeytoken.triggered', protocol: 'HTTP', session_id: HTTP_ID, source_ip: '172.20.0.4', decoy_id: null, filename: null, token_id: 'HT-001', token_type: 'API credential', request_path: '/api/v1/integrations/status', first_seen: '2026-11-28T13:07:17+00:00', last_seen: '2026-11-28T13:07:18+00:00', repeat_count: 2, details: {} },
  { alert_key: 'a2', alert_type: 'decoy.downloaded', protocol: 'HTTP', session_id: HTTP_ID, source_ip: '172.20.0.4', decoy_id: 'DEC-HTTP-002', filename: 'customer_records.csv', token_id: null, token_type: null, request_path: '/portal/documents/customer_records.csv/download', first_seen: '2026-11-28T13:07:16+00:00', last_seen: '2026-11-28T13:07:16+00:00', repeat_count: 1, details: {} },
  { alert_key: 'a3', alert_type: 'decoy.accessed', protocol: 'SSH', session_id: SSH_ID, source_ip: '172.20.0.3', decoy_id: 'DEC-SSH-001', filename: 'admin_passwords.txt', token_id: null, token_type: null, request_path: '/root/admin_passwords.txt', first_seen: '2026-11-27T19:07:40+00:00', last_seen: '2026-11-27T19:07:40+00:00', repeat_count: 1, details: { command: 'cat admin_passwords.txt' } },
]

const reportSummary = {
  generated_at: '2026-12-01T10:00:00+00:00',
  range: { from: null, to: null, first_event: '2026-11-27T19:05:56+00:00', last_event: '2026-11-28T13:07:17+00:00' },
  totals: { events: 39, ssh_events: 25, http_events: 14, unique_sources: 2, sessions: 2, failed_logins: 3, high_risk_sessions: 1, critical_sessions: 1, ml_anomalies: 1, deception_events: 2, honeytoken_triggers: 1 },
  alerts: [{ alert_type: 'honeytoken.triggered', protocol: 'HTTP', count: 1 }],
  top_sources: [{ source_ip: '172.20.0.4', events: 14, risk_score: 85, risk_level: 'Critical' }],
  top_sessions: [{ session_id: HTTP_ID, service: 'HTTP', source_ip: '172.20.0.4', risk_score: 100, risk_level: 'Critical', first_seen: null, last_seen: null, reasons: ['Honeytoken presented to the monitored endpoint: +30'] }],
  note: 'All figures are counted from stored CyberTrap records for the selected range.',
}

export interface MockOptions {
  /** Not signed in: /api/auth/me reports an anonymous visitor and other routes answer 401. */
  anonymous?: boolean
  /** Return 503 with missing tables from /api/health and /api/dashboard. */
  schemaIncomplete?: boolean
  /** Abort every API request (API offline). */
  offline?: boolean
  /** Record chatbot POST bodies. */
  chatLog?: unknown[]
}

export async function mockApi(page: Page, options: MockOptions = {}) {
  await page.route('**/api/**', async (route: Route) => {
    const request = route.request()
    const url = new URL(request.url())
    // The dev server also serves source files under /src/api/; only the API is mocked.
    if (!url.pathname.startsWith('/api/')) return route.continue()
    const path = url.pathname.replace(/^\/api/, '')
    const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
      route.fulfill({ status, contentType: 'application/json', headers, body: JSON.stringify(body) })

    if (options.offline) return route.abort('connectionrefused')
    if (path === '/auth/me') {
      return json(options.anonymous
        ? { authenticated: false, username: null, auth_required: true, setup_required: false, setup_command: null }
        : { authenticated: true, username: 'admin', auth_required: true, setup_required: false })
    }
    if (path === '/auth/login' && request.method() === 'POST') {
      const body = request.postDataJSON() as { username: string; password: string }
      return body.password === 'Correct-Horse-42'
        ? json({ authenticated: true, username: body.username })
        : json({ error: 'Invalid username or password' }, 401)
    }
    if (path === '/auth/logout') return json({ authenticated: false })
    if (options.anonymous) return json({ error: 'Authentication required' }, 401)
    if (options.schemaIncomplete && path === '/health') {
      return json({ status: 'incomplete', missing_tables: ['combined_risk', 'ml_results'], model_file_exists: false, mode: 'local_lab' }, 503)
    }
    if (options.schemaIncomplete) return json({ error: 'Database unavailable or schema incomplete. Run the earlier phases.' }, 503)

    const service = url.searchParams.get('service')
    const risk = url.searchParams.get('risk_level')
    switch (true) {
      case path === '/health':
        return json(fixtures.health)
      case path === '/dashboard':
        return json(fixtures.dashboard)
      case path === '/overview':
        return json({
          ...fixtures.dashboard,
          stats: { ...fixtures.dashboard.stats, critical_sessions: 1, high_sessions: 1, successful_logins: 1, decoy_accesses: 3, active_connections: 0, lab_attackers: 1 },
          categories: [{ category: 'Credential access', service: 'SSH', count: 1 }, { category: 'Decoy file accessed', service: 'HTTP', count: 3 }],
          activity: [{ bucket: '2026-11-28T13:00:00Z', ssh: 25, http: 14 }],
          latest_events: fixtures.events.slice(0, 5),
          lab: fixtures.labStatus,
          recent_alerts: notifications,
          recent_attackers: [{ source_ip: '172.20.0.4', risk_score: 85, risk_level: 'Critical', session_count: 1, first_seen: httpSession.first_seen, last_seen: httpSession.last_seen }],
          events_by_protocol: { SSH: 25, HTTP: 14 },
        })
      case path === '/notifications':
        return json({ items: notifications, unread: 1, total: 2 })
      case path === '/notifications/read':
        return json({ updated: 1 })
      case path === '/notifications/clear':
        return json({ cleared: 2, note: 'Notification history hidden; security events were not changed.' })
      case path === '/deception/overview':
        return json(deceptionOverview)
      case path === '/deception/alerts':
        return json(toPage(deceptionAlerts.filter((a) => (!url.searchParams.get('alert_type') || a.alert_type === url.searchParams.get('alert_type')) && (!url.searchParams.get('protocol') || a.protocol === url.searchParams.get('protocol'))), url))
      case path === '/reports/summary':
        return json(reportSummary)
      case path === '/reports/summary/export':
        return route.fulfill({ status: 200, contentType: url.searchParams.get('format') === 'csv' ? 'text/csv' : 'application/pdf',
          headers: { 'Content-Disposition': 'attachment; filename="cybertrap-report.pdf"' }, body: '%PDF-1.4\n%%EOF\n' })
      case path === '/risk/changes':
        return json({ items: [{
          id: 4, source_ip: '172.20.0.4', risk_score: 60, risk_level: 'High', assessed_at: '2026-11-28T13:08:00+00:00',
          previous_score: 30, previous_level: 'Medium', score_change: 30, trigger_rule: 'honeytoken',
          trigger_reason: 'Used the planted fake API key (honeytoken).', trigger_event_type: 'honeytoken.triggered',
          trigger_session_id: HTTP_ID, trigger_event_time: '2026-11-28T13:07:17+00:00',
          rules_added: [{ rule: 'honeytoken', points: 30, reason: 'Used the planted fake API key (honeytoken).' }], rules_removed: [],
          explanation: 'Score 30 (Medium) -> 60 (High), +30. +30 Used the planted fake API key (honeytoken).',
        }] })
      case path === '/risk/config':
        return json({ thresholds: [{ level: 'Low', min: 0, max: 20 }, { level: 'Medium', min: 21, max: 40 }, { level: 'High', min: 41, max: 70 }, { level: 'Critical', min: 71, max: 100 }], weights: { failed_single: 5, failed_multiple: 15, probe: 10, credential_access: 20, decoy_access: 20, honeytoken: 30 }, attacker_window_days: 30, note: 'Configurable starting values.' })
      case path === '/audit':
        return json({ items: [{ id: 1, occurred_at: '2026-12-01T09:00:00+00:00', username: 'admin', action: 'admin.login', outcome: 'success', client_ip: '127.0.0.1', details: {} }], total: 1, limit: 25, offset: 0 })
      case path === '/attackers':
        return json(fixtures.attackers)
      case path === '/attackers/RUN_E2E-A':
        return json(fixtures.attackerDetail)
      case path.startsWith('/attackers/'):
        return json({ error: 'Attacker not found' }, 404)
      case path === '/lab/status':
        return json(fixtures.labStatus)
      case path === '/lab/runs':
        return json(fixtures.labRuns)
      case path === '/topology':
        return json(fixtures.topology)
      case path === '/topology/events':
        return json({ items: fixtures.events.filter((e) => e.session_id === SSH_ID).map((e) => ({ ...e, lab_attacker_id: 'RUN_E2E-A', risk_level: 'High', target: 'cowrie', actor: 'RUN_E2E-A', category: e.event_type })), total: 1, limit: 1000, note: 'Recorded events in stored order.' })
      case path === '/map/summary':
        return json(fixtures.mapSummary)
      case path === '/ml/status':
        return json(fixtures.mlStatus)
      case path === '/fingerprints':
        return json(fixtures.fingerprints)
      case path === '/reports':
        return json(fixtures.reports)
      case path === '/compare':
        return json(fixtures.comparison)
      case path === '/attack-chains/http':
        return json(toPage([], url))
      case path === '/stream':
        // One stored event, delivered like the real Server-Sent Events stream.
        return route.fulfill({
          status: 200,
          contentType: 'text/event-stream',
          body:
            'retry: 60000\n\n' +
            'id: 1:0\nevent: hello\ndata: {"kind":"stream.hello","label":"Live stream connected","cursor":"1:0"}\n\n' +
            `id: 2:0\nevent: cybertrap\ndata: ${JSON.stringify({ kind: 'ssh.command', label: 'Shell command', service: 'SSH', session_id: SSH_ID, source_ip: '172.20.0.3', command: 'cat /etc/passwd', event_type: 'cowrie.command.input', event_time: sshSession.last_seen, event_key: '99' })}\n\n` +
            `id: 2:0:13\nevent: cybertrap\ndata: ${JSON.stringify({ kind: 'notification', label: 'Honeytoken triggered', service: 'HTTP', session_id: HTTP_ID, source_ip: '172.20.0.4', event_type: 'honeytoken.triggered', event_time: httpSession.last_seen, event_key: 'n13', notification: { id: 13, kind: 'alert', title: 'Honeytoken triggered', severity: 'critical', protocol: 'HTTP', event_type: 'honeytoken.triggered', source_ip: '172.20.0.4', session_id: HTTP_ID, event_time: httpSession.last_seen, details: { token_id: 'HT-001' }, read: false } })}\n\n`,
        })
      case path === '/sessions':
        return json(
          toPage(fixtures.sessions.filter((s) => (!service || s.service === service) && (!risk || s.risk_level === risk)), url),
        )
      case path === `/sessions/${SSH_ID}`:
        return json(fixtures.investigation)
      case path.startsWith('/sessions/'):
        return json({ error: 'Session not found' }, 404)
      case path === '/events':
        return json(toPage(fixtures.events.filter((e) => !service || e.service === service), url))
      case path === '/devices':
        return json(toPage([fixtures.investigation.device], url))
      case path === '/geolocation':
      case path === '/map':
      case path === '/behavior':
        return json(toPage([], url))
      case path === '/attack-chains':
        return json(toPage([fixtures.investigation.chain], url))
      case path === '/ml/results':
        return json(toPage(fixtures.mlResults, url))
      case path === '/ml/evaluation':
        return json(fixtures.evaluation)
      case path === '/risks':
        return json(toPage([fixtures.investigation.risk], url))
      case path === '/deception':
        return json(fixtures.deception)
      case path === '/deception/events':
        return json(
          toPage(
            [
              { event_key: 'd1', session_id: HTTP_ID, event_type: 'http.decoy.accessed', event_time: httpSession.last_seen, details: { filename: 'admin_panel_backup.txt', path: '/documents/admin_panel_backup.txt' }, source_ip: '172.20.0.4' },
              { event_key: 'd2', session_id: HTTP_ID, event_type: 'http.probe.suspicious', event_time: httpSession.first_seen, details: { path: '/admin', method: 'GET' }, source_ip: '172.20.0.4' },
            ].filter((e) => !url.searchParams.get('event_type') || e.event_type === url.searchParams.get('event_type')),
            url,
          ),
        )
      case path === '/honeytokens':
        return json(toPage([{ event_key: 'k1', session_id: HTTP_ID, event_type: 'http.honeytoken.triggered', event_time: httpSession.last_seen, details: { token_id: 'DEMO_TOKEN_001' } }], url))
      case path === '/chatbot' && request.method() === 'POST': {
        const body = request.postDataJSON() as { question: string; session_id?: string }
        options.chatLog?.push(body)
        return json({
          answer: 'Found 2 high or critical risk sessions (up to 10). Scores are experimental.',
          evidence: [httpSession, sshSession],
        })
      }
      case path === `/reports/${SSH_ID}`:
        return json(fixtures.investigation, 200, { 'Content-Disposition': 'attachment; filename="cybertrap-investigation.json"' })
      default:
        return json({ error: 'Not Found' }, 404)
    }
  })
}
