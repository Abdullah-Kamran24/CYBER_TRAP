import { Link } from 'react-router-dom'
import { Laptop, Network, Users } from 'lucide-react'
import RiskBadge from '../RiskBadge'
import Timestamp from '../Timestamp'
import type { Attacker } from '../../types/attacker'
import { formatNumber } from '../../utils/format'

/** Summary card for a lab attacker or a source-IP group (never a confirmed person). */
const PROFILE_LABEL: Record<string, string> = {
  normal: 'Normal SSH user',
  bruteforce: 'SSH brute force',
  reconnaissance: 'Reconnaissance',
  file_discovery: 'File discovery',
  http: 'HTTP reconnaissance',
  honeytoken: 'Honeytoken access',
  manual: 'Remote demo laptop',
}

export default function AttackerCard({ attacker }: { attacker: Attacker }) {
  const lab = attacker.kind === 'lab_attacker'
  const pending = attacker.kind === 'pending_attribution'
  const Icon = attacker.profile === 'manual' ? Laptop : lab ? Users : Network
  return (
    <Link
      to={`/attackers/${encodeURIComponent(attacker.id)}`}
      className="card card-pad flex flex-col gap-3 transition-shadow hover:shadow-md focus-visible:shadow-md"
      aria-label={`${attacker.name}: ${attacker.session_count} sessions, observed-attacker risk ${attacker.attacker_risk_level ?? 'unassessed'}`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex min-w-0 items-center gap-3">
          <span className={`grid h-10 w-10 shrink-0 place-items-center rounded-xl ${lab ? 'bg-soft-blue text-accent-strong' : 'bg-raised text-muted'}`}>
            <Icon size={18} aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <p className="truncate font-semibold text-fg">{attacker.name}</p>
            <p className="truncate text-xs text-muted">
              {lab ? PROFILE_LABEL[attacker.profile ?? ''] ?? attacker.profile ?? 'Lab attacker'
                : pending ? 'Waiting for the real client IP (gateway address)' : 'Unlinked sessions grouped by IP'}
            </p>
          </div>
        </div>
        <span className="flex flex-col items-end gap-1">
          <RiskBadge level={attacker.attacker_risk_level} score={attacker.attacker_risk_score} showScore />
          <span className="text-[10.5px] text-faint">observed-attacker risk</span>
        </span>
      </div>
      <dl className="grid grid-cols-3 gap-2 text-center">
        {[
          ['Sessions', attacker.session_count],
          ['Failed logins', attacker.failed_logins ?? 0],
          ['Events', attacker.event_count],
        ].map(([label, value]) => (
          <div key={label as string} className="soft-panel px-2 py-2">
            <dt className="text-[11px] text-muted">{label}</dt>
            <dd className="font-mono text-[15px] font-semibold text-fg">{formatNumber(value)}</dd>
          </div>
        ))}
      </dl>
      <div className="space-y-1 text-xs text-muted">
        <p>
          Source IP <span className="font-mono text-fg-soft">{attacker.source_ip ?? 'not reported'}</span>
          {(attacker.protocols?.length ?? 0) > 0 && <span className="ml-1 text-faint">· protocols {attacker.protocols?.join(' + ')}</span>}
          {attacker.ssh_sessions > 0 && <span className="chip ml-2 px-1.5 py-0 text-[10.5px]">SSH {attacker.ssh_sessions}</span>}
          {attacker.http_sessions > 0 && <span className="chip ml-1 px-1.5 py-0 text-[10.5px]">HTTP {attacker.http_sessions}</span>}
        </p>
        {(attacker.client_fingerprint || attacker.clients[0]) && (
          <p className="truncate">
            Client <span className="font-mono text-fg-soft">{attacker.client_fingerprint ?? attacker.clients[0]}</span>
          </p>
        )}
        <p>
          Highest session risk <span className="font-mono text-fg-soft">{attacker.highest_risk ?? '—'}</span>
          {attacker.highest_risk_level ? ` (${attacker.highest_risk_level})` : ''}
        </p>
        <p>
          Last seen <Timestamp value={attacker.last_seen} />
          {attacker.run_name && <span className="ml-1 text-faint">· {attacker.run_name}</span>}
        </p>
        {pending && (
          <p className="text-risk-medium">Not an attacker address: this is the ingress gateway inside Docker. The session is re-attributed once the gateway log is matched.</p>
        )}
        {attacker.error && <p className="text-risk-critical">Simulator reported: {attacker.error}</p>}
        {lab && attacker.session_count === 0 && !attacker.error && (
          <p className="text-faint">No captured session linked yet (export logs and run the pipeline).</p>
        )}
      </div>
    </Link>
  )
}

