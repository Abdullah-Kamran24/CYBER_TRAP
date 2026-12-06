import { Globe2, ShieldAlert } from 'lucide-react'
import Panel from './Panel'
import StatusBadge from './StatusBadge'
import Timestamp from './Timestamp'
import CommandBlock from './CommandBlock'
import type { LabStatus } from '../types/api'

const CLASS_LABEL: Record<string, string> = {
  public: 'publicly routable',
  'cgnat-shared': 'CGNAT shared address (100.64.0.0/10)',
  private: 'private (LAN)',
  loopback: 'loopback',
  'link-local': 'link-local',
  invalid: 'not detected',
  unknown: 'not detected',
}

/**
 * Remote access mode of the ingress gateway and the last public IP check.
 * Read-only: the dashboard never enables public exposure (only remote_access.sh does).
 */
export default function RemoteAccessPanel({ status }: { status: LabStatus | undefined }) {
  const remote = status?.remote_access
  const ip = status?.public_ip
  const ingress = status?.lab?.containers?.find((c) => c.name.includes('ingress'))
  const mode = remote?.enabled ? remote.mode : 'disabled'
  const cgnat = ip && (ip.public_ip_class === 'cgnat-shared' || ip.lan_ip_class === 'cgnat-shared' || ip.cgnat === 'likely')
  return (
    <Panel
      className="mt-4 md:mt-6"
      title={<span className="flex items-center gap-2"><Globe2 size={15} aria-hidden="true" /> Remote access to the honeypots</span>}
      description="Only TCP 8080 (fake portal) and 2222 (fake SSH) can ever be published, by the ingress gateway. The dashboard (5173), backend (5000), database and real SSH (22) always stay private."
      actions={
        <StatusBadge
          state={mode === 'public' ? 'warn' : mode === 'lan' ? 'ok' : 'neutral'}
          label={mode === 'public' ? 'PUBLIC mode (internet)' : mode === 'lan' ? 'LAN mode (one approved laptop)' : 'Disabled (lab only)'}
        />
      }
    >
      <div className="grid grid-cols-1 gap-4 p-4 md:grid-cols-2 md:p-5">
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-[13px]">
          <dt className="text-muted">Mode</dt>
          <dd className="font-medium text-fg">{mode === 'public' ? 'Public: any internet client, rate limited' : mode === 'lan' ? 'LAN: approved client only' : 'Disabled'}</dd>
          <dt className="text-muted">Published on</dt>
          <dd className="font-mono text-fg-soft">{remote?.lan_ip ? `${remote.lan_ip}:8080, ${remote.lan_ip}:2222` : '—'}</dd>
          {mode === 'lan' && (<><dt className="text-muted">Approved client</dt><dd className="font-mono text-fg-soft">{remote?.client_ip ?? '—'}</dd></>)}
          <dt className="text-muted">Gateway container</dt>
          <dd>{ingress ? <StatusBadge state={ingress.running && ingress.isolated ? 'ok' : 'down'} label={ingress.running ? (ingress.isolated ? 'Running, approved design' : 'Design check failed') : 'Stopped'} /> : <span className="text-faint">not present</span>}</dd>
          {remote?.enabled_at && (<><dt className="text-muted">Enabled</dt><dd className="text-fg-soft"><Timestamp value={remote.enabled_at} /></dd></>)}
        </dl>
        <div className="soft-panel space-y-1.5 p-3 text-[13px]">
          <p className="eyebrow">Last public IP check</p>
          {ip ? (
            <>
              <p>
                Public IPv4 of this connection: <span className="font-mono font-semibold text-fg">{ip.public_ip ?? 'not detected'}</span>{' '}
                <span className="text-muted">({CLASS_LABEL[ip.public_ip_class] ?? ip.public_ip_class})</span>
              </p>
              <p className="text-muted">
                LAN IP <span className="font-mono text-fg-soft">{ip.lan_ip ?? '—'}</span> · router <span className="font-mono text-fg-soft">{ip.router ?? '—'}</span> · checked <Timestamp value={ip.checked_at} relative />
              </p>
              {cgnat && (
                <p className="flex items-start gap-1.5 text-risk-high">
                  <ShieldAlert size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
                  CGNAT detected: router port forwarding will not work on this connection. Use a VPS or a tunnel that forwards only 8080 and 2222.
                </p>
              )}
              <p className="text-[12px] text-faint">
                This address belongs to the internet connection. It is <strong>not</strong> proof that the honeypots are reachable:
                public mode, router forwarding (TCP 8080/2222 → LAN IP) and a test from mobile data are required. The address changes
                when the laptop joins another network: run the check again and share the new address.
              </p>
            </>
          ) : (
            <p className="text-muted">Not checked yet. Run the command below on Laptop 1.</p>
          )}
        </div>
      </div>
      <div className="grid grid-cols-1 gap-3 border-t border-line-soft p-4 md:grid-cols-2 md:p-5">
        <CommandBlock description="Show the public IP and check for CGNAT (read-only)" command="./scripts/remote_access.sh public-ip" />
        <CommandBlock description="Current mode, published ports and firewall rules" command="./scripts/remote_access.sh status" />
        <CommandBlock description="LAN mode: allow one laptop on the same Wi-Fi" command="./scripts/remote_access.sh enable --lan-ip <LAPTOP1_IP> --client <LAPTOP2_IP>" />
        <CommandBlock description="Public mode (asks you to type PUBLIC; router forwarding is manual)" command="./scripts/remote_access.sh enable-public" />
        <CommandBlock description="Turn public mode off (then remove the router forwarding)" command="./scripts/remote_access.sh disable-public" />
        <CommandBlock description="Turn any remote access off" command="./scripts/remote_access.sh disable" />
      </div>
    </Panel>
  )
}
