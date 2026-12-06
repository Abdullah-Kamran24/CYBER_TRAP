import { useMemo, useState } from 'react'
import { Info, Network, Users } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import Panel from '../components/Panel'
import QueryView from '../components/QueryView'
import EmptyState from '../components/EmptyState'
import FilterBar, { FilterField } from '../components/FilterBar'
import AttackerCard from '../components/attackers/AttackerCard'
import MetricCard from '../components/MetricCard'
import { useAttackers } from '../hooks/useApi'

export default function Attackers() {
  const attackers = useAttackers()
  const [kind, setKind] = useState<'all' | 'lab_attacker' | 'source_ip_group' | 'pending_attribution'>('all')
  const [search, setSearch] = useState('')

  const filtered = useMemo(() => {
    const items = attackers.data?.items ?? []
    const text = search.trim().toLowerCase()
    return items.filter(
      (a) =>
        (kind === 'all' || a.kind === kind) &&
        (!text || [a.name, a.source_ip, a.profile, a.run_name].some((v) => v && v.toLowerCase().includes(text))),
    )
  }, [attackers.data, kind, search])

  const items = attackers.data?.items ?? []
  const lab = items.filter((a) => a.kind === 'lab_attacker')

  return (
    <div>
      <PageHeader
        eyebrow="Monitoring"
        title="Attackers"
        description="Every observed source with its aggregated observed-attacker risk. Lab attacker identities come from the simulation manifest (or the approved demo laptop); other sessions are grouped by source IP. Open a card for the full profile, fingerprints, timeline and risk evidence."
      />

      <div role="note" className="mb-5 flex items-start gap-3 rounded-xl border border-accent/30 bg-soft-blue px-4 py-3 text-[13px] text-fg-soft">
        <Info size={17} className="mt-0.5 shrink-0 text-accent-strong" aria-hidden="true" />
        <p>
          <strong className="font-semibold text-fg">An attacker here is a lab identity, not a confirmed person.</strong> Lab attackers
          are simulation identities; source-IP groups only share an address, which can be NAT, a proxy or the shared lab client.
        </p>
      </div>

      <div className="mb-5 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <MetricCard label="Lab attackers" value={lab.length} icon={Users} accent="#38BDF8" loading={attackers.isPending} />
        <MetricCard label="Source-IP groups" value={items.length - lab.length} icon={Network} accent="#818CF8" loading={attackers.isPending} />
        <MetricCard
          label="Distinct source IPs"
          value={new Set(items.map((a) => a.source_ip).filter(Boolean)).size}
          icon={Network}
          accent="#22D3EE"
          loading={attackers.isPending}
        />
        <MetricCard
          label="High or Critical sources"
          value={items.filter((a) => a.attacker_risk_level === 'High' || a.attacker_risk_level === 'Critical').length}
          icon={Users}
          accent="#E11D48"
          hint="Observed-attacker risk 41 or more"
          loading={attackers.isPending}
        />
      </div>

      <Panel title="Attacker sources" description="Most recent activity first. Select a card to open the profile.">
        <FilterBar onReset={() => { setKind('all'); setSearch('') }} canReset={kind !== 'all' || search !== ''}>
          <FilterField label="Kind" htmlFor="attacker-kind">
            <select id="attacker-kind" className="select" value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>
              <option value="all">All</option>
              <option value="lab_attacker">Lab attackers</option>
              <option value="source_ip_group">Source-IP groups</option>
              <option value="pending_attribution">Waiting for gateway attribution</option>
            </select>
          </FilterField>
          <FilterField label="Search" htmlFor="attacker-search" width="w-64">
            <input
              id="attacker-search"
              className="input"
              placeholder="Name, IP, profile or run"
              value={search}
              maxLength={64}
              onChange={(e) => setSearch(e.target.value)}
            />
          </FilterField>
        </FilterBar>
        <QueryView query={attackers}>
          {() =>
            filtered.length === 0 ? (
              <EmptyState
                icon={Users}
                title={items.length ? 'No attacker matches the filters' : 'No attackers recorded yet'}
                message={
                  items.length
                    ? 'Clear the filters to see every source.'
                    : 'Run ./scripts/simulate_attackers.sh, export the logs and run the pipeline (or keep ./scripts/live_pipeline.sh running).'
                }
              />
            ) : (
              <div className="grid grid-cols-1 gap-4 p-4 md:grid-cols-2 md:p-5 2xl:grid-cols-3">
                {filtered.map((attacker) => (
                  <AttackerCard key={attacker.id} attacker={attacker} />
                ))}
              </div>
            )
          }
        </QueryView>
      </Panel>
    </div>
  )
}
