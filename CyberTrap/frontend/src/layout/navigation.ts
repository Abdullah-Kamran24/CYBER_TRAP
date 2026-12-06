import {
  Activity,
  Bot,
  BrainCircuit,
  FileText,
  LayoutDashboard,
  ListTree,
  Server,
  Settings,
  FileLock2,
  Users,
  type LucideIcon,
} from 'lucide-react'

export interface NavItem {
  to: string
  label: string
  number: string
  icon: LucideIcon
  description: string
  /** Older paths that still open this page (kept so bookmarks and links keep working). */
  aliases?: string[]
}

export interface NavGroup {
  label: string
  items: NavItem[]
}

export const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Overview',
    items: [
      { to: '/', number: '01', label: 'Dashboard', icon: LayoutDashboard, description: 'Security statistics, live alerts and honeypot activity' },
    ],
  },
  {
    label: 'Monitoring',
    items: [
      { to: '/monitoring', number: '02', label: 'Live Monitoring', icon: Activity, description: 'Stored events as they are captured, with filters and search' },
      { to: '/attackers', number: '03', label: 'Attackers', icon: Users, description: 'Observed sources: profile, fingerprints, risk and timeline' },
      { to: '/sessions', number: '04', label: 'Sessions', icon: ListTree, description: 'SSH and HTTP sessions with risk, timeline and replay' },
    ],
  },
  {
    label: 'Detection',
    items: [
      { to: '/ml', number: '05', label: 'AI/ML Detection', icon: BrainCircuit, description: 'Isolation Forest anomaly scores (not confirmed attacks)', aliases: ['/ai'] },
      { to: '/deception', number: '06', label: 'Deception Events', icon: FileLock2, description: 'Decoy files, downloads and honeytoken triggers', aliases: ['/decoys'] },
    ],
  },
  {
    label: 'Investigation',
    items: [
      { to: '/chatbot', number: '07', label: 'Investigation Chatbot', icon: Bot, description: 'Answers from the CyberTrap database only' },
      { to: '/reports', number: '08', label: 'Reports', icon: FileText, description: 'Summary reports with PDF and CSV export' },
    ],
  },
  {
    label: 'System',
    items: [
      { to: '/lab', number: '09', label: 'Lab Management', icon: Server, description: 'Honeypots, ingress, backend, database and live pipeline', aliases: ['/honeypots'] },
      { to: '/settings', number: '10', label: 'Settings', icon: Settings, description: 'Connection, alerts, theme and administrator audit log' },
    ],
  },
]

export const ALL_NAV_ITEMS: NavItem[] = NAV_GROUPS.flatMap((g) => g.items)

export function findNavItem(pathname: string): NavItem | undefined {
  if (pathname === '/') return ALL_NAV_ITEMS[0]
  const matches = (item: NavItem) =>
    [item.to, ...(item.aliases ?? [])].some((path) => path !== '/' && pathname.startsWith(path))
  return ALL_NAV_ITEMS.find(matches)
}
