import React from 'react'
import { NavLink } from 'react-router-dom'
import {
  Shield,
  LayoutDashboard,
  AlertTriangle,
  Search,
  Globe2,
  Map,
  BrainCircuit,
  Radio,
  BarChart2,
  Server,
  ChevronRight,
} from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import { getDashboardStats, getLandscapePanel, getCTIStats } from '../../api/endpoints'

const navItems = [
  // CTI Intelligence — primary page (top)
  { path: '/cti',                    label: 'CTI Intelligence',  icon: Shield,         badge: 'ctiCritical', primary: true },
  // SOC Operations
  { path: '/dashboard',              label: 'SOC Operations',    icon: LayoutDashboard },
  { path: '/incidents',              label: 'Incidents',         icon: AlertTriangle,  badge: 'incidents' },
  { path: '/ioc-enrichment',         label: 'IOC Enrichment',    icon: Search },
  { path: '/campaigns',              label: 'Campaigns',         icon: Globe2 },
  { path: '/threat-landscape',       label: 'Threat Landscape',  icon: Map,            badge: 'newCves' },
  { path: '/settings/infrastructure',label: 'Infrastructure',    icon: Server },
  { path: '/ml-status',              label: 'ML Status',         icon: BrainCircuit },
  { path: '/feed-status',            label: 'Feed Status',       icon: Radio },
  { path: '/kpi',                    label: 'KPI Metrics',       icon: BarChart2 },
]

export default function Sidebar() {
  const { data: stats } = useQuery({
    queryKey: ['dashboard-stats'],
    queryFn:  getDashboardStats,
    refetchInterval: 30_000,
  })

  const { data: panel } = useQuery({
    queryKey: ['landscape-panel'],
    queryFn:  getLandscapePanel,
    refetchInterval: 30_000,
  })

  const { data: ctiStats } = useQuery({
    queryKey: ['cti-stats-sidebar'],
    queryFn:  getCTIStats,
    refetchInterval: 60_000,
  })

  const newCveCount     = panel?.items?.filter(i => i.type === 'CVE')?.length || 0
  const criticalCount   = stats?.active_incidents || 0
  const ctiCritical     = (ctiStats?.critical_count || 0) + (ctiStats?.high_count || 0)

  const getBadge = (badgeKey) => {
    if (badgeKey === 'incidents' && criticalCount > 0) {
      return (
        <span className="ml-auto text-xs font-mono bg-critical/20 text-critical border border-critical/30 px-1.5 py-0.5 rounded">
          {criticalCount}
        </span>
      )
    }
    if (badgeKey === 'newCves' && newCveCount > 0) {
      return (
        <span className="ml-auto text-xs font-semibold bg-info/20 text-info border border-info/30 px-1.5 py-0.5 rounded animate-pulse">
          NEW
        </span>
      )
    }
    if (badgeKey === 'ctiCritical' && ctiCritical > 0) {
      return (
        <span className="ml-auto text-xs font-bold bg-red-500/20 text-red-400 border border-red-500/30 px-1.5 py-0.5 rounded animate-pulse">
          {ctiCritical}
        </span>
      )
    }
    return null
  }

  return (
    <aside className="w-56 flex-shrink-0 bg-surface border-r border-border flex flex-col">
      {/* Logo */}
      <div className="px-4 py-5 border-b border-border">
        <div className="flex items-center gap-2">
          <div className="w-8 h-8 rounded-lg bg-info/20 border border-info/30 flex items-center justify-center">
            <Shield size={16} className="text-info" />
          </div>
          <div>
            <div className="text-xs font-semibold text-text-primary leading-tight">TIP</div>
            <div className="text-[10px] text-text-muted leading-tight">CTI Platform</div>
          </div>
        </div>
      </div>

      {/* Nav */}
      <nav className="flex-1 px-2 py-4 space-y-0.5 overflow-y-auto">
        {navItems.map(({ path, label, icon: Icon, badge, primary }) => (
          <NavLink
            key={path}
            to={path}
            className={({ isActive }) =>
              `flex items-center gap-3 px-3 py-2 rounded-md text-sm transition-all group ${
                isActive
                  ? primary
                    ? 'bg-red-500/10 text-red-300 border border-red-500/20'
                    : 'bg-info/10 text-info border border-info/20'
                  : primary
                    ? 'text-red-300/70 hover:text-red-300 hover:bg-red-500/5'
                    : 'text-text-muted hover:text-text-primary hover:bg-white/5'
              }`
            }
          >
            <Icon size={15} className="flex-shrink-0" />
            <span className="flex-1 font-medium">{label}</span>
            {badge && getBadge(badge)}
          </NavLink>
        ))}
      </nav>

      {/* Footer */}
      <div className="px-4 py-3 border-t border-border">
        <div className="text-[10px] text-text-muted">
          <div className="font-semibold text-text-muted/70 uppercase tracking-wider mb-1">Banking Sector</div>
          <div>MENA Region</div>
        </div>
      </div>
    </aside>
  )
}
