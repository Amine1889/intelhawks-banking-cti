import React, { useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  PieChart, Pie, Cell, Tooltip, BarChart, Bar, XAxis, YAxis,
  CartesianGrid, ResponsiveContainer, Legend,
} from 'recharts'
import { AlertTriangle, ShieldCheck, Activity, Globe2, ChevronRight } from 'lucide-react'
import { formatDistanceToNow, format } from 'date-fns'
import { getDashboardStats, getEventsPerHour } from '../api/endpoints'
import { useRecentIncidents } from '../hooks/useIncidents'
import { useLandscapePanel } from '../hooks/useLandscape'
import StatCard from '../components/widgets/StatCard'
import AttackGlobe from '../components/widgets/AttackGlobe'
import RelevantThreatItem from '../components/widgets/RelevantThreatItem'
import SeverityBadge, { severityBorderClass } from '../components/shared/SeverityBadge'
import MitreBadge from '../components/shared/MitreBadge'
import ThreatScoreBar from '../components/shared/ThreatScoreBar'
import ErrorState from '../components/shared/ErrorState'
import EmptyState from '../components/shared/EmptyState'
import { SkeletonCard, SkeletonTable } from '../components/shared/LoadingSkeleton'

const SEV_COLORS = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#22c55e',
}

const TYPE_ORDER = { IOC_MATCH: 0, CVE: 1, TECHNIQUE: 2, CAMPAIGN: 3 }

function CustomTooltip({ active, payload }) {
  if (!active || !payload?.length) return null
  const { name, value } = payload[0]
  return (
    <div className="bg-surface border border-border rounded px-3 py-2 text-xs">
      <span className="font-semibold">{name}</span>: {value}
    </div>
  )
}

function BarTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null
  return (
    <div className="bg-surface border border-border rounded px-3 py-2 text-xs font-mono">
      <div className="text-text-muted mb-1">{label}:00</div>
      <div className="text-info font-bold">{payload[0]?.value} events</div>
    </div>
  )
}

export default function Dashboard({ wsEvents }) {
  const navigate = useNavigate()
  const prevPanelIds = useRef(new Set())
  const [newItemIds, setNewItemIds] = useState(new Set())

  const {
    data: stats,
    isLoading: statsLoading,
    error: statsError,
    refetch: refetchStats,
  } = useQuery({
    queryKey: ['dashboard-stats'],
    queryFn: getDashboardStats,
    refetchInterval: 30_000,
  })

  const {
    data: eventsPerHour,
    isLoading: eventsLoading,
  } = useQuery({
    queryKey: ['events-per-hour'],
    queryFn: getEventsPerHour,
    refetchInterval: 60_000,
  })

  const {
    data: panelData,
    isLoading: panelLoading,
    error: panelError,
  } = useLandscapePanel()

  const {
    data: recentData,
    isLoading: incidentsLoading,
    error: incidentsError,
  } = useRecentIncidents(5)

  // Detect new panel items
  React.useEffect(() => {
    if (!panelData?.items) return
    const incoming = panelData.items.map(i => i.id || i.title)
    const novel = incoming.filter(id => !prevPanelIds.current.has(id))
    if (novel.length && prevPanelIds.current.size > 0) {
      setNewItemIds(new Set(novel))
      setTimeout(() => setNewItemIds(new Set()), 5000)
    }
    prevPanelIds.current = new Set(incoming)
  }, [panelData])

  // Sort panel items
  const sortedPanel = React.useMemo(() => {
    if (!panelData?.items) return []
    return [...panelData.items].sort(
      (a, b) => (TYPE_ORDER[a.type] ?? 99) - (TYPE_ORDER[b.type] ?? 99)
    )
  }, [panelData])

  // Severity donut data
  const donutData = React.useMemo(() => {
    const dist = stats?.severity_distribution || {}
    return Object.entries(dist)
      .filter(([, v]) => v > 0)
      .map(([k, v]) => ({ name: k, value: v, color: SEV_COLORS[k] || '#6b7280' }))
  }, [stats])

  // Bar chart data
  const barData = React.useMemo(() => {
    if (!eventsPerHour) return []
    return eventsPerHour.map(d => ({
      hour: d.hour !== undefined ? String(d.hour).padStart(2, '0') : d.label,
      events: d.count || d.events || 0,
    }))
  }, [eventsPerHour])

  const recentIncidents = recentData?.incidents || recentData || []
  const avgScore = stats?.avg_threat_score ?? stats?.average_threat_score

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      {/* Page header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-bold text-text-primary">Security Overview</h1>
          <p className="text-xs text-text-muted mt-0.5">Banking Sector · MENA Region</p>
        </div>
      </div>

      {/* Row 1 — Stat cards */}
      {statsError ? (
        <ErrorState onRetry={refetchStats} />
      ) : (
        <div className="grid grid-cols-4 gap-4">
          <StatCard
            title="Active Incidents"
            value={stats?.active_incidents ?? '—'}
            icon={AlertTriangle}
            accent={stats?.active_incidents > 0 ? 'critical' : 'default'}
            subtitle={stats?.critical_count ? `${stats.critical_count} critical` : 'No critical'}
            loading={statsLoading}
          />
          <StatCard
            title="IOCs Enriched"
            value={stats?.iocs_enriched?.toLocaleString() ?? '—'}
            icon={ShieldCheck}
            accent="info"
            subtitle="Total enriched IOCs"
            loading={statsLoading}
          />
          <StatCard
            title="Avg Threat Score"
            value={avgScore ? Math.round(avgScore) : '—'}
            icon={Activity}
            accent={avgScore >= 70 ? 'critical' : avgScore >= 50 ? 'high' : avgScore >= 30 ? 'medium' : 'low'}
            subtitle="0-100 scale"
            loading={statsLoading}
          />
          <StatCard
            title="Active Campaigns"
            value={stats?.active_campaigns ?? '—'}
            icon={Globe2}
            accent="high"
            subtitle={stats?.campaign_names?.[0] || 'Tracked campaigns'}
            loading={statsLoading}
          />
        </div>
      )}

      {/* Row 1.5 — 3D Attack Globe */}
      <AttackGlobe />

      {/* Row 2 — Charts */}
      <div className="grid grid-cols-2 gap-4">
        {/* Donut — severity distribution */}
        <div className="card p-4">
          <div className="text-sm font-semibold text-text-primary mb-4">Incident Severity Distribution</div>
          {statsLoading ? (
            <div className="h-48 bg-border/30 rounded animate-pulse" />
          ) : donutData.length === 0 ? (
            <EmptyState title="No incidents yet" subtitle="Waiting for Wazuh alerts" />
          ) : (
            <ResponsiveContainer width="100%" height={200}>
              <PieChart>
                <Pie
                  data={donutData}
                  cx="50%"
                  cy="50%"
                  innerRadius={55}
                  outerRadius={80}
                  paddingAngle={3}
                  dataKey="value"
                >
                  {donutData.map((entry, i) => (
                    <Cell key={i} fill={entry.color} stroke="transparent" />
                  ))}
                </Pie>
                <Tooltip content={<CustomTooltip />} />
                <Legend
                  formatter={(value) => (
                    <span style={{ color: '#9ca3af', fontSize: 11 }}>{value}</span>
                  )}
                />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>

        {/* Bar — events per hour */}
        <div className="card p-4">
          <div className="text-sm font-semibold text-text-primary mb-4">Events / Hour (Last 24h)</div>
          {eventsLoading ? (
            <div className="h-48 bg-border/30 rounded animate-pulse" />
          ) : barData.length === 0 ? (
            <EmptyState title="No event data" subtitle="Events will appear as alerts arrive" />
          ) : (
            <ResponsiveContainer width="100%" height={200}>
              <BarChart data={barData} margin={{ top: 0, right: 8, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" vertical={false} />
                <XAxis
                  dataKey="hour"
                  tick={{ fill: '#6b7280', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                  axisLine={false}
                  tickLine={false}
                  interval={3}
                />
                <YAxis
                  tick={{ fill: '#6b7280', fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip content={<BarTooltip />} />
                <Bar dataKey="events" fill="#3b82f6" radius={[2, 2, 0, 0]} maxBarSize={24} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Row 3 — Relevant threat feed */}
      <div className="card p-4">
        <div className="flex items-center justify-between mb-4">
          <div>
            <div className="text-sm font-semibold text-text-primary">Relevant Threats</div>
            <div className="text-xs text-text-muted mt-0.5">Filtered for banking sector · MENA region</div>
          </div>
          {panelData?.items?.length > 0 && (
            <span className="text-xs text-text-muted font-mono">{panelData.items.length} items</span>
          )}
        </div>

        {panelLoading ? (
          <div className="space-y-2">
            {[1,2,3].map(i => <SkeletonCard key={i} />)}
          </div>
        ) : panelError ? (
          <ErrorState message="Could not load threat feed" />
        ) : sortedPanel.length === 0 ? (
          <EmptyState
            icon={ShieldCheck}
            title="No relevant threats yet"
            subtitle="Threat feed will populate once intelligence data is processed"
          />
        ) : (
          <div className="space-y-2">
            {sortedPanel.map((item, i) => (
              <RelevantThreatItem
                key={item.id || item.title || i}
                item={item}
                isNew={newItemIds.has(item.id || item.title)}
              />
            ))}
          </div>
        )}
      </div>

      {/* Row 4 — Recent incidents table */}
      <div className="card">
        <div className="flex items-center justify-between px-4 py-3 border-b border-border">
          <div className="text-sm font-semibold text-text-primary">Recent Incidents</div>
          <button
            onClick={() => navigate('/incidents')}
            className="flex items-center gap-1 text-xs text-info hover:text-info/80 transition-colors"
          >
            View all <ChevronRight size={12} />
          </button>
        </div>

        {incidentsLoading ? (
          <SkeletonTable rows={5} />
        ) : incidentsError ? (
          <ErrorState message="Could not load incidents" />
        ) : recentIncidents.length === 0 ? (
          <EmptyState
            title="No incidents yet"
            subtitle="Waiting for Wazuh alerts to be processed"
          />
        ) : (
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-border">
                {['Severity', 'ID', 'Description', 'Source IP', 'Score', 'MITRE', 'Time', ''].map(h => (
                  <th key={h} className="text-left px-4 py-2 text-text-muted font-medium text-[11px] uppercase tracking-wider">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {recentIncidents.map((inc) => (
                <tr
                  key={inc.id}
                  onClick={() => navigate(`/incidents/${inc.id}`)}
                  className={`
                    border-b border-border border-l-2 ${severityBorderClass(inc.severity)}
                    hover:bg-white/3 cursor-pointer transition-colors
                  `}
                >
                  <td className="px-4 py-2.5">
                    <SeverityBadge severity={inc.severity} size="xs" />
                  </td>
                  <td className="px-4 py-2.5 font-mono text-text-muted text-[11px]">
                    {inc.id?.toString().slice(0, 8)}
                  </td>
                  <td className="px-4 py-2.5 text-text-primary max-w-xs truncate">
                    {inc.description || inc.title || 'Unknown incident'}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-info">
                    {inc.source_ip || inc.src_ip || '—'}
                  </td>
                  <td className="px-4 py-2.5 w-24">
                    <ThreatScoreBar score={inc.threat_score || inc.score} />
                  </td>
                  <td className="px-4 py-2.5">
                    {inc.mitre_techniques?.[0] && (
                      <MitreBadge techniqueId={inc.mitre_techniques[0]} size="xs" />
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-text-muted text-[11px] whitespace-nowrap">
                    {inc.timestamp
                      ? formatDistanceToNow(new Date(inc.timestamp), { addSuffix: true })
                      : '—'}
                  </td>
                  <td className="px-4 py-2.5">
                    <ChevronRight size={13} className="text-text-muted" />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
