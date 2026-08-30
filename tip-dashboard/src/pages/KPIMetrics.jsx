import React from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Clock, XCircle, Activity, Zap, RefreshCw,
  Shield, Globe2, BarChart2,
} from 'lucide-react'
import {
  PieChart, Pie, Cell, BarChart, Bar,
  XAxis, YAxis, Tooltip, ResponsiveContainer, Legend,
} from 'recharts'
import { format, parseISO } from 'date-fns'
import { getKPI } from '../api/endpoints'
import StatCard from '../components/widgets/StatCard'
import { SkeletonCard } from '../components/shared/LoadingSkeleton'
import ErrorState from '../components/shared/ErrorState'

const SEVERITY_COLORS = {
  CRITICAL: '#ef4444',
  HIGH:     '#f97316',
  MEDIUM:   '#eab308',
  LOW:      '#22c55e',
}

export default function KPIMetrics() {
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['kpi'],
    queryFn: getKPI,
    refetchInterval: 60_000,
  })

  const sev = data?.alerts_by_severity || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }

  const donutData = Object.entries(sev)
    .filter(([, v]) => v > 0)
    .map(([name, value]) => ({ name, value }))

  const barData = [
    { name: 'MISP Match Rate',   value: data?.misp_match_rate    || 0 },
    { name: 'Blacklist Hit Rate', value: data?.blacklist_hit_rate || 0 },
    { name: 'LLM Coverage',      value: data?.llm_coverage        || 0 },
    { name: 'SOAR Trigger Rate', value: data?.shuffle_trigger_rate || 0 },
  ]

  const feedEntries = Object.entries(data?.feed_freshness || {})

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-lg font-bold text-text-primary">KPI Metrics</h1>
          <p className="text-xs text-text-muted mt-0.5">
            Platform performance — last 30 days
            {data?.generated_at && (
              <span className="ml-2 font-mono">
                · Updated {format(parseISO(data.generated_at), 'HH:mm:ss')}
              </span>
            )}
          </p>
        </div>
        <button
          onClick={() => refetch()}
          className="flex items-center gap-1.5 text-xs text-text-muted border border-border px-3 py-1.5 rounded hover:text-text-primary transition-colors"
        >
          <RefreshCw size={11} />
          Refresh
        </button>
      </div>

      {error && (
        <ErrorState message="Could not load KPI data — backend unreachable" onRetry={refetch} />
      )}

      {/* Row 1 — Stat cards */}
      <div className="grid grid-cols-4 gap-4">
        <StatCard
          title="MTTR"
          value={isLoading ? '…' : `${data?.mttr_hours?.toFixed(1) ?? '0.0'}h`}
          subtitle="Mean time to resolve"
          icon={Clock}
          accent="info"
          loading={isLoading}
        />
        <StatCard
          title="False Positive Rate"
          value={isLoading ? '…' : `${data?.false_positive_rate ?? 0}%`}
          subtitle="Of closed incidents"
          icon={XCircle}
          accent={data?.false_positive_rate > 20 ? 'high' : 'low'}
          loading={isLoading}
        />
        <StatCard
          title="Enrichment Coverage"
          value={isLoading ? '…' : `${data?.enrichment_coverage ?? 0}%`}
          subtitle="Alerts with source IP"
          icon={Activity}
          accent="info"
          loading={isLoading}
        />
        <StatCard
          title="SOAR Trigger Rate"
          value={isLoading ? '…' : `${data?.shuffle_trigger_rate ?? 0}%`}
          subtitle="Incidents sent to Shuffle"
          icon={Zap}
          accent={data?.shuffle_trigger_rate > 0 ? 'medium' : 'default'}
          loading={isLoading}
        />
      </div>

      {/* Row 2 — Charts */}
      <div className="grid grid-cols-2 gap-4">
        {/* Donut — severity breakdown */}
        <div className="card p-4">
          <div className="text-xs font-semibold text-text-muted uppercase tracking-wider mb-4 flex items-center gap-2">
            <Shield size={13} className="text-critical" />
            Alerts by Severity
          </div>
          {isLoading ? (
            <SkeletonCard className="h-48" />
          ) : donutData.length === 0 ? (
            <div className="h-48 flex items-center justify-center text-xs text-text-muted">
              No incidents in the last 30 days
            </div>
          ) : (
            <div className="flex items-center gap-4">
              <ResponsiveContainer width="60%" height={180}>
                <PieChart>
                  <Pie
                    data={donutData}
                    cx="50%" cy="50%"
                    innerRadius={50} outerRadius={80}
                    paddingAngle={3}
                    dataKey="value"
                  >
                    {donutData.map(entry => (
                      <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || '#6b7280'} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ background: '#1e2330', border: '1px solid #2a2f3e', borderRadius: 6 }}
                    labelStyle={{ color: '#9ca3af' }}
                    itemStyle={{ color: '#e2e8f0' }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div className="space-y-2 flex-1">
                {Object.entries(sev).map(([label, count]) => (
                  <div key={label} className="flex items-center justify-between text-xs">
                    <div className="flex items-center gap-2">
                      <div className="w-2.5 h-2.5 rounded-full" style={{ background: SEVERITY_COLORS[label] }} />
                      <span className="text-text-muted">{label}</span>
                    </div>
                    <span className="font-mono font-bold text-text-primary">{count}</span>
                  </div>
                ))}
                <div className="border-t border-border pt-2 flex justify-between text-xs">
                  <span className="text-text-muted">Total</span>
                  <span className="font-mono font-bold text-text-primary">{data?.total_incidents || 0}</span>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Bar — detection/enrichment rates */}
        <div className="card p-4">
          <div className="text-xs font-semibold text-text-muted uppercase tracking-wider mb-4 flex items-center gap-2">
            <BarChart2 size={13} className="text-info" />
            Enrichment & Detection Rates (%)
          </div>
          {isLoading ? (
            <SkeletonCard className="h-48" />
          ) : (
            <ResponsiveContainer width="100%" height={180}>
              <BarChart data={barData} margin={{ top: 4, right: 8, left: -20, bottom: 4 }}>
                <XAxis
                  dataKey="name"
                  tick={{ fontSize: 9, fill: '#6b7280' }}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  domain={[0, 100]}
                  tick={{ fontSize: 9, fill: '#6b7280' }}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip
                  formatter={(v) => [`${v.toFixed(1)}%`]}
                  contentStyle={{ background: '#1e2330', border: '1px solid #2a2f3e', borderRadius: 6 }}
                  labelStyle={{ color: '#9ca3af' }}
                  itemStyle={{ color: '#e2e8f0' }}
                />
                <Bar dataKey="value" fill="#3b82f6" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Row 3 — Feed freshness table */}
      <div className="card p-4">
        <div className="text-xs font-semibold text-text-muted uppercase tracking-wider mb-4 flex items-center gap-2">
          <Globe2 size={13} className="text-mitre" />
          Feed Freshness
        </div>
        {isLoading ? (
          <SkeletonCard className="h-24" />
        ) : feedEntries.length === 0 ? (
          <div className="text-xs text-text-muted text-center py-4">No feed data available</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-border">
                  <th className="text-left text-text-muted font-medium pb-2">Feed</th>
                  <th className="text-right text-text-muted font-medium pb-2">Last Ingested</th>
                  <th className="text-right text-text-muted font-medium pb-2">Status</th>
                </tr>
              </thead>
              <tbody>
                {feedEntries.map(([feed, lastAt]) => {
                  const dt = lastAt ? new Date(lastAt) : null
                  const hoursAgo = dt ? (Date.now() - dt.getTime()) / 3600000 : 999
                  const fresh = hoursAgo < 6
                  return (
                    <tr key={feed} className="border-b border-border/50 last:border-0">
                      <td className="py-2 font-mono text-text-primary">{feed}</td>
                      <td className="py-2 text-right text-text-muted">
                        {dt ? format(dt, 'MMM d, HH:mm') : '—'}
                      </td>
                      <td className="py-2 text-right">
                        <span className={`text-[10px] font-bold px-2 py-0.5 rounded border ${
                          fresh
                            ? 'bg-low/10 text-low border-low/20'
                            : hoursAgo < 24
                            ? 'bg-medium/10 text-medium border-medium/20'
                            : 'bg-high/10 text-high border-high/20'
                        }`}>
                          {fresh ? 'FRESH' : hoursAgo < 24 ? 'OK' : 'STALE'}
                        </span>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
