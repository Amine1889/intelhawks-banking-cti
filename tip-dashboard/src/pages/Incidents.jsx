import React, { useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { formatDistanceToNow } from 'date-fns'
import { ChevronRight, ChevronLeft, Search, Filter, RefreshCw } from 'lucide-react'
import { getIncidents } from '../api/endpoints'
import SeverityBadge, { severityBorderClass } from '../components/shared/SeverityBadge'
import MitreBadge from '../components/shared/MitreBadge'
import ThreatScoreBar from '../components/shared/ThreatScoreBar'
import ErrorState from '../components/shared/ErrorState'
import EmptyState from '../components/shared/EmptyState'
import { SkeletonTable } from '../components/shared/LoadingSkeleton'

const SEVERITIES = ['All', 'Critical', 'High', 'Medium', 'Low']
const TACTICS = ['All', 'Reconnaissance', 'Initial Access', 'Execution', 'Persistence',
  'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Discovery',
  'Lateral Movement', 'Collection', 'Exfiltration', 'Command and Control']
const TIME_RANGES = [
  { label: 'Last 1h', value: '1h' },
  { label: 'Last 6h', value: '6h' },
  { label: 'Last 24h', value: '24h' },
  { label: 'Last 7d', value: '7d' },
]
const PAGE_SIZE = 20

export default function Incidents() {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const [severity, setSeverity] = useState('All')
  const [tactic, setTactic] = useState('All')
  const [timeRange, setTimeRange] = useState('24h')
  const [search, setSearch] = useState(searchParams.get('q') || '')
  const [page, setPage] = useState(0)

  const params = {
    limit: PAGE_SIZE,
    offset: page * PAGE_SIZE,
    ...(severity !== 'All' && { severity: severity.toUpperCase() }),
    ...(tactic !== 'All' && { tactic }),
    ...(timeRange && { time_range: timeRange }),
    ...(search && { q: search }),
  }

  const { data, isLoading, error, refetch, isFetching } = useQuery({
    queryKey: ['incidents', params],
    queryFn: () => getIncidents(params),
    refetchInterval: 30_000,
  })

  const incidents = data?.incidents || data || []
  const total = data?.total || incidents.length

  return (
    <div className="p-6 space-y-4 animate-fade-in">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-bold text-text-primary">Incidents</h1>
          <p className="text-xs text-text-muted mt-0.5">
            {total > 0 ? `${total.toLocaleString()} total` : 'All detected threats and anomalies'}
          </p>
        </div>
        <button
          onClick={() => refetch()}
          className={`flex items-center gap-2 text-xs text-info border border-info/30 px-3 py-1.5 rounded hover:bg-info/10 transition-colors ${isFetching ? 'opacity-50' : ''}`}
        >
          <RefreshCw size={12} className={isFetching ? 'animate-spin' : ''} />
          Refresh
        </button>
      </div>

      {/* Filters */}
      <div className="card p-3 flex flex-wrap items-center gap-3">
        <Filter size={13} className="text-text-muted" />

        {/* Severity */}
        <div className="flex gap-1">
          {SEVERITIES.map(s => (
            <button
              key={s}
              onClick={() => { setSeverity(s); setPage(0) }}
              className={`text-xs px-2.5 py-1 rounded transition-colors ${
                severity === s
                  ? 'bg-info/20 text-info border border-info/30'
                  : 'text-text-muted border border-border hover:border-border/80 hover:text-text-primary'
              }`}
            >
              {s}
            </button>
          ))}
        </div>

        <div className="h-4 w-px bg-border" />

        {/* Time range */}
        <div className="flex gap-1">
          {TIME_RANGES.map(t => (
            <button
              key={t.value}
              onClick={() => { setTimeRange(t.value); setPage(0) }}
              className={`text-xs px-2.5 py-1 rounded transition-colors ${
                timeRange === t.value
                  ? 'bg-info/20 text-info border border-info/30'
                  : 'text-text-muted border border-border hover:border-border/80 hover:text-text-primary'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        <div className="h-4 w-px bg-border" />

        {/* Tactic */}
        <select
          value={tactic}
          onChange={e => { setTactic(e.target.value); setPage(0) }}
          className="text-xs bg-bg border border-border rounded px-2 py-1 text-text-muted focus:outline-none focus:border-info/50"
        >
          {TACTICS.map(t => <option key={t}>{t}</option>)}
        </select>

        {/* Search */}
        <div className="flex-1 relative min-w-40">
          <Search size={12} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-text-muted" />
          <input
            type="text"
            value={search}
            onChange={e => { setSearch(e.target.value); setPage(0) }}
            placeholder="Search IP, description..."
            className="w-full bg-bg border border-border rounded pl-7 pr-3 py-1 text-xs text-text-primary placeholder-text-muted focus:outline-none focus:border-info/50 font-mono"
          />
        </div>
      </div>

      {/* Table */}
      <div className="card">
        {isLoading ? (
          <SkeletonTable rows={8} />
        ) : error ? (
          <ErrorState onRetry={refetch} />
        ) : incidents.length === 0 ? (
          <EmptyState
            title="No incidents match your filters"
            subtitle="Adjust filters or wait for new alerts from Wazuh"
          />
        ) : (
          <>
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-border">
                  {['Severity', 'Incident ID', 'Description', 'Source IP', 'Score', 'MITRE', 'Events', 'Time', ''].map(h => (
                    <th key={h} className="text-left px-4 py-2.5 text-text-muted font-medium text-[11px] uppercase tracking-wider whitespace-nowrap">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {incidents.map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => navigate(`/incidents/${inc.id}`)}
                    className={`
                      border-b border-border border-l-2 ${severityBorderClass(inc.severity)}
                      hover:bg-white/3 cursor-pointer transition-colors
                    `}
                  >
                    <td className="px-4 py-2.5">
                      <SeverityBadge severity={inc.severity} size="xs" showDot />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-text-muted text-[11px]">
                      #{inc.id?.toString().slice(0, 8)}
                    </td>
                    <td className="px-4 py-2.5 text-text-primary max-w-xs">
                      <div className="truncate">{inc.description || inc.title || 'Unknown'}</div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-info whitespace-nowrap">
                      {inc.source_ip || inc.src_ip || '—'}
                    </td>
                    <td className="px-4 py-2.5 w-28">
                      <ThreatScoreBar score={inc.threat_score || inc.score} />
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex flex-wrap gap-1">
                        {inc.mitre_techniques?.slice(0, 2).map(t => (
                          <MitreBadge key={t} techniqueId={t} size="xs" />
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-text-muted text-center">
                      {inc.alert_count || inc.event_count || '—'}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-text-muted whitespace-nowrap">
                      {inc.timestamp
                        ? formatDistanceToNow(new Date(inc.timestamp), { addSuffix: true })
                        : '—'}
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-1 text-info text-[11px]">
                        View <ChevronRight size={11} />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            {/* Pagination */}
            {total > PAGE_SIZE && (
              <div className="flex items-center justify-between px-4 py-3 border-t border-border">
                <span className="text-xs text-text-muted font-mono">
                  {page * PAGE_SIZE + 1}–{Math.min((page + 1) * PAGE_SIZE, total)} of {total}
                </span>
                <div className="flex gap-2">
                  <button
                    onClick={() => setPage(p => Math.max(0, p - 1))}
                    disabled={page === 0}
                    className="flex items-center gap-1 text-xs text-text-muted border border-border px-2.5 py-1 rounded disabled:opacity-40 hover:text-text-primary hover:border-border/80 transition-colors"
                  >
                    <ChevronLeft size={12} /> Prev
                  </button>
                  <button
                    onClick={() => setPage(p => p + 1)}
                    disabled={(page + 1) * PAGE_SIZE >= total}
                    className="flex items-center gap-1 text-xs text-text-muted border border-border px-2.5 py-1 rounded disabled:opacity-40 hover:text-text-primary hover:border-border/80 transition-colors"
                  >
                    Next <ChevronRight size={12} />
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  )
}
