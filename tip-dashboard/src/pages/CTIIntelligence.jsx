// CTI Intelligence Center — Primary Page
// Displays real-time vulnerability intelligence scored against our infrastructure.

import React, { useState, useCallback } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import {
  Shield, AlertTriangle, Zap, Target, TrendingUp,
  Eye, CheckCircle, ChevronDown, ChevronUp, ExternalLink,
  RefreshCw, Filter, Newspaper, Clock
} from 'lucide-react'
import {
  PieChart, Pie, Cell, Tooltip, ResponsiveContainer,
  BarChart, Bar, XAxis, YAxis, CartesianGrid
} from 'recharts'
import {
  getCTIStats, getCTIVulnerabilities, getCTINews, triggerCTIPull,
  acknowledgeCTIVuln
} from '../api/endpoints'

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
const SEV_COLORS = {
  CRITICAL: '#ef4444', HIGH: '#f97316', MEDIUM: '#eab308', LOW: '#22c55e'
}
const SEV_BG = {
  CRITICAL: 'bg-red-500/10 border-red-500/30 text-red-400',
  HIGH: 'bg-orange-500/10 border-orange-500/30 text-orange-400',
  MEDIUM: 'bg-yellow-500/10 border-yellow-500/30 text-yellow-400',
  LOW: 'bg-green-500/10 border-green-500/30 text-green-400',
}

function SeverityBadge({ severity }) {
  return (
    <span className={`text-xs font-bold px-2 py-0.5 rounded border ${SEV_BG[severity] || SEV_BG.LOW}`}>
      {severity}
    </span>
  )
}

function ScoreDot({ score }) {
  const color = score >= 85 ? '#ef4444' : score >= 65 ? '#f97316' : score >= 40 ? '#eab308' : '#22c55e'
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className="font-bold text-sm" style={{ color }}>{Math.round(score)}</span>
    </span>
  )
}

function TagBadge({ label, color }) {
  const colors = {
    kev:     'bg-red-500/20 text-red-300 border-red-500/30',
    poc:     'bg-orange-500/20 text-orange-300 border-orange-500/30',
    asset:   'bg-purple-500/20 text-purple-300 border-purple-500/30',
    trend:   'bg-blue-500/20 text-blue-300 border-blue-500/30',
    nopatch: 'bg-red-500/20 text-red-300 border-red-500/30',
    misp:    'bg-violet-500/20 text-violet-300 border-violet-500/30',
  }
  return (
    <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded border ${colors[color] || colors.asset}`}>
      {label}
    </span>
  )
}

// ---------------------------------------------------------------------------
// Vulnerability card
// ---------------------------------------------------------------------------
function VulnCard({ vuln, onAcknowledge }) {
  const [expanded, setExpanded] = useState(false)
  const nav = useNavigate()

  const score   = vuln.vuln_score || 0
  const assets  = vuln.affected_assets || []
  const products = vuln.affected_products || []

  return (
    <div className={`bg-surface border rounded-lg p-4 transition-all hover:border-info/30 ${
      score >= 85 ? 'border-red-500/40' :
      score >= 65 ? 'border-orange-500/30' : 'border-border'
    }`}>
      {/* Header */}
      <div className="flex items-start justify-between gap-3">
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap mb-1">
            <span className="font-mono text-sm font-bold text-info">{vuln.cve_id}</span>
            <div className="flex items-center gap-1 bg-surface/50 border border-border px-2 py-0.5 rounded">
              <ScoreDot score={score} />
              <span className="text-text-muted text-[10px]">/{100}</span>
            </div>
            <SeverityBadge severity={vuln.vuln_severity} />
            {vuln.is_cisa_kev      && <TagBadge label="CISA KEV"    color="kev"  />}
            {vuln.has_public_poc   && <TagBadge label="PoC"         color="poc"  />}
            {assets.length > 0     && <TagBadge label="YOUR ASSETS" color="asset"/>}
            {vuln.trending_in_news && <TagBadge label="TRENDING"    color="trend"/>}
            {!vuln.patch_available && <TagBadge label="NO PATCH"    color="nopatch"/>}
            {vuln.misp_matched     && <TagBadge label="MISP"        color="misp" />}
          </div>
          <p className="text-text-primary text-sm font-medium line-clamp-2">{vuln.title}</p>
        </div>
      </div>

      {/* Meta row */}
      <div className="flex items-center gap-3 mt-2 text-xs text-text-muted flex-wrap">
        {vuln.cvss_v3_score && (
          <span>CVSS <span className="text-text-primary font-semibold">{vuln.cvss_v3_score.toFixed(1)}</span></span>
        )}
        {vuln.epss_score > 0 && (
          <span>EPSS <span className="text-text-primary font-semibold">{(vuln.epss_score * 100).toFixed(1)}%</span></span>
        )}
        {vuln.published_date && (
          <span className="flex items-center gap-1">
            <Clock size={10} />
            {new Date(vuln.published_date).toLocaleDateString()}
          </span>
        )}
        {vuln.ml_score && (
          <span className="text-text-muted/70">ML: {(vuln.ml_score * 100).toFixed(0)}/100</span>
        )}
      </div>

      {/* Assets */}
      {assets.length > 0 && (
        <div className="mt-2 flex items-center gap-1.5 flex-wrap">
          <Target size={10} className="text-purple-400" />
          {assets.slice(0, 3).map((a, i) => (
            <span key={i} className="text-[10px] bg-purple-500/10 text-purple-300 px-1.5 py-0.5 rounded">
              {a}
            </span>
          ))}
          {assets.length > 3 && (
            <span className="text-[10px] text-text-muted">+{assets.length - 3} more</span>
          )}
        </div>
      )}

      {/* LLM summary */}
      {vuln.llm_summary && (
        <p className="mt-2 text-xs text-text-muted italic line-clamp-2">
          "{vuln.llm_summary}"
        </p>
      )}

      {/* Patch */}
      {vuln.patch_available && vuln.patch_url && (
        <div className="mt-2 text-xs">
          <span className="text-green-400">Patch available: </span>
          <a href={vuln.patch_url} target="_blank" rel="noreferrer"
             className="text-info hover:underline inline-flex items-center gap-1">
            View patch <ExternalLink size={10} />
          </a>
        </div>
      )}

      {/* Actions */}
      <div className="flex items-center gap-2 mt-3 pt-3 border-t border-border">
        <button
          onClick={() => nav(`/cti/${vuln.cve_id}`)}
          className="flex-1 text-xs px-3 py-1.5 bg-info/10 text-info border border-info/30 rounded hover:bg-info/20 transition-colors"
        >
          View Full Details
        </button>
        {vuln.status !== 'acknowledged' && (
          <button
            onClick={() => onAcknowledge(vuln.cve_id)}
            className="text-xs px-3 py-1.5 bg-surface border border-border rounded hover:bg-white/5 text-text-muted transition-colors"
          >
            <CheckCircle size={12} className="inline mr-1" />
            Acknowledge
          </button>
        )}
        {vuln.status === 'acknowledged' && (
          <span className="text-xs text-green-400 flex items-center gap-1">
            <CheckCircle size={10} /> Acknowledged
          </span>
        )}
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// News feed item
// ---------------------------------------------------------------------------
function NewsItem({ item }) {
  const cves = item.cve_mentions || []
  return (
    <div className="flex items-start gap-3 py-2.5 border-b border-border last:border-0">
      <Newspaper size={14} className="text-text-muted mt-0.5 flex-shrink-0" />
      <div className="flex-1 min-w-0">
        <a href={item.url} target="_blank" rel="noreferrer"
           className="text-sm text-text-primary hover:text-info line-clamp-1 transition-colors">
          {item.title}
        </a>
        <div className="flex items-center gap-2 mt-1 flex-wrap">
          <span className="text-[10px] text-text-muted">{item.source}</span>
          {item.published_at && (
            <span className="text-[10px] text-text-muted">
              {new Date(item.published_at).toLocaleDateString()}
            </span>
          )}
          {cves.slice(0, 4).map((c, i) => (
            <span key={i} className="text-[10px] bg-info/10 text-info px-1 py-0.5 rounded font-mono">
              {c}
            </span>
          ))}
        </div>
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Main page
// ---------------------------------------------------------------------------
export default function CTIIntelligence() {
  const [filters, setFilters] = useState({
    severity: '', asset_matched: '', cisa_kev: '', has_poc: '',
    no_patch: '', days: '', sort: 'score'
  })
  const [page, setPage]         = useState(0)
  const [newsOpen, setNewsOpen] = useState(false)
  const limit = 20

  const { data: stats, refetch: refetchStats } = useQuery({
    queryKey: ['cti-stats'],
    queryFn:  getCTIStats,
    refetchInterval: 60_000,
  })

  const buildParams = useCallback(() => {
    const p = { limit, offset: page * limit, sort: filters.sort }
    if (filters.severity)      p.severity = filters.severity
    if (filters.asset_matched) p.asset_matched = filters.asset_matched === 'true'
    if (filters.cisa_kev)      p.cisa_kev = filters.cisa_kev === 'true'
    if (filters.has_poc)       p.has_poc  = filters.has_poc  === 'true'
    if (filters.no_patch)      p.no_patch = filters.no_patch === 'true'
    if (filters.days)          p.days     = Number(filters.days)
    return p
  }, [filters, page])

  const { data: vulnData, isLoading, refetch } = useQuery({
    queryKey: ['cti-vulns', filters, page],
    queryFn:  () => getCTIVulnerabilities(buildParams()),
    refetchInterval: 60_000,
  })

  const { data: newsData } = useQuery({
    queryKey: ['cti-news'],
    queryFn:  getCTINews,
    refetchInterval: 120_000,
  })

  const vulns = vulnData?.vulnerabilities || []
  const total = vulnData?.total || 0
  const news  = newsData?.news || []

  const handleAcknowledge = async (cveId) => {
    try {
      await acknowledgeCTIVuln(cveId, { analyst: 'analyst', note: '' })
      refetch()
    } catch (e) {
      console.error('Acknowledge failed', e)
    }
  }

  const handleTriggerPull = async () => {
    try {
      await triggerCTIPull()
      setTimeout(() => { refetch(); refetchStats() }, 3000)
    } catch (e) {
      console.error('Trigger pull failed', e)
    }
  }

  // Severity distribution for donut
  const severityData = stats ? [
    { name: 'CRITICAL', value: stats.critical_count || 0, color: '#ef4444' },
    { name: 'HIGH',     value: stats.high_count     || 0, color: '#f97316' },
    { name: 'MEDIUM',   value: stats.medium_count   || 0, color: '#eab308' },
    { name: 'LOW',      value: stats.low_count      || 0, color: '#22c55e' },
  ] : []

  const updateFilter = (k, v) => { setFilters(f => ({ ...f, [k]: v })); setPage(0) }

  return (
    <div className="p-6 space-y-6">
      {/* Page header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-text-primary flex items-center gap-2">
            <Shield size={20} className="text-info" />
            CTI Intelligence Center
          </h1>
          <p className="text-sm text-text-muted mt-0.5">
            Continuous vulnerability intelligence scored against your infrastructure
          </p>
        </div>
        <button onClick={handleTriggerPull}
          className="flex items-center gap-2 px-3 py-1.5 bg-info/10 text-info border border-info/30 rounded text-sm hover:bg-info/20 transition-colors">
          <RefreshCw size={14} />
          Refresh Feeds
        </button>
      </div>

      {/* ROW 1 — Stat cards */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        {[
          { label: 'Total Tracked',  value: stats?.total_tracked     || 0, color: 'text-text-primary', icon: Shield },
          { label: 'CRITICAL',       value: stats?.critical_count    || 0, color: 'text-red-400',      icon: AlertTriangle },
          { label: 'HIGH',           value: stats?.high_count        || 0, color: 'text-orange-400',   icon: Zap },
          { label: 'Asset Matched',  value: stats?.asset_matched_count || 0, color: 'text-purple-400', icon: Target },
          { label: 'New (24h)',      value: stats?.new_last_24h      || 0, color: 'text-info',         icon: TrendingUp },
        ].map(({ label, value, color, icon: Icon }) => (
          <div key={label} className="bg-surface border border-border rounded-lg p-3">
            <div className="flex items-center gap-2 mb-1">
              <Icon size={14} className={color} />
              <span className="text-xs text-text-muted">{label}</span>
            </div>
            <div className={`text-2xl font-bold ${color}`}>{value.toLocaleString()}</div>
          </div>
        ))}
      </div>

      {/* ROW 2 — Mini charts */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {/* Severity donut */}
        <div className="bg-surface border border-border rounded-lg p-4">
          <p className="text-xs text-text-muted font-semibold uppercase tracking-wider mb-3">
            Severity Distribution
          </p>
          <div className="h-36">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={severityData} dataKey="value" cx="50%" cy="50%"
                     innerRadius={35} outerRadius={60} paddingAngle={2}>
                  {severityData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ background: '#1e2a3a', border: '1px solid #334155', borderRadius: 8 }}
                  labelStyle={{ color: '#94a3b8' }}
                  itemStyle={{ color: '#e2e8f0' }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="flex flex-wrap gap-2 mt-1">
            {severityData.map(s => (
              <span key={s.name} className="text-[10px] flex items-center gap-1">
                <span className="w-2 h-2 rounded-full inline-block" style={{ background: s.color }} />
                <span className="text-text-muted">{s.name}: {s.value}</span>
              </span>
            ))}
          </div>
        </div>

        {/* Key stats */}
        <div className="bg-surface border border-border rounded-lg p-4 space-y-3">
          <p className="text-xs text-text-muted font-semibold uppercase tracking-wider">Key Indicators</p>
          {[
            { label: 'CISA KEV (exploited)', value: stats?.cisa_kev_count || 0, color: 'text-red-400' },
            { label: 'Public PoC',           value: stats?.has_poc_count  || 0, color: 'text-orange-400' },
            { label: 'No Patch (CRIT/HIGH)', value: stats?.no_patch_critical || 0, color: 'text-red-400' },
            { label: 'New this week',        value: stats?.new_last_7d    || 0, color: 'text-info' },
          ].map(({ label, value, color }) => (
            <div key={label} className="flex items-center justify-between">
              <span className="text-xs text-text-muted">{label}</span>
              <span className={`text-sm font-bold ${color}`}>{value}</span>
            </div>
          ))}
        </div>

        {/* Top affected assets */}
        <div className="bg-surface border border-border rounded-lg p-4">
          <p className="text-xs text-text-muted font-semibold uppercase tracking-wider mb-3">Top Exposed Assets</p>
          <div className="space-y-1.5">
            {(stats?.top_affected_assets || []).slice(0, 5).map((a, i) => (
              <div key={i} className="flex items-center justify-between">
                <span className="text-xs text-text-muted font-mono truncate">{a.asset_id}</span>
                <span className="text-xs font-bold text-purple-400">{a.vuln_count}</span>
              </div>
            ))}
            {!stats?.top_affected_assets?.length && (
              <p className="text-xs text-text-muted italic">No asset matches yet</p>
            )}
          </div>
        </div>
      </div>

      {/* ROW 3 — Filters + Vulnerability cards */}
      <div>
        {/* Filter bar */}
        <div className="flex items-center gap-2 flex-wrap mb-4 bg-surface border border-border rounded-lg p-3">
          <Filter size={14} className="text-text-muted" />
          <select value={filters.severity} onChange={e => updateFilter('severity', e.target.value)}
            className="bg-transparent text-xs text-text-muted border border-border rounded px-2 py-1 focus:outline-none focus:border-info/50">
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
          <select value={filters.asset_matched} onChange={e => updateFilter('asset_matched', e.target.value)}
            className="bg-transparent text-xs text-text-muted border border-border rounded px-2 py-1 focus:outline-none focus:border-info/50">
            <option value="">All Assets</option>
            <option value="true">Asset Matched</option>
            <option value="false">Not Matched</option>
          </select>
          <select value={filters.cisa_kev} onChange={e => updateFilter('cisa_kev', e.target.value)}
            className="bg-transparent text-xs text-text-muted border border-border rounded px-2 py-1 focus:outline-none focus:border-info/50">
            <option value="">CISA KEV: All</option>
            <option value="true">KEV Only</option>
          </select>
          <select value={filters.has_poc} onChange={e => updateFilter('has_poc', e.target.value)}
            className="bg-transparent text-xs text-text-muted border border-border rounded px-2 py-1 focus:outline-none focus:border-info/50">
            <option value="">PoC: All</option>
            <option value="true">Has PoC</option>
          </select>
          <select value={filters.no_patch} onChange={e => updateFilter('no_patch', e.target.value)}
            className="bg-transparent text-xs text-text-muted border border-border rounded px-2 py-1 focus:outline-none focus:border-info/50">
            <option value="">Patch: All</option>
            <option value="true">No Patch</option>
          </select>
          <select value={filters.days} onChange={e => updateFilter('days', e.target.value)}
            className="bg-transparent text-xs text-text-muted border border-border rounded px-2 py-1 focus:outline-none focus:border-info/50">
            <option value="">All Time</option>
            <option value="1">Last 24h</option>
            <option value="7">Last 7 days</option>
            <option value="30">Last 30 days</option>
          </select>
          <div className="ml-auto flex items-center gap-2">
            <span className="text-xs text-text-muted">Sort:</span>
            <select value={filters.sort} onChange={e => updateFilter('sort', e.target.value)}
              className="bg-transparent text-xs text-text-muted border border-border rounded px-2 py-1 focus:outline-none focus:border-info/50">
              <option value="score">ML Score</option>
              <option value="cvss">CVSS</option>
              <option value="epss">EPSS</option>
              <option value="date">Published</option>
              <option value="modified">Updated</option>
            </select>
          </div>
        </div>

        {/* Results count */}
        <div className="flex items-center justify-between mb-3">
          <span className="text-xs text-text-muted">
            Showing {page * limit + 1}–{Math.min(page * limit + vulns.length, total)} of {total} vulnerabilities
          </span>
          <div className="flex gap-2">
            <button onClick={() => setPage(p => Math.max(0, p - 1))} disabled={page === 0}
              className="text-xs px-2 py-1 border border-border rounded disabled:opacity-40 hover:bg-white/5">
              Previous
            </button>
            <button onClick={() => setPage(p => p + 1)}
              disabled={page * limit + vulns.length >= total}
              className="text-xs px-2 py-1 border border-border rounded disabled:opacity-40 hover:bg-white/5">
              Next
            </button>
          </div>
        </div>

        {/* Cards grid */}
        {isLoading ? (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {[...Array(4)].map((_, i) => (
              <div key={i} className="bg-surface border border-border rounded-lg p-4 animate-pulse">
                <div className="h-4 bg-white/5 rounded w-1/3 mb-2" />
                <div className="h-3 bg-white/5 rounded w-2/3 mb-1" />
                <div className="h-3 bg-white/5 rounded w-1/2" />
              </div>
            ))}
          </div>
        ) : vulns.length === 0 ? (
          <div className="text-center py-12 text-text-muted">
            <Shield size={40} className="mx-auto mb-3 opacity-20" />
            <p>No vulnerabilities match the current filters</p>
            <p className="text-xs mt-1">Try broadening your filters or triggering a feed pull</p>
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {vulns.map(v => (
              <VulnCard key={v.cve_id} vuln={v} onAcknowledge={handleAcknowledge} />
            ))}
          </div>
        )}
      </div>

      {/* ROW 4 — Security news feed (collapsible) */}
      <div className="bg-surface border border-border rounded-lg">
        <button
          onClick={() => setNewsOpen(o => !o)}
          className="w-full flex items-center justify-between px-4 py-3 hover:bg-white/5 transition-colors"
        >
          <div className="flex items-center gap-2">
            <Newspaper size={14} className="text-text-muted" />
            <span className="text-sm font-semibold text-text-primary">Security News Feed</span>
            {news.length > 0 && (
              <span className="text-xs bg-info/10 text-info border border-info/20 px-1.5 py-0.5 rounded">
                {news.length} items
              </span>
            )}
          </div>
          {newsOpen ? <ChevronUp size={14} className="text-text-muted" /> : <ChevronDown size={14} className="text-text-muted" />}
        </button>
        {newsOpen && (
          <div className="px-4 pb-4 max-h-80 overflow-y-auto">
            {news.length === 0 ? (
              <p className="text-xs text-text-muted py-3 text-center">No news items yet — feeds run every 30 minutes</p>
            ) : (
              news.slice(0, 50).map((item, i) => <NewsItem key={i} item={item} />)
            )}
          </div>
        )}
      </div>
    </div>
  )
}
