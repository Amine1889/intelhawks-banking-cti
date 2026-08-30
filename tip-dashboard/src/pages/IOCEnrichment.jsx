import React, { useState, useEffect } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Search, Shield, MapPin, AlertTriangle, Server, Loader2, Clock } from 'lucide-react'
import { format } from 'date-fns'
import { enrichIOC, getRecentIOCLookups } from '../api/endpoints'
import ThreatScoreBar from '../components/shared/ThreatScoreBar'
import ErrorState from '../components/shared/ErrorState'

function ShapExplanationCard({ explanation }) {
  if (!explanation || !explanation.narrative) return null
  const factors = explanation.top_factors || []
  return (
    <div className="card p-4">
      <div className="flex items-center gap-2 mb-3">
        <div className="w-7 h-7 rounded flex items-center justify-center bg-info/80">
          <Shield size={13} className="text-white" />
        </div>
        <div>
          <span className="text-sm font-semibold text-text-primary">Why this IOC was flagged</span>
          <span className="ml-2 text-[10px] text-text-muted border border-border px-1.5 py-0.5 rounded">
            XGBoost + SHAP
          </span>
        </div>
        {explanation.severity && (
          <span className={`ml-auto text-xs font-bold px-2 py-0.5 rounded ${
            explanation.severity === 'CRITICAL' ? 'bg-red-500/20 text-red-400' :
            explanation.severity === 'HIGH'     ? 'bg-orange-500/20 text-orange-400' :
            explanation.severity === 'MEDIUM'   ? 'bg-yellow-500/20 text-yellow-400' :
            explanation.severity === 'LOW'      ? 'bg-green-500/20 text-green-400' :
                                                  'bg-border/40 text-text-muted'
          }`}>{explanation.severity}</span>
        )}
      </div>
      <p className="text-xs text-text-muted mb-4 leading-relaxed">{explanation.narrative}</p>
      {factors.length > 0 && (
        <div className="space-y-2">
          {factors.map((f, i) => {
            const pct = Math.min(Math.abs(f.impact) * 3, 100)
            const isPos = f.impact > 0
            return (
              <div key={i} className="flex items-center gap-3">
                <span className="text-[10px] text-text-muted w-44 flex-shrink-0 truncate" title={f.feature}>
                  {f.feature.replace(/_/g, ' ')}
                </span>
                <div className="flex-1 h-2 rounded-full overflow-hidden" style={{ background: '#1f2937' }}>
                  <div style={{
                    width: `${pct}%`,
                    background: isPos ? '#ef4444' : '#22c55e',
                    height: '100%',
                    borderRadius: '9999px',
                    transition: 'width 0.6s ease',
                  }} />
                </div>
                <span className={`text-[10px] font-mono w-12 text-right flex-shrink-0 ${isPos ? 'text-red-400' : 'text-green-400'}`}>
                  {isPos ? '+' : ''}{f.impact.toFixed(1)}
                </span>
              </div>
            )
          })}
        </div>
      )}
      <div className="mt-3 pt-3 border-t border-border flex justify-between text-[10px] text-text-muted">
        <span>Unified Score: <span className="font-mono font-bold text-text-primary">{explanation.score}/100</span></span>
        <span>Base (mean): <span className="font-mono">{explanation.base_score}</span></span>
      </div>
    </div>
  )
}

function EnrichmentCard({ title, icon: Icon, color, data, fields }) {
  if (!data) return (
    <div className="card p-4 opacity-40">
      <div className="flex items-center gap-2 mb-3">
        <div className={`w-7 h-7 rounded flex items-center justify-center ${color}`}>
          <Icon size={13} className="text-white" />
        </div>
        <span className="text-sm font-semibold text-text-primary">{title}</span>
      </div>
      <div className="text-xs text-text-muted">No data available</div>
    </div>
  )
  return (
    <div className="card p-4">
      <div className="flex items-center gap-2 mb-3">
        <div className={`w-7 h-7 rounded flex items-center justify-center ${color}`}>
          <Icon size={13} className="text-white" />
        </div>
        <span className="text-sm font-semibold text-text-primary">{title}</span>
      </div>
      <div className="space-y-2">
        {fields.map(({ key, label, mono }) => {
          const val = data[key]
          if (val === undefined || val === null) return null
          return (
            <div key={key} className="flex justify-between items-start gap-3 border-b border-border pb-1.5 last:border-0 last:pb-0">
              <span className="text-xs text-text-muted flex-shrink-0">{label}</span>
              <span className={`text-xs text-text-primary text-right ${mono ? 'font-mono' : ''}`}>
                {Array.isArray(val) ? val.join(', ') : String(val)}
              </span>
            </div>
          )
        })}
      </div>
    </div>
  )
}

export default function IOCEnrichment() {
  const [searchParams] = useSearchParams()
  const [query, setQuery] = useState(searchParams.get('q') || '')
  const [result, setResult] = useState(null)
  const [enrichError, setEnrichError] = useState(null)

  const { mutate, isPending } = useMutation({
    mutationFn: enrichIOC,
    onSuccess: (data) => {
      setResult(data)
      setEnrichError(null)
    },
    onError: (err) => {
      setEnrichError(err.response?.data?.detail || 'Enrichment failed — check the backend')
      setResult(null)
    },
  })

  const { data: recentLookups, isLoading: recentLoading } = useQuery({
    queryKey: ['recent-ioc-lookups'],
    queryFn: getRecentIOCLookups,
    refetchInterval: 30_000,
  })

  const handleSearch = (e) => {
    e.preventDefault()
    if (query.trim()) mutate(query.trim())
  }

  // Auto-search if URL query param present
  useEffect(() => {
    const q = searchParams.get('q')
    if (q) mutate(q)
  }, [])

  const enrichment = result?.enrichment || result || {}
  const geo = enrichment.geo || enrichment.geoip || {}
  const abuse = enrichment.abuseipdb || {}
  const otx = enrichment.otx || enrichment.alienvault || {}
  const greynoise = enrichment.greynoise || {}
  const score = result?.threat_score || result?.score || enrichment.threat_score

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      {/* Header */}
      <div>
        <h1 className="text-lg font-bold text-text-primary">IOC Enrichment</h1>
        <p className="text-xs text-text-muted mt-0.5">Lookup and enrich IP addresses, domains, and file hashes</p>
      </div>

      {/* Search */}
      <div className="card p-4">
        <form onSubmit={handleSearch} className="flex gap-3">
          <div className="flex-1 relative">
            <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-text-muted" />
            <input
              type="text"
              value={query}
              onChange={e => setQuery(e.target.value)}
              placeholder="Enter IP address, domain, or file hash..."
              className="w-full bg-bg border border-border rounded-md pl-9 pr-4 py-2.5 text-sm text-text-primary placeholder-text-muted focus:outline-none focus:border-info/50 focus:ring-1 focus:ring-info/20 font-mono"
            />
          </div>
          <button
            type="submit"
            disabled={isPending || !query.trim()}
            className="flex items-center gap-2 bg-info text-white px-5 py-2.5 rounded-md text-sm font-semibold hover:bg-info/90 disabled:opacity-50 transition-colors"
          >
            {isPending ? <Loader2 size={14} className="animate-spin" /> : <Search size={14} />}
            {isPending ? 'Enriching...' : 'Enrich'}
          </button>
        </form>
      </div>

      {/* Error */}
      {enrichError && (
        <div className="card p-4 border-critical/30 bg-critical/5">
          <div className="text-sm text-critical font-semibold">Enrichment Failed</div>
          <div className="text-xs text-text-muted mt-1">{enrichError}</div>
        </div>
      )}

      {/* Results */}
      {result && (
        <div className="space-y-4 animate-fade-in">
          {/* Threat score summary */}
          <div className="card p-4 flex items-center justify-between">
            <div>
              <div className="font-mono text-2xl font-bold text-info mb-1">
                {result.ip || result.ioc || query}
              </div>
              {result.recommended_action && (
                <div className="text-xs text-text-muted">{result.recommended_action}</div>
              )}
            </div>
            {score !== undefined && (
              <div className="text-right">
                <div className={`text-3xl font-bold font-mono ${
                  score >= 80 ? 'text-critical' : score >= 60 ? 'text-high' : score >= 40 ? 'text-medium' : 'text-low'
                }`}>{Math.round(score)}</div>
                <div className="text-xs text-text-muted mb-1">Threat Score</div>
                <ThreatScoreBar score={score} className="w-24" />
              </div>
            )}
          </div>

          {/* 4 enrichment cards */}
          <div className="grid grid-cols-2 gap-4">
            <EnrichmentCard
              title="AbuseIPDB"
              icon={Shield}
              color="bg-critical/80"
              data={Object.keys(abuse).length ? abuse : null}
              fields={[
                { key: 'score', label: 'Abuse Score', mono: true },
                { key: 'total_reports', label: 'Total Reports', mono: true },
                { key: 'last_reported', label: 'Last Reported' },
                { key: 'isp', label: 'ISP' },
                { key: 'country_code', label: 'Country', mono: true },
                { key: 'usage_type', label: 'Usage Type' },
                { key: 'is_tor', label: 'Tor Node' },
              ]}
            />
            <EnrichmentCard
              title="GeoIP"
              icon={MapPin}
              color="bg-info/80"
              data={Object.keys(geo).length ? geo : null}
              fields={[
                { key: 'country_name', label: 'Country' },
                { key: 'city', label: 'City' },
                { key: 'asn', label: 'ASN', mono: true },
                { key: 'org', label: 'Organization' },
                { key: 'isp', label: 'ISP' },
                { key: 'latitude', label: 'Latitude', mono: true },
                { key: 'longitude', label: 'Longitude', mono: true },
              ]}
            />
            <EnrichmentCard
              title="AlienVault OTX"
              icon={AlertTriangle}
              color="bg-high/80"
              data={Object.keys(otx).length ? otx : null}
              fields={[
                { key: 'pulse_count', label: 'Pulse Count', mono: true },
                { key: 'malware_families', label: 'Malware Families' },
                { key: 'threat_score', label: 'Threat Score', mono: true },
                { key: 'first_seen', label: 'First Seen' },
                { key: 'last_seen', label: 'Last Seen' },
              ]}
            />
            <EnrichmentCard
              title="GreyNoise"
              icon={Server}
              color="bg-mitre/80"
              data={Object.keys(greynoise).length ? greynoise : null}
              fields={[
                { key: 'classification', label: 'Classification' },
                { key: 'name', label: 'Actor Name' },
                { key: 'tags', label: 'Tags' },
                { key: 'last_seen', label: 'Last Seen' },
                { key: 'noise', label: 'Noise' },
                { key: 'riot', label: 'RIOT' },
              ]}
            />
          </div>

          {/* SHAP explanation card */}
          {result?.unified_score?.top_factors?.length > 0 && (
            <div style={{
              background: '#111827',
              border: '0.5px solid rgba(255,255,255,0.08)',
              borderRadius: 8,
              padding: 14,
            }}>
              <div style={{ fontSize: 12, fontWeight: 500, color: '#f9fafb', marginBottom: 8, display: 'flex', alignItems: 'center', gap: 8 }}>
                <span>Why this IOC was flagged</span>
                <span style={{ fontSize: 10, color: '#6b7280', border: '0.5px solid #374151', borderRadius: 4, padding: '1px 6px' }}>XGBoost + SHAP</span>
                {result.unified_score.severity && (
                  <span style={{
                    marginLeft: 'auto', fontSize: 10, fontWeight: 700,
                    padding: '2px 8px', borderRadius: 4,
                    background: result.unified_score.severity === 'CRITICAL' ? 'rgba(239,68,68,0.15)' : result.unified_score.severity === 'HIGH' ? 'rgba(249,115,22,0.15)' : result.unified_score.severity === 'MEDIUM' ? 'rgba(234,179,8,0.15)' : 'rgba(34,197,94,0.15)',
                    color: result.unified_score.severity === 'CRITICAL' ? '#ef4444' : result.unified_score.severity === 'HIGH' ? '#f97316' : result.unified_score.severity === 'MEDIUM' ? '#eab308' : '#22c55e',
                  }}>{result.unified_score.severity}</span>
                )}
              </div>
              {result.unified_score.narrative && (
                <div style={{ fontSize: 11, color: '#9ca3af', marginBottom: 10, fontStyle: 'italic' }}>
                  {result.unified_score.narrative}
                </div>
              )}
              {result.unified_score.top_factors.map((f, i) => (
                <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                  <span style={{ width: 200, fontSize: 11, color: '#9ca3af', flexShrink: 0 }}>
                    {f.feature.replace(/_/g, ' ')}
                  </span>
                  <div style={{ flex: 1, background: '#1f2937', borderRadius: 4, height: 8 }}>
                    <div style={{
                      width: Math.min(Math.abs(f.impact) * 3, 100) + '%',
                      background: f.impact > 0 ? '#ef4444' : '#22c55e',
                      height: 8, borderRadius: 4,
                      minWidth: f.impact !== 0 ? 4 : 0,
                    }} />
                  </div>
                  <span style={{ fontSize: 11, minWidth: 40, textAlign: 'right', fontFamily: 'monospace', color: f.impact > 0 ? '#ef4444' : '#22c55e' }}>
                    {f.impact > 0 ? '+' : ''}{typeof f.impact === 'number' ? f.impact.toFixed(1) : f.impact}
                  </span>
                </div>
              ))}
              <div style={{ fontSize: 10, color: '#6b7280', marginTop: 8, paddingTop: 6, borderTop: '0.5px solid #1f2937' }}>
                Score: {result.unified_score.score}/100 · Severity: {result.unified_score.severity} · Base: {result.unified_score.base_score}
              </div>
            </div>
          )}

          {/* Historical Wazuh matches */}
          {result.wazuh_matches?.length > 0 && (
            <div className="card p-4">
              <div className="text-sm font-semibold text-text-primary mb-3 flex items-center gap-2">
                <Shield size={14} className="text-critical" />
                Historical Matches in Your Wazuh Logs
              </div>
              <div className="space-y-2">
                {result.wazuh_matches.map((m, i) => (
                  <div key={i} className="flex items-center justify-between text-xs border-b border-border pb-2 last:border-0">
                    <span className="font-mono text-text-muted">{m.incident_id || m.event_id}</span>
                    <span className="text-text-muted">{m.description}</span>
                    <span className="font-mono text-text-muted">
                      {m.timestamp ? format(new Date(m.timestamp), 'MMM d, HH:mm') : '—'}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Recent lookups */}
      <div className="card">
        <div className="px-4 py-3 border-b border-border">
          <div className="flex items-center gap-2 text-sm font-semibold text-text-primary">
            <Clock size={13} className="text-text-muted" />
            Recent Lookups
          </div>
        </div>
        {recentLoading ? (
          <div className="p-4 text-xs text-text-muted">Loading...</div>
        ) : !recentLookups?.length ? (
          <div className="p-8 text-center text-xs text-text-muted">No recent lookups</div>
        ) : (
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-border">
                {['IP / IOC', 'Country', 'Rep Score', 'Tags', 'Looked up'].map(h => (
                  <th key={h} className="text-left px-4 py-2 text-text-muted font-medium text-[11px] uppercase tracking-wider">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {recentLookups.slice(0, 10).map((item, i) => (
                <tr
                  key={i}
                  onClick={() => { setQuery(item.ip || item.ioc || ''); mutate(item.ip || item.ioc) }}
                  className="border-b border-border hover:bg-white/3 cursor-pointer transition-colors"
                >
                  <td className="px-4 py-2.5 font-mono text-info">{item.ip || item.ioc}</td>
                  <td className="px-4 py-2.5 text-text-muted">{item.country || '—'}</td>
                  <td className="px-4 py-2.5">
                    <span className={`font-mono font-bold ${
                      (item.score || 0) >= 80 ? 'text-critical' :
                      (item.score || 0) >= 40 ? 'text-high' : 'text-low'
                    }`}>{item.score ?? '—'}</span>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      {(item.tags || []).slice(0, 3).map(t => (
                        <span key={t} className="text-[10px] bg-border/50 text-text-muted px-1 py-0.5 rounded">{t}</span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-text-muted">
                    {item.looked_up_at
                      ? format(new Date(item.looked_up_at), 'MMM d, HH:mm')
                      : '—'}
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
