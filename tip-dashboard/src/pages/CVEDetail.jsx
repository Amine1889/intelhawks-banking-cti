// CVE Detail Page
// Route: /cti/:cveId

import React, { useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  ArrowLeft, Shield, ExternalLink, AlertTriangle,
  Target, Users, Cpu, Newspaper, CheckCircle,
  RefreshCw, Code2, BookOpen, Lock
} from 'lucide-react'
import {
  RadialBarChart, RadialBar, ResponsiveContainer,
  Tooltip, BarChart, Bar, XAxis, YAxis
} from 'recharts'
import { getCTIVulnerability, enrichCTIVuln, acknowledgeCTIVuln } from '../api/endpoints'

const TABS = ['Overview', 'Threat Intel', 'Mitigation', 'PoC & References']

const SEV_COLORS = {
  CRITICAL: 'text-red-400 bg-red-500/10 border-red-500/30',
  HIGH:     'text-orange-400 bg-orange-500/10 border-orange-500/30',
  MEDIUM:   'text-yellow-400 bg-yellow-500/10 border-yellow-500/30',
  LOW:      'text-green-400 bg-green-500/10 border-green-500/30',
}

function ScoreGauge({ score, label }) {
  const color = score >= 85 ? '#ef4444' : score >= 65 ? '#f97316' : score >= 40 ? '#eab308' : '#22c55e'
  const data  = [{ value: score, fill: color }]
  return (
    <div className="text-center">
      <div className="relative h-28 w-28 mx-auto">
        <ResponsiveContainer width="100%" height="100%">
          <RadialBarChart cx="50%" cy="50%" innerRadius="60%" outerRadius="80%"
            data={data} startAngle={180} endAngle={-180}>
            <RadialBar dataKey="value" background={{ fill: '#1e2a3a' }} />
          </RadialBarChart>
        </ResponsiveContainer>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-2xl font-bold" style={{ color }}>{Math.round(score)}</span>
          <span className="text-[9px] text-text-muted">/100</span>
        </div>
      </div>
      <p className="text-xs text-text-muted mt-1">{label}</p>
    </div>
  )
}

function MetaRow({ label, value, color }) {
  if (!value && value !== 0) return null
  return (
    <div className="flex items-center justify-between py-1.5 border-b border-border last:border-0">
      <span className="text-xs text-text-muted">{label}</span>
      <span className={`text-xs font-semibold ${color || 'text-text-primary'}`}>{value}</span>
    </div>
  )
}

function MitigationStep({ step, index }) {
  return (
    <div className="flex gap-3 py-2">
      <span className="w-5 h-5 rounded-full bg-info/20 text-info text-[10px] font-bold flex items-center justify-center flex-shrink-0 mt-0.5">
        {index + 1}
      </span>
      <p className="text-sm text-text-primary">{step}</p>
    </div>
  )
}

export default function CVEDetail() {
  const { cveId }   = useParams()
  const nav         = useNavigate()
  const [activeTab, setActiveTab] = useState('Overview')
  const [enriching, setEnriching] = useState(false)

  const { data: vuln, isLoading, error, refetch } = useQuery({
    queryKey: ['cti-vuln', cveId],
    queryFn:  () => getCTIVulnerability(cveId),
  })

  const handleEnrich = async () => {
    setEnriching(true)
    try {
      await enrichCTIVuln(cveId)
      refetch()
    } finally {
      setEnriching(false)
    }
  }

  const handleAck = async () => {
    await acknowledgeCTIVuln(cveId, { analyst: 'analyst', note: '' })
    refetch()
  }

  if (isLoading) return (
    <div className="p-6">
      <div className="animate-pulse space-y-4">
        <div className="h-6 bg-surface rounded w-1/4" />
        <div className="h-32 bg-surface rounded" />
      </div>
    </div>
  )

  if (error || !vuln) return (
    <div className="p-6">
      <button onClick={() => nav(-1)} className="flex items-center gap-2 text-text-muted hover:text-text-primary text-sm mb-4">
        <ArrowLeft size={14} /> Back
      </button>
      <div className="text-center text-red-400 py-12">
        <AlertTriangle size={40} className="mx-auto mb-3" />
        <p>Vulnerability not found: {cveId}</p>
      </div>
    </div>
  )

  const affected_assets   = vuln.affected_assets   || []
  const affected_products = vuln.affected_products || []
  const threat_actors     = vuln.threat_actors     || []
  const mitre_techniques  = vuln.mitre_techniques  || []
  const poc_urls          = vuln.poc_urls          || []
  const misp_events       = vuln.misp_events       || []
  const news_sources      = vuln.news_sources      || []
  const mitigation_steps  = vuln.llm_mitigation   || vuln.mitigation_steps || []
  const long_term         = vuln.llm_long_term    || []

  const featureData = vuln.ml_features ? Object.entries(vuln.ml_features)
    .filter(([, v]) => Number(v) > 0)
    .sort(([, a], [, b]) => Number(b) - Number(a))
    .slice(0, 6)
    .map(([k, v]) => ({ name: k.replace(/_/g, ' '), value: Number(v) }))
    : []

  return (
    <div className="p-6 space-y-4 max-w-6xl">
      {/* Back + header */}
      <button onClick={() => nav(-1)}
        className="flex items-center gap-2 text-text-muted hover:text-text-primary text-sm transition-colors">
        <ArrowLeft size={14} /> Back to CTI
      </button>

      {/* Title card */}
      <div className="bg-surface border border-border rounded-lg p-5">
        <div className="flex items-start justify-between gap-4 flex-wrap">
          <div className="flex-1">
            <div className="flex items-center gap-2 flex-wrap mb-2">
              <span className="font-mono text-lg font-bold text-info">{vuln.cve_id}</span>
              <span className={`text-xs font-bold px-2 py-0.5 rounded border ${SEV_COLORS[vuln.vuln_severity] || SEV_COLORS.LOW}`}>
                {vuln.vuln_severity}
              </span>
              {vuln.is_cisa_kev    && <span className="text-[10px] bg-red-500/20 text-red-300 border border-red-500/30 px-1.5 py-0.5 rounded">CISA KEV</span>}
              {vuln.has_public_poc && <span className="text-[10px] bg-orange-500/20 text-orange-300 border border-orange-500/30 px-1.5 py-0.5 rounded">PoC Available</span>}
              {!vuln.patch_available && <span className="text-[10px] bg-red-500/20 text-red-300 border border-red-500/30 px-1.5 py-0.5 rounded">NO PATCH</span>}
            </div>
            <p className="text-text-primary font-semibold text-base">{vuln.title}</p>
            <p className="text-text-muted text-sm mt-2 line-clamp-3">{vuln.description}</p>
          </div>
          <div className="flex gap-4">
            <ScoreGauge score={vuln.vuln_score || 0} label="TIP Score" />
            {vuln.cvss_v3_score && (
              <ScoreGauge score={vuln.cvss_v3_score * 10} label={`CVSS ${vuln.cvss_v3_score}`} />
            )}
          </div>
        </div>
        <div className="flex gap-2 mt-4 flex-wrap">
          {vuln.status !== 'acknowledged' ? (
            <button onClick={handleAck}
              className="flex items-center gap-2 text-xs px-3 py-1.5 bg-green-500/10 text-green-400 border border-green-500/30 rounded hover:bg-green-500/20 transition-colors">
              <CheckCircle size={12} /> Acknowledge
            </button>
          ) : (
            <span className="flex items-center gap-1 text-xs text-green-400">
              <CheckCircle size={12} /> Acknowledged
            </span>
          )}
          {!vuln.llm_summary && (
            <button onClick={handleEnrich} disabled={enriching}
              className="flex items-center gap-2 text-xs px-3 py-1.5 bg-info/10 text-info border border-info/30 rounded hover:bg-info/20 transition-colors disabled:opacity-50">
              {enriching ? <RefreshCw size={12} className="animate-spin" /> : <Cpu size={12} />}
              {enriching ? 'Enriching…' : 'Run LLM Analysis'}
            </button>
          )}
          {vuln.patch_url && (
            <a href={vuln.patch_url} target="_blank" rel="noreferrer"
               className="flex items-center gap-2 text-xs px-3 py-1.5 bg-surface border border-border rounded hover:bg-white/5 text-text-muted transition-colors">
              <ExternalLink size={12} /> View Patch
            </a>
          )}
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-1 bg-surface border border-border rounded-lg p-1">
        {TABS.map(tab => (
          <button key={tab} onClick={() => setActiveTab(tab)}
            className={`flex-1 text-xs py-1.5 rounded transition-colors font-medium ${
              activeTab === tab
                ? 'bg-info/10 text-info border border-info/20'
                : 'text-text-muted hover:text-text-primary'
            }`}>
            {tab}
          </button>
        ))}
      </div>

      {/* Tab content */}
      {activeTab === 'Overview' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* CVSS breakdown */}
          <div className="bg-surface border border-border rounded-lg p-4">
            <p className="text-xs text-text-muted font-semibold uppercase tracking-wider mb-3">CVSS Breakdown</p>
            <MetaRow label="CVSS v3 Score"   value={vuln.cvss_v3_score}   color={vuln.cvss_v3_score >= 9 ? 'text-red-400' : vuln.cvss_v3_score >= 7 ? 'text-orange-400' : 'text-yellow-400'} />
            <MetaRow label="Severity"         value={vuln.cvss_v3_severity} />
            <MetaRow label="Attack Vector"    value={vuln.attack_vector} />
            <MetaRow label="Attack Complexity" value={vuln.attack_complexity} />
            <MetaRow label="Privileges Req."  value={vuln.privileges_required} />
            <MetaRow label="User Interaction" value={vuln.user_interaction} />
            <MetaRow label="CVSS Vector"      value={vuln.cvss_v3_vector}  color="text-text-muted text-[10px] font-mono" />
          </div>

          {/* EPSS + ML */}
          <div className="bg-surface border border-border rounded-lg p-4">
            <p className="text-xs text-text-muted font-semibold uppercase tracking-wider mb-3">Exploitation Risk</p>
            <MetaRow label="EPSS Score"       value={vuln.epss_score ? `${(vuln.epss_score * 100).toFixed(2)}%` : null} color="text-orange-400" />
            <MetaRow label="EPSS Percentile"  value={vuln.epss_percentile ? `${(vuln.epss_percentile * 100).toFixed(1)}th` : null} />
            <MetaRow label="ML Score"         value={vuln.ml_score ? `${(vuln.ml_score * 100).toFixed(1)}/100` : null} color="text-info" />
            <MetaRow label="ML Confidence"    value={vuln.ml_confidence ? `${(vuln.ml_confidence * 100).toFixed(0)}%` : null} />
            <MetaRow label="CISA KEV"         value={vuln.is_cisa_kev ? 'YES — actively exploited' : 'No'} color={vuln.is_cisa_kev ? 'text-red-400' : ''} />
            <MetaRow label="Public PoC"       value={vuln.has_public_poc ? `YES (${vuln.poc_count} repos)` : 'None known'} color={vuln.has_public_poc ? 'text-orange-400' : ''} />
            <MetaRow label="Trending in News" value={vuln.trending_in_news ? `YES (${vuln.news_mentions} mentions)` : 'No'} />
          </div>

          {/* Affected assets */}
          {affected_assets.length > 0 && (
            <div className="bg-surface border border-purple-500/20 rounded-lg p-4">
              <p className="text-xs text-purple-400 font-semibold uppercase tracking-wider mb-3 flex items-center gap-1">
                <Target size={12} /> Matched to Your Infrastructure
              </p>
              <div className="flex flex-wrap gap-2">
                {affected_assets.map((a, i) => (
                  <span key={i} className="text-xs bg-purple-500/10 text-purple-300 border border-purple-500/20 px-2 py-0.5 rounded font-mono">
                    {a}
                  </span>
                ))}
              </div>
              {vuln.asset_criticality_max && (
                <p className="text-xs text-text-muted mt-2">
                  Highest criticality: <span className="text-orange-400 font-semibold">{vuln.asset_criticality_max}</span>
                </p>
              )}
            </div>
          )}

          {/* ML feature importance */}
          {featureData.length > 0 && (
            <div className="bg-surface border border-border rounded-lg p-4">
              <p className="text-xs text-text-muted font-semibold uppercase tracking-wider mb-3">ML Feature Weights</p>
              <div className="h-36">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={featureData} layout="vertical">
                    <XAxis type="number" tick={{ fill: '#64748b', fontSize: 9 }} />
                    <YAxis dataKey="name" type="category" tick={{ fill: '#94a3b8', fontSize: 9 }} width={90} />
                    <Tooltip contentStyle={{ background: '#1e2a3a', border: '1px solid #334155', borderRadius: 6 }}
                             labelStyle={{ color: '#94a3b8' }} itemStyle={{ color: '#e2e8f0' }} />
                    <Bar dataKey="value" fill="#3b82f6" radius={[0, 3, 3, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}
        </div>
      )}

      {activeTab === 'Threat Intel' && (
        <div className="space-y-4">
          {/* Threat actors */}
          {threat_actors.length > 0 && (
            <div className="bg-surface border border-border rounded-lg p-4">
              <p className="text-xs text-text-muted font-semibold uppercase tracking-wider mb-3 flex items-center gap-1">
                <Users size={12} /> Threat Actors
              </p>
              <div className="flex flex-wrap gap-2">
                {threat_actors.map((a, i) => (
                  <span key={i} className="text-xs bg-red-500/10 text-red-300 border border-red-500/20 px-2 py-0.5 rounded">
                    {a}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* MITRE techniques */}
          {mitre_techniques.length > 0 && (
            <div className="bg-surface border border-border rounded-lg p-4">
              <p className="text-xs text-text-muted font-semibold uppercase tracking-wider mb-3 flex items-center gap-1">
                <Cpu size={12} /> MITRE ATT&CK Techniques
              </p>
              <div className="flex flex-wrap gap-2">
                {mitre_techniques.map((t, i) => (
                  <span key={i} className="text-xs bg-info/10 text-info border border-info/20 px-2 py-0.5 rounded font-mono">
                    {t}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* MISP events */}
          {misp_events.length > 0 && (
            <div className="bg-surface border border-violet-500/20 rounded-lg p-4">
              <p className="text-xs text-violet-400 font-semibold uppercase tracking-wider mb-3">MISP Events</p>
              {misp_events.map((e, i) => (
                <div key={i} className="text-xs text-text-muted py-1">{JSON.stringify(e)}</div>
              ))}
            </div>
          )}

          {/* News mentions */}
          {vuln.news_mentions > 0 && (
            <div className="bg-surface border border-border rounded-lg p-4">
              <p className="text-xs text-text-muted font-semibold uppercase tracking-wider mb-2 flex items-center gap-1">
                <Newspaper size={12} /> News Coverage
              </p>
              <p className="text-sm text-info">{vuln.news_mentions} mention{vuln.news_mentions !== 1 ? 's' : ''} in security news</p>
              {vuln.trending_in_news && (
                <p className="text-xs text-blue-400 mt-1">Currently trending in security media</p>
              )}
            </div>
          )}

          {(!threat_actors.length && !mitre_techniques.length && !misp_events.length) && (
            <div className="text-center py-12 text-text-muted">
              <Shield size={40} className="mx-auto mb-3 opacity-20" />
              <p>No threat intelligence mapped yet</p>
              <p className="text-xs mt-1">MISP sync and MITRE matching run automatically</p>
            </div>
          )}
        </div>
      )}

      {activeTab === 'Mitigation' && (
        <div className="space-y-4">
          {/* LLM summary */}
          {vuln.llm_summary && (
            <div className="bg-info/5 border border-info/20 rounded-lg p-4">
              <p className="text-xs text-info font-semibold uppercase tracking-wider mb-2">AI Analysis</p>
              <p className="text-sm text-text-primary">{vuln.llm_summary}</p>
            </div>
          )}

          {/* Attack scenario */}
          {vuln.llm_attack_scenario && (
            <div className="bg-surface border border-orange-500/20 rounded-lg p-4">
              <p className="text-xs text-orange-400 font-semibold uppercase tracking-wider mb-3 flex items-center gap-1">
                <AlertTriangle size={12} /> Attack Scenario
              </p>
              <p className="text-sm text-text-primary whitespace-pre-wrap">{vuln.llm_attack_scenario}</p>
            </div>
          )}

          {/* Immediate mitigation */}
          {mitigation_steps.length > 0 && (
            <div className="bg-surface border border-border rounded-lg p-4">
              <p className="text-xs text-text-muted font-semibold uppercase tracking-wider mb-3 flex items-center gap-1">
                <Lock size={12} /> Immediate Actions
              </p>
              {mitigation_steps.map((step, i) => <MitigationStep key={i} step={step} index={i} />)}
            </div>
          )}

          {/* Long-term */}
          {long_term.length > 0 && (
            <div className="bg-surface border border-border rounded-lg p-4">
              <p className="text-xs text-text-muted font-semibold uppercase tracking-wider mb-3 flex items-center gap-1">
                <BookOpen size={12} /> Long-Term Mitigation
              </p>
              {long_term.map((step, i) => <MitigationStep key={i} step={step} index={i} />)}
            </div>
          )}

          {/* Analyst note */}
          {vuln.llm_analyst_note && (
            <div className="bg-surface border border-yellow-500/20 rounded-lg p-4">
              <p className="text-xs text-yellow-400 font-semibold uppercase tracking-wider mb-2">Banking Analyst Note</p>
              <p className="text-sm text-text-primary italic">"{vuln.llm_analyst_note}"</p>
            </div>
          )}

          {!vuln.llm_summary && !mitigation_steps.length && (
            <div className="text-center py-12 text-text-muted">
              <Cpu size={40} className="mx-auto mb-3 opacity-20" />
              <p>No LLM analysis yet</p>
              <button onClick={handleEnrich} disabled={enriching}
                className="mt-3 text-xs px-4 py-2 bg-info/10 text-info border border-info/30 rounded hover:bg-info/20 transition-colors">
                {enriching ? 'Enriching…' : 'Run LLM Analysis'}
              </button>
            </div>
          )}

          {/* Workaround */}
          {vuln.workaround && (
            <div className="bg-yellow-500/5 border border-yellow-500/20 rounded-lg p-4">
              <p className="text-xs text-yellow-400 font-semibold uppercase tracking-wider mb-2">Workaround</p>
              <p className="text-sm text-text-primary">{vuln.workaround}</p>
            </div>
          )}
        </div>
      )}

      {activeTab === 'PoC & References' && (
        <div className="space-y-4">
          {/* PoC repos */}
          {poc_urls.length > 0 ? (
            <div className="bg-surface border border-orange-500/20 rounded-lg p-4">
              <p className="text-xs text-orange-400 font-semibold uppercase tracking-wider mb-3 flex items-center gap-1">
                <Code2 size={12} /> Public PoC Exploits ({poc_urls.length})
              </p>
              {poc_urls.map((url, i) => (
                <div key={i} className="py-1.5 border-b border-border last:border-0">
                  <a href={url} target="_blank" rel="noreferrer"
                     className="text-sm text-info hover:underline flex items-center gap-1">
                    <ExternalLink size={11} /> {url}
                  </a>
                </div>
              ))}
            </div>
          ) : (
            <div className="bg-surface border border-border rounded-lg p-4 text-center text-text-muted">
              <Code2 size={32} className="mx-auto mb-2 opacity-20" />
              <p className="text-sm">No public PoC exploit code found</p>
            </div>
          )}

          {/* Patch */}
          <div className="bg-surface border border-border rounded-lg p-4">
            <p className="text-xs text-text-muted font-semibold uppercase tracking-wider mb-3">Patch Information</p>
            <MetaRow label="Patch Available" value={vuln.patch_available ? 'YES' : 'No'} color={vuln.patch_available ? 'text-green-400' : 'text-red-400'} />
            {vuln.patch_url && (
              <div className="mt-2">
                <a href={vuln.patch_url} target="_blank" rel="noreferrer"
                   className="text-sm text-info hover:underline flex items-center gap-1">
                  <ExternalLink size={12} /> Download / View Patch
                </a>
              </div>
            )}
            {vuln.vendor_advisory_url && (
              <div className="mt-2">
                <a href={vuln.vendor_advisory_url} target="_blank" rel="noreferrer"
                   className="text-sm text-info hover:underline flex items-center gap-1">
                  <ExternalLink size={12} /> Vendor Advisory
                </a>
              </div>
            )}
          </div>

          {/* NVD link */}
          <div className="bg-surface border border-border rounded-lg p-4">
            <a href={`https://nvd.nist.gov/vuln/detail/${vuln.cve_id}`}
               target="_blank" rel="noreferrer"
               className="text-sm text-info hover:underline flex items-center gap-2">
              <ExternalLink size={12} /> View on NVD (NIST)
            </a>
          </div>
        </div>
      )}
    </div>
  )
}
