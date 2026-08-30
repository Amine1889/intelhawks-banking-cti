import React, { useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { format, formatDistanceToNow } from 'date-fns'
import {
  ArrowLeft, Clock, Shield, Server, User, MapPin,
  AlertTriangle, Terminal, ChevronRight, RefreshCw, Cpu,
  ChevronDown, ChevronUp, CheckCircle, XCircle, Activity,
} from 'lucide-react'
import { useIncident, useIncidentTimeline, useIncidentRecommendation } from '../hooks/useIncidents'
import SeverityBadge from '../components/shared/SeverityBadge'
import MitreBadge from '../components/shared/MitreBadge'
import ThreatScoreBar from '../components/shared/ThreatScoreBar'
import ErrorState from '../components/shared/ErrorState'
import { SkeletonCard } from '../components/shared/LoadingSkeleton'

const TACTIC_COLORS = {
  'Reconnaissance':      'bg-indigo-500',
  'Credential Access':   'bg-critical',
  'Initial Access':      'bg-high',
  'Execution':           'bg-amber-500',
  'Persistence':         'bg-mitre',
  'Exfiltration':        'bg-pink-500',
  'Command and Control': 'bg-cyan-500',
  'Defense Evasion':     'bg-purple-400',
  'Lateral Movement':    'bg-orange-400',
  'Discovery':           'bg-blue-400',
  'default':             'bg-info',
}

function EnrichmentCard({ title, icon: Icon, color, data, fields }) {
  return (
    <div className="card p-4">
      <div className="flex items-center gap-2 mb-3">
        <div className={`w-7 h-7 rounded flex items-center justify-center ${color}`}>
          <Icon size={13} className="text-white" />
        </div>
        <span className="text-sm font-semibold text-text-primary">{title}</span>
      </div>
      {data ? (
        <div className="space-y-1.5">
          {fields.map(({ key, label, mono }) => (
            data[key] !== undefined && data[key] !== null && (
              <div key={key} className="flex justify-between items-start gap-2">
                <span className="text-xs text-text-muted">{label}</span>
                <span className={`text-xs text-text-primary text-right ${mono ? 'font-mono' : ''}`}>
                  {Array.isArray(data[key]) ? data[key].join(', ') || '—' : String(data[key])}
                </span>
              </div>
            )
          ))}
        </div>
      ) : (
        <div className="text-xs text-text-muted">No data available</div>
      )}
    </div>
  )
}

function TimelineStep({ step }) {
  const dotColor = TACTIC_COLORS[step.tactic] || TACTIC_COLORS.default
  return (
    <div className="flex gap-4">
      <div className="flex flex-col items-center">
        <div className={`w-3 h-3 rounded-full ${dotColor} flex-shrink-0 mt-1`} />
        <div className="w-px flex-1 bg-border mt-1" />
      </div>
      <div className="pb-5 flex-1">
        <div className="flex items-start justify-between">
          <div>
            <span className="text-[10px] uppercase tracking-widest text-text-muted font-semibold">
              {step.tactic}
            </span>
            <div className="text-sm font-semibold text-text-primary mt-0.5">{step.description}</div>
          </div>
          <div className="text-right flex-shrink-0 ml-4">
            {step.technique_id && <MitreBadge techniqueId={step.technique_id} size="xs" />}
            {step.timestamp && (
              <div className="text-[10px] font-mono text-text-muted mt-1">
                {format(new Date(step.timestamp), 'HH:mm:ss')}
              </div>
            )}
          </div>
        </div>
        {step.detail && (
          <div className="text-xs text-text-muted mt-1">{step.detail}</div>
        )}
      </div>
    </div>
  )
}

function RecommendationSection({ title, color, badge, items, type = 'list' }) {
  return (
    <div className={`border-l-2 ${color} pl-4`}>
      <div className="flex items-center gap-2 mb-2">
        <span className="text-xs font-bold text-text-primary uppercase tracking-wider">{title}</span>
        {badge && (
          <span className="text-[10px] text-text-muted border border-border px-1.5 py-0.5 rounded">
            {badge}
          </span>
        )}
      </div>
      {type === 'text' ? (
        <p className="text-sm text-text-muted leading-relaxed">{items}</p>
      ) : (
        <div className="space-y-2">
          {Array.isArray(items) && items.map((action, i) => (
            <div key={i} className="flex gap-3 bg-bg/50 rounded p-2.5">
              <span className="text-xs font-mono font-bold text-text-muted flex-shrink-0">{i + 1}.</span>
              <span className="text-xs text-text-primary">{action}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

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
        <span className={`ml-auto text-xs font-bold px-2 py-0.5 rounded ${
          explanation.severity === 'CRITICAL' ? 'bg-critical/20 text-critical' :
          explanation.severity === 'HIGH'     ? 'bg-high/20 text-high' :
          explanation.severity === 'MEDIUM'   ? 'bg-medium/20 text-medium' :
          explanation.severity === 'LOW'      ? 'bg-low/20 text-low' :
                                                'bg-border/40 text-text-muted'
        }`}>{explanation.severity}</span>
      </div>
      <p className="text-xs text-text-muted mb-4 leading-relaxed">{explanation.narrative}</p>
      {factors.length > 0 && (
        <div className="space-y-2">
          {factors.map((f, i) => {
            const pct = Math.min(Math.abs(f.impact) * 3, 100)
            const isPos = f.impact > 0
            return (
              <div key={i} className="flex items-center gap-3">
                <span className="text-[10px] text-text-muted w-40 flex-shrink-0 truncate" title={f.feature}>
                  {f.feature.replace(/_/g, ' ')}
                </span>
                <div className="flex-1 h-2 rounded-full overflow-hidden" style={{ background: '#1f2937' }}>
                  <div
                    style={{ width: `${pct}%`, background: isPos ? '#ef4444' : '#22c55e', height: '100%', borderRadius: '9999px', transition: 'width 0.6s ease' }}
                  />
                </div>
                <span className={`text-[10px] font-mono w-12 text-right flex-shrink-0 ${isPos ? 'text-critical' : 'text-low'}`}>
                  {isPos ? '+' : ''}{f.impact.toFixed(1)}
                </span>
              </div>
            )
          })}
        </div>
      )}
      <div className="mt-3 pt-3 border-t border-border flex justify-between text-[10px] text-text-muted">
        <span>Score: <span className="font-mono font-bold text-text-primary">{explanation.score}/100</span></span>
        <span>Base: <span className="font-mono">{explanation.base_score}</span></span>
      </div>
    </div>
  )
}

function ScoreComponentBar({ label, value, weight }) {
  const pct = Math.min(Math.round(value), 100)
  const barColor = pct >= 75 ? 'bg-critical' : pct >= 50 ? 'bg-high' : pct >= 25 ? 'bg-medium' : 'bg-low'
  return (
    <div className="flex items-center gap-3">
      <span className="text-xs text-text-muted w-32 flex-shrink-0">{label}</span>
      <div className="flex-1 h-2 bg-border rounded-full overflow-hidden">
        <div className={`h-full ${barColor} rounded-full transition-all duration-700`} style={{ width: `${pct}%` }} />
      </div>
      <span className="text-xs font-mono text-text-primary w-12 text-right">{value}/100</span>
      <span className="text-[10px] text-text-muted w-10 text-right">{weight}</span>
    </div>
  )
}

function MispCard({ misp }) {
  if (!misp) return null
  return (
    <div className="card p-4">
      <div className="flex items-center gap-2 mb-3">
        <div className="w-7 h-7 rounded flex items-center justify-center bg-purple-500/80">
          <Shield size={13} className="text-white" />
        </div>
        <span className="text-sm font-semibold text-text-primary">MISP Threat Intelligence</span>
        {misp.matched && (
          <span className="ml-auto text-[10px] font-bold bg-critical/20 text-critical border border-critical/30 px-2 py-0.5 rounded">
            MATCHED
          </span>
        )}
      </div>
      {misp.error === 'not_configured' ? (
        <div className="text-xs text-text-muted">MISP not configured (set MISP_URL and MISP_API_KEY)</div>
      ) : misp.matched ? (
        <div className="space-y-1.5">
          <div className="flex justify-between text-xs">
            <span className="text-text-muted">Events matched</span>
            <span className="font-mono text-critical">{misp.event_count}</span>
          </div>
          {misp.threat_actors?.length > 0 && (
            <div className="flex justify-between text-xs">
              <span className="text-text-muted">Threat actors</span>
              <span className="text-text-primary text-right max-w-[60%]">{misp.threat_actors.join(', ')}</span>
            </div>
          )}
          {misp.campaigns?.length > 0 && (
            <div className="flex justify-between text-xs">
              <span className="text-text-muted">Campaigns</span>
              <span className="text-text-primary text-right max-w-[60%]">{misp.campaigns.join(', ')}</span>
            </div>
          )}
          {misp.tags?.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1">
              {misp.tags.slice(0, 6).map(t => (
                <span key={t} className="text-[10px] bg-purple-500/10 text-purple-400 border border-purple-500/20 px-1.5 py-0.5 rounded">
                  {t}
                </span>
              ))}
            </div>
          )}
        </div>
      ) : (
        <div className="text-xs text-text-muted">No matches found in MISP</div>
      )}
    </div>
  )
}

function AdditionalFeedsCard({ blacklistHits = [], feeds = {} }) {
  const feedDefs = [
    { key: 'blocklist_de',       label: 'blocklist.de' },
    { key: 'cinsscore',          label: 'CINS Score' },
    { key: 'sdhield',            label: 'StopForumSpam' },
    { key: 'ransomware_tracker', label: 'Ransomware Tracker' },
    { key: 'urlhaus',            label: 'URLhaus' },
  ]
  const hitCount = blacklistHits.length
  return (
    <div className="card p-4">
      <div className="flex items-center gap-2 mb-3">
        <div className="w-7 h-7 rounded flex items-center justify-center bg-high/80">
          <AlertTriangle size={13} className="text-white" />
        </div>
        <span className="text-sm font-semibold text-text-primary">Additional Threat Feeds</span>
        {hitCount > 0 ? (
          <span className="ml-auto text-[10px] font-bold bg-critical/20 text-critical border border-critical/30 px-2 py-0.5 rounded">
            Blacklisted by {hitCount} source{hitCount > 1 ? 's' : ''}
          </span>
        ) : (
          <span className="ml-auto text-[10px] font-bold bg-low/10 text-low border border-low/20 px-2 py-0.5 rounded">
            Clean
          </span>
        )}
      </div>
      <div className="space-y-1.5">
        {feedDefs.map(({ key, label }) => {
          const found = blacklistHits.includes(key)
          const feed  = feeds[key] || {}
          return (
            <div key={key} className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                {found
                  ? <XCircle size={12} className="text-critical" />
                  : <CheckCircle size={12} className="text-low" />}
                <span className="text-xs text-text-muted">{label}</span>
              </div>
              <span className={`text-[10px] font-mono ${found ? 'text-critical' : 'text-low'}`}>
                {found ? 'FOUND' : 'clean'}
              </span>
            </div>
          )
        })}
      </div>
    </div>
  )
}

const TABS = ['Overview', 'Attack Path', 'Analyst Recommendation', 'IOC Details']

export default function IncidentDetail() {
  const { id }     = useParams()
  const navigate   = useNavigate()
  const [activeTab, setActiveTab] = useState(0)
  const [scoreExpanded, setScoreExpanded] = useState(false)

  const { data: incident, isLoading, error } = useIncident(id)
  const { data: timeline, isLoading: timelineLoading } = useIncidentTimeline(id)
  const { data: recommendation, isLoading: recLoading } = useIncidentRecommendation(id)

  if (isLoading) {
    return (
      <div className="p-6 space-y-4">
        <SkeletonCard className="h-24" />
        <div className="grid grid-cols-2 gap-4">
          <SkeletonCard className="h-48" />
          <SkeletonCard className="h-48" />
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="p-6">
        <ErrorState message={`Could not load incident ${id}`} onRetry={() => navigate('/incidents')} />
      </div>
    )
  }

  if (!incident) return null

  const src        = incident.source_ip || incident.src_ip
  const enrichment = incident.enrichment || incident.ioc_enrichment || {}
  const geo        = enrichment.geo || enrichment.geoip || {}
  const abuse      = enrichment.abuseipdb || {}
  const otx        = enrichment.otx || enrichment.alienvault || {}
  const greynoise  = enrichment.greynoise || {}
  const techniques = incident.mitre_techniques || []
  const scoreComp  = incident.score_components || {}
  const mispData   = incident.misp_data || {}
  const blHits     = incident.blacklist_hits || []
  const addFeeds   = incident.additional_feeds || {}
  const shapExpl   =
    incident.ioc_shap_explanation
    || incident.enrichment?.ioc_shap_explanation
    || incident.enrichment_data?.ioc_shap_explanation
    || incident.unified_score
    || null

  return (
    <div className="p-6 space-y-4 animate-fade-in">
      {/* Back */}
      <button
        onClick={() => navigate('/incidents')}
        className="flex items-center gap-2 text-xs text-text-muted hover:text-text-primary transition-colors"
      >
        <ArrowLeft size={13} /> Back to Incidents
      </button>

      {/* Header */}
      <div className="card p-4">
        <div className="flex items-start justify-between gap-4">
          <div className="flex-1">
            <div className="flex items-center gap-3 mb-2">
              <SeverityBadge severity={incident.severity} size="lg" showDot />
              <span className="font-mono text-text-muted text-sm">#{id}</span>
            </div>
            <h1 className="text-lg font-bold text-text-primary">
              {incident.description || incident.title || 'Security Incident'}
            </h1>
            <div className="flex items-center gap-4 mt-2 text-xs text-text-muted">
              <span className="flex items-center gap-1">
                <Clock size={11} />
                First seen: {incident.first_seen
                  ? format(new Date(incident.first_seen), 'MMM d, HH:mm:ss')
                  : '—'}
              </span>
              {incident.last_seen && (
                <span className="flex items-center gap-1">
                  <Clock size={11} />
                  Last seen: {format(new Date(incident.last_seen), 'MMM d, HH:mm:ss')}
                </span>
              )}
            </div>
          </div>
          <div className="text-right flex-shrink-0">
            <div className={`text-4xl font-bold font-mono ${
              incident.threat_score >= 80 ? 'text-critical' :
              incident.threat_score >= 60 ? 'text-high' :
              incident.threat_score >= 40 ? 'text-medium' : 'text-low'
            }`}>
              {Math.round(incident.threat_score || incident.score || 0)}
            </div>
            <div className="text-xs text-text-muted mb-1">Threat Score</div>
            <ThreatScoreBar score={incident.threat_score || incident.score} className="w-24" />
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-0 border-b border-border">
        {TABS.map((tab, i) => (
          <button
            key={tab}
            onClick={() => setActiveTab(i)}
            className={`px-4 py-2.5 text-sm font-medium transition-colors border-b-2 -mb-px ${
              activeTab === i
                ? 'text-info border-info'
                : 'text-text-muted border-transparent hover:text-text-primary'
            }`}
          >
            {tab}
          </button>
        ))}
      </div>

      {/* Tab 1 — Overview */}
      {activeTab === 0 && (
        <div className="space-y-4 animate-fade-in">
          <div className="grid grid-cols-2 gap-4">
            {/* IP enrichment */}
            <div className="card p-4">
              <div className="text-xs font-semibold text-text-muted uppercase tracking-wider mb-3">
                Source IP Enrichment
              </div>
              <div className="font-mono text-2xl text-info font-bold mb-3">{src || '—'}</div>
              {geo.country && (
                <div className="flex items-center gap-2 text-sm mb-2">
                  <MapPin size={13} className="text-text-muted" />
                  <span>{geo.country_name || geo.country}</span>
                  {geo.city && <span className="text-text-muted">· {geo.city}</span>}
                </div>
              )}
              {(geo.asn || geo.org) && (
                <div className="text-xs text-text-muted mb-3">
                  ASN {geo.asn} · {geo.org || geo.isp}
                </div>
              )}
              {abuse.score !== undefined && (
                <div className="mb-3">
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-text-muted">AbuseIPDB Score</span>
                    <span className={`font-mono font-bold ${
                      abuse.score >= 80 ? 'text-critical' : abuse.score >= 40 ? 'text-high' : 'text-low'
                    }`}>{abuse.score}/100</span>
                  </div>
                  <ThreatScoreBar score={abuse.score} showLabel={false} height="h-2" />
                </div>
              )}
              <div className="flex flex-wrap gap-1">
                {(enrichment.threat_tags || enrichment.tags || []).map(tag => (
                  <span key={tag} className="text-[10px] bg-high/10 text-high border border-high/20 px-1.5 py-0.5 rounded">
                    {tag}
                  </span>
                ))}
              </div>
            </div>

            {/* Incident metadata */}
            <div className="card p-4">
              <div className="text-xs font-semibold text-text-muted uppercase tracking-wider mb-3">
                Incident Metadata
              </div>
              <div className="space-y-2.5 text-xs">
                {[
                  { label: 'Protocol', value: incident.protocol, mono: true },
                  { label: 'Port', value: incident.dest_port || incident.port, mono: true },
                  { label: 'Events', value: incident.alert_count || incident.event_count },
                  { label: 'Campaign', value: incident.campaign_name || incident.campaign_id },
                  { label: 'Asset Targeted', value: incident.asset_targeted || incident.dest_ip, mono: true },
                  { label: 'Wazuh Agent', value: incident.wazuh_agent || incident.agent_name },
                  { label: 'Alert Category', value: incident.alert_category },
                ].filter(i => i.value).map(({ label, value, mono }) => (
                  <div key={label} className="flex justify-between items-center border-b border-border pb-2 last:border-0 last:pb-0">
                    <span className="text-text-muted">{label}</span>
                    <span className={`text-text-primary ${mono ? 'font-mono' : ''}`}>{String(value)}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* MITRE techniques */}
          {techniques.length > 0 && (
            <div className="card p-4">
              <div className="text-xs font-semibold text-text-muted uppercase tracking-wider mb-3 flex items-center gap-2">
                <Cpu size={13} className="text-mitre" />
                MITRE ATT&CK Techniques
              </div>
              <div className="flex flex-wrap gap-2">
                {techniques.map(t => (
                  <MitreBadge
                    key={typeof t === 'object' ? t.id : t}
                    techniqueId={typeof t === 'object' ? t.id : t}
                    tactic={typeof t === 'object' ? t.tactic : undefined}
                  />
                ))}
              </div>
            </div>
          )}

          {/* Score Components card */}
          {Object.keys(scoreComp).length > 0 && (
            <div className="card p-4">
              <div className="text-xs font-semibold text-text-muted uppercase tracking-wider mb-3 flex items-center gap-2">
                <Activity size={13} className="text-high" />
                Score Components
              </div>
              <div className="space-y-2">
                <ScoreComponentBar label="IOC Reputation"    value={scoreComp.ioc_reputation    || 0} weight="30%" />
                <ScoreComponentBar label="Wazuh Severity"    value={scoreComp.wazuh_severity    || 0} weight="25%" />
                <ScoreComponentBar label="Asset Criticality" value={scoreComp.asset_criticality || 0} weight="20%" />
                <ScoreComponentBar label="MITRE Tactic"      value={scoreComp.mitre_tactic      || 0} weight="15%" />
                <ScoreComponentBar label="Context Bonus"     value={scoreComp.context_bonus     || 0} weight="10%" />
              </div>
            </div>
          )}
        </div>
      )}

      {/* Tab 2 — Timeline */}
      {activeTab === 1 && (
        <div className="card p-4 animate-fade-in">
          <div className="text-sm font-semibold text-text-primary mb-4 flex items-center gap-2">
            <Terminal size={14} className="text-info" />
            Attack Path Timeline
          </div>
          {timelineLoading ? (
            <div className="space-y-4">
              {[1,2,3].map(i => <SkeletonCard key={i} />)}
            </div>
          ) : !timeline?.steps?.length ? (
            <div className="text-xs text-text-muted py-8 text-center">
              No timeline data available for this incident
            </div>
          ) : (
            <div className="pl-2">
              {timeline.steps.map((step, i) => (
                <TimelineStep key={i} step={step} />
              ))}
            </div>
          )}
        </div>
      )}

      {/* Tab 3 — Recommendation */}
      {activeTab === 2 && (
        <div className="animate-fade-in">
          {recLoading ? (
            <SkeletonCard className="h-64" />
          ) : !recommendation ? (
            <div className="card p-4 text-xs text-text-muted text-center py-8">
              No recommendation available for this incident
            </div>
          ) : (
            <div className="card p-5 space-y-5">
              {/* Advisory header */}
              <div className="flex items-start justify-between pb-4 border-b border-border">
                <div>
                  <div className="text-[10px] font-bold uppercase tracking-widest text-text-muted mb-1">
                    Analyst Advisory
                  </div>
                  <div className="text-lg font-bold text-text-primary">
                    Incident #{id}
                  </div>
                </div>
                <div className="flex flex-col items-end gap-2">
                  <SeverityBadge severity={incident.severity} />
                  {/* LLM source badge */}
                  {recommendation.source && (
                    <span className={`text-[10px] font-bold px-2 py-0.5 rounded border ${
                      recommendation.source === 'huggingface_llm'
                        ? 'bg-info/10 text-info border-info/30'
                        : 'bg-border/40 text-text-muted border-border'
                    }`}>
                      {recommendation.source === 'huggingface_llm' ? 'AI Generated' : 'Rule-based'}
                    </span>
                  )}
                </div>
              </div>

              <RecommendationSection
                title="Incident Summary"
                color="border-info"
                items={recommendation.summary || recommendation.incident_summary}
                type="text"
              />

              {/* Banking Context (analyst_note) */}
              {recommendation.analyst_note && (
                <div className="border-l-2 border-orange-500 pl-4 bg-orange-500/5 rounded-r py-2">
                  <div className="text-xs font-bold text-text-primary uppercase tracking-wider mb-1">
                    Banking Context
                  </div>
                  <p className="text-sm text-text-muted leading-relaxed">{recommendation.analyst_note}</p>
                </div>
              )}

              {recommendation.mitre_techniques?.length > 0 && (
                <div className="border-l-2 border-mitre pl-4">
                  <div className="text-xs font-bold text-text-primary uppercase tracking-wider mb-2">
                    MITRE Techniques
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {recommendation.mitre_techniques.map(t => (
                      <MitreBadge
                        key={typeof t === 'object' ? t.id : t}
                        techniqueId={typeof t === 'object' ? t.id : t}
                        tactic={typeof t === 'object' ? t.tactic : undefined}
                      />
                    ))}
                  </div>
                </div>
              )}

              {(recommendation.immediate_actions || recommendation.actions)?.length > 0 && (
                <RecommendationSection
                  title="Immediate Actions"
                  color="border-critical"
                  badge="≤ 15 min"
                  items={recommendation.immediate_actions || recommendation.actions}
                />
              )}

              {recommendation.short_term_actions?.length > 0 && (
                <RecommendationSection
                  title="Short-Term Actions"
                  color="border-high"
                  badge="≤ 2 hours"
                  items={recommendation.short_term_actions}
                />
              )}

              {recommendation.advanced_actions?.length > 0 && (
                <RecommendationSection
                  title="Advanced Actions"
                  color="border-mitre"
                  badge="L3 · Strategic"
                  items={recommendation.advanced_actions}
                />
              )}

              {recommendation.strategic_recommendations?.length > 0 && (
                <RecommendationSection
                  title="Strategic Recommendations"
                  color="border-info"
                  badge="≤ 24 hours"
                  items={recommendation.strategic_recommendations}
                />
              )}

              {/* Score explanation (collapsible) */}
              {recommendation.score_explanation && (
                <div className="border border-border rounded">
                  <button
                    onClick={() => setScoreExpanded(v => !v)}
                    className="w-full flex items-center justify-between px-3 py-2 text-xs text-text-muted hover:text-text-primary transition-colors"
                  >
                    <span className="font-semibold uppercase tracking-wider">Score Breakdown</span>
                    {scoreExpanded ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                  </button>
                  {scoreExpanded && (
                    <div className="px-3 pb-3 text-xs text-text-muted font-mono border-t border-border pt-2">
                      {recommendation.score_explanation}
                    </div>
                  )}
                </div>
              )}

              <div className="pt-3 border-t border-border flex items-center justify-between">
                {/* Shuffle/SOAR status badge */}
                <span className={`text-[10px] font-bold px-2 py-1 rounded border ${
                  recommendation.shuffle_triggered
                    ? 'bg-low/10 text-low border-low/30'
                    : 'bg-border/30 text-text-muted border-border'
                }`}>
                  {recommendation.shuffle_triggered ? '✓ Sent to SOAR' : 'Below threshold'}
                </span>
                <span className="text-[10px] text-text-muted font-mono">
                  {recommendation.generated_at
                    ? format(new Date(recommendation.generated_at), 'MMM d, HH:mm')
                    : '—'}
                  {recommendation.model_version && ` · ${recommendation.model_version}`}
                </span>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Tab 4 — IOC Details */}
      {activeTab === 3 && (
        <div className="space-y-4 animate-fade-in">
          <div className="grid grid-cols-2 gap-4">
            <EnrichmentCard
              title="AbuseIPDB"
              icon={Shield}
              color="bg-critical/80"
              data={abuse}
              fields={[
                { key: 'score', label: 'Abuse Score', mono: true },
                { key: 'total_reports', label: 'Total Reports', mono: true },
                { key: 'last_reported', label: 'Last Reported' },
                { key: 'isp', label: 'ISP' },
                { key: 'country_code', label: 'Country', mono: true },
                { key: 'usage_type', label: 'Usage Type' },
              ]}
            />
            <EnrichmentCard
              title="GeoIP"
              icon={MapPin}
              color="bg-info/80"
              data={geo}
              fields={[
                { key: 'country_name', label: 'Country' },
                { key: 'city', label: 'City' },
                { key: 'asn', label: 'ASN', mono: true },
                { key: 'org', label: 'Organization' },
                { key: 'isp', label: 'ISP' },
                { key: 'latitude', label: 'Lat', mono: true },
                { key: 'longitude', label: 'Lon', mono: true },
              ]}
            />
            <EnrichmentCard
              title="AlienVault OTX"
              icon={AlertTriangle}
              color="bg-high/80"
              data={otx}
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
              data={greynoise}
              fields={[
                { key: 'classification', label: 'Classification' },
                { key: 'name', label: 'Actor Name' },
                { key: 'tags', label: 'Tags' },
                { key: 'last_seen', label: 'Last Seen' },
                { key: 'noise', label: 'Noise', mono: true },
                { key: 'riot', label: 'RIOT', mono: true },
              ]}
            />
          </div>

          {/* SHAP explanation card */}
          {shapExpl && shapExpl.top_factors && shapExpl.top_factors.length > 0 && (
            <div style={{
              background: '#111827',
              border: '0.5px solid rgba(255,255,255,0.08)',
              borderRadius: 8,
              padding: 14,
              marginTop: 12,
            }}>
              <div style={{ fontSize: 12, fontWeight: 500, color: '#f9fafb', marginBottom: 8, display: 'flex', alignItems: 'center', gap: 8 }}>
                <span>Why this IOC was flagged</span>
                <span style={{ fontSize: 10, color: '#6b7280', border: '0.5px solid #374151', borderRadius: 4, padding: '1px 6px' }}>XGBoost + SHAP</span>
                {shapExpl.severity && (
                  <span style={{
                    marginLeft: 'auto', fontSize: 10, fontWeight: 700,
                    padding: '2px 8px', borderRadius: 4,
                    background: shapExpl.severity === 'CRITICAL' ? 'rgba(239,68,68,0.15)' : shapExpl.severity === 'HIGH' ? 'rgba(249,115,22,0.15)' : shapExpl.severity === 'MEDIUM' ? 'rgba(234,179,8,0.15)' : 'rgba(34,197,94,0.15)',
                    color: shapExpl.severity === 'CRITICAL' ? '#ef4444' : shapExpl.severity === 'HIGH' ? '#f97316' : shapExpl.severity === 'MEDIUM' ? '#eab308' : '#22c55e',
                  }}>{shapExpl.severity}</span>
                )}
              </div>
              {shapExpl.narrative && (
                <div style={{ fontSize: 11, color: '#9ca3af', marginBottom: 10, fontStyle: 'italic' }}>
                  {shapExpl.narrative}
                </div>
              )}
              {shapExpl.top_factors.map((f, i) => (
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
                Score: {shapExpl.score}/100 · Severity: {shapExpl.severity} · Base: {shapExpl.base_score}
              </div>
            </div>
          )}

          {/* MISP card */}
          <MispCard misp={mispData} />

          {/* Additional feeds card */}
          <AdditionalFeedsCard blacklistHits={blHits} feeds={addFeeds} />
        </div>
      )}
    </div>
  )
}
