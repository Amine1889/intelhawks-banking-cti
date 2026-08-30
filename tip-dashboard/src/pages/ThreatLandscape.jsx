import React, { useState, useEffect, useRef } from 'react'
import { formatDistanceToNow, format } from 'date-fns'
import { Shield, AlertTriangle, Globe2, Cpu, Filter, RefreshCw, Zap, ChevronDown, ChevronUp } from 'lucide-react'
import {
  useLandscapeCVEs,
  useLandscapeIOCs,
  useLandscapeActors,
  useLandscapeTechniques,
} from '../hooks/useLandscape'
import { useQuery } from '@tanstack/react-query'
import { getFeedStatus } from '../api/endpoints'
import SeverityBadge from '../components/shared/SeverityBadge'
import MitreBadge from '../components/shared/MitreBadge'
import ThreatScoreBar from '../components/shared/ThreatScoreBar'
import ErrorState from '../components/shared/ErrorState'
import EmptyState from '../components/shared/EmptyState'
import { SkeletonCard } from '../components/shared/LoadingSkeleton'

const TIME_RANGES = ['24h', '7d', '30d']
const SEVERITIES = ['All', 'Critical', 'High', 'Medium']
const TYPES = ['All', 'CVE', 'IOC', 'Technique', 'Campaign', 'Actor']

function CVECard({ cve, isNew, isFlashing }) {
  return (
    <div className={`
      card p-3 transition-all
      ${isNew ? 'border-flash' : ''}
      ${cve.asset_match ? 'border-l-2 border-l-critical' : ''}
    `}>
      <div className="flex items-start justify-between gap-2 mb-2">
        <div>
          <div className="font-mono text-sm font-bold text-critical">{cve.cve_id || cve.id}</div>
          <div className="flex items-center gap-1.5 mt-1 flex-wrap">
            {cve.cvss_score && (
              <span className="text-[10px] font-mono font-bold text-critical bg-critical/10 border border-critical/20 px-1.5 py-0.5 rounded">
                CVSS {cve.cvss_score}
              </span>
            )}
            {cve.is_kev && (
              <span className="text-[10px] font-bold text-high bg-high/10 border border-high/30 px-1.5 py-0.5 rounded animate-pulse">
                CISA KEV
              </span>
            )}
            {isNew && (
              <span className="text-[10px] font-bold text-info bg-info/10 border border-info/20 px-1.5 py-0.5 rounded animate-pulse">
                NEW
              </span>
            )}
          </div>
        </div>
        <SeverityBadge severity={cve.severity} size="xs" />
      </div>

      <p className="text-xs text-text-muted line-clamp-2 mb-2">{cve.description}</p>

      {cve.affected_products?.length > 0 && (
        <div className="text-[10px] text-text-muted mb-2">
          <span className="font-semibold">Affected: </span>
          {cve.affected_products.slice(0, 3).join(', ')}
          {cve.affected_products.length > 3 && ` +${cve.affected_products.length - 3}`}
        </div>
      )}

      {cve.asset_match && (
        <div className="bg-critical/10 border border-critical/20 rounded p-2 mb-2">
          <div className="text-[10px] font-bold text-critical mb-1">
            YOUR ASSETS — {cve.vulnerable_asset_count || cve.asset_match?.length || 1} VULNERABLE
          </div>
          {Array.isArray(cve.asset_match) && cve.asset_match.slice(0, 3).map(ip => (
            <div key={ip} className="font-mono text-[10px] text-critical/80">{ip}</div>
          ))}
        </div>
      )}

      {cve.relevance_score !== undefined && (
        <div className="mb-2">
          <div className="flex justify-between text-[10px] mb-1">
            <span className="text-text-muted">Relevance</span>
          </div>
          <ThreatScoreBar score={cve.relevance_score * 100} height="h-1" showLabel={false} />
        </div>
      )}

      <div className="text-[10px] text-text-muted">
        Published {cve.published_date
          ? formatDistanceToNow(new Date(cve.published_date), { addSuffix: true })
          : '—'}
      </div>
    </div>
  )
}

function IOCCard({ ioc, isNew }) {
  return (
    <div className={`
      card p-3 transition-all
      ${ioc.seen_in_network ? 'border-l-2 border-l-critical' : ''}
      ${isNew ? 'border-flash' : ''}
    `}>
      <div className="font-mono text-sm text-info font-bold mb-1 break-all">{ioc.value || ioc.ioc || ioc.ioc_value}</div>

      <div className="flex items-center gap-2 mb-2 flex-wrap">
        <span className="text-[10px] font-mono bg-border/50 text-text-muted px-1.5 py-0.5 rounded">
          {ioc.type || ioc.ioc_type || 'IPv4'}
        </span>
        {ioc.malware_family && (
          <span className="text-[10px] text-high bg-high/10 border border-high/20 px-1.5 py-0.5 rounded">
            {ioc.malware_family}
          </span>
        )}
        {ioc.misp_matched && (
          <span className="text-[10px] font-bold bg-purple-500/10 text-purple-400 border border-purple-500/20 px-1.5 py-0.5 rounded">
            MISP
          </span>
        )}
        {isNew && (
          <span className="text-[10px] font-bold text-info bg-info/10 border border-info/20 px-1.5 py-0.5 rounded animate-pulse">
            NEW
          </span>
        )}
      </div>

      {ioc.threat_actor && (
        <div className="text-[10px] text-text-muted mb-1">Actor: {ioc.threat_actor}</div>
      )}
      {ioc.source_feed && (
        <div className="text-[10px] text-text-muted mb-2">Feed: {ioc.source_feed}</div>
      )}

      {ioc.seen_in_network && (
        <div className="flex items-center gap-1.5 bg-critical/10 border border-critical/20 rounded px-2 py-1.5 mb-2">
          <span className="w-1.5 h-1.5 rounded-full bg-critical animate-pulse-red-dot" />
          <span className="text-[10px] font-bold text-critical">SEEN IN YOUR NETWORK</span>
        </div>
      )}

      <div className="flex justify-between text-[10px] text-text-muted">
        <span>First: {ioc.first_seen ? format(new Date(ioc.first_seen), 'MMM d') : '—'}</span>
        <span>Last: {ioc.last_seen ? format(new Date(ioc.last_seen), 'MMM d') : '—'}</span>
      </div>
    </div>
  )
}

function ActorCard({ actor }) {
  const levelColor = actor.activity_level === 'active'
    ? 'text-critical'
    : actor.activity_level === 'monitoring'
    ? 'text-high'
    : 'text-text-muted'

  return (
    <div className="card p-3 mb-2">
      <div className="flex items-start justify-between mb-2">
        <div>
          <div className="text-sm font-bold text-text-primary">{actor.name}</div>
          {actor.aliases?.length > 0 && (
            <div className="text-[10px] text-text-muted mt-0.5">
              aka {actor.aliases.slice(0, 3).join(', ')}
            </div>
          )}
        </div>
        <div className={`text-[10px] font-mono font-bold ${levelColor}`}>
          {actor.activity_level?.toUpperCase() || 'UNKNOWN'}
        </div>
      </div>
      <div className="flex flex-wrap gap-1 mb-2">
        {(actor.techniques || actor.common_ttps)?.slice(0, 4).map(t => (
          <MitreBadge key={t} techniqueId={t} size="xs" />
        ))}
      </div>
      {actor.targets?.length > 0 && (
        <div className="flex flex-wrap gap-1">
          {actor.targets.map(t => (
            <span key={t} className="text-[10px] bg-border/40 text-text-muted px-1.5 py-0.5 rounded">{t}</span>
          ))}
        </div>
      )}
    </div>
  )
}

function TechniqueCard({ technique }) {
  return (
    <div className="card p-3 mb-2">
      <div className="flex items-start justify-between gap-2">
        <div className="flex-1">
          <MitreBadge techniqueId={technique.technique_id || technique.id} size="xs" />
          <div className="text-xs text-text-primary font-semibold mt-1">{technique.name || technique.title}</div>
          <div className="text-[10px] text-text-muted mt-0.5 line-clamp-2">{technique.description}</div>
        </div>
      </div>
      {technique.similar_in_incidents && (
        <div className="text-[10px] text-info mt-1.5">Similar to {technique.similar_in_incidents} of your incidents</div>
      )}
    </div>
  )
}

export default function ThreatLandscape({ wsEvents }) {
  const [timeRange, setTimeRange] = useState('7d')
  const [severity, setSeverity] = useState('All')
  const [type, setType] = useState('All')
  const [relevantOnly, setRelevantOnly] = useState(false)
  const [globalExpanded, setGlobalExpanded] = useState(true)
  const [newCveIds, setNewCveIds] = useState(new Set())
  const [newIocIds, setNewIocIds] = useState(new Set())
  const prevCveIds = useRef(new Set())
  const prevIocIds = useRef(new Set())

  const TIME_RANGE_DAYS = { '24h': 1, '7d': 7, '30d': 30 }
  const params = {
    days: TIME_RANGE_DAYS[timeRange] || 7,
    ...(severity !== 'All' && { severity: severity.toUpperCase() }),
    ...(relevantOnly && { relevant_only: true }),
  }

  const { data: cves, isLoading: cvesLoading, error: cvesError, refetch: refetchCVEs } = useLandscapeCVEs(params)
  const { data: iocs, isLoading: iocsLoading, error: iocsError, refetch: refetchIOCs } = useLandscapeIOCs(params)
  const { data: actors, isLoading: actorsLoading } = useLandscapeActors(params)
  const { data: techniques, isLoading: techLoading } = useLandscapeTechniques(params)

  // Global (unfiltered) feeds
  const globalParams = { days: TIME_RANGE_DAYS[timeRange] || 7, all: true }
  const { data: globalCves, isLoading: globalCvesLoading } = useLandscapeCVEs(globalParams)
  const { data: globalIocs, isLoading: globalIocsLoading } = useLandscapeIOCs(globalParams)
  const { data: feedStatus } = useQuery({ queryKey: ['feed-status'], queryFn: getFeedStatus, refetchInterval: 60_000 })

  // Track new CVEs/IOCs from WS events
  useEffect(() => {
    if (!wsEvents?.length) return
    const lastEvent = wsEvents[0]
    if (lastEvent?.type === 'new_cve') {
      const id = lastEvent.cve?.id
      if (id) {
        setNewCveIds(prev => new Set([...prev, id]))
        refetchCVEs()
        setTimeout(() => setNewCveIds(prev => { const n = new Set(prev); n.delete(id); return n }), 30_000)
      }
    }
    if (lastEvent?.type === 'ioc_match') {
      const val = lastEvent.ioc?.value
      if (val) {
        setNewIocIds(prev => new Set([...prev, val]))
        refetchIOCs()
        setTimeout(() => setNewIocIds(prev => { const n = new Set(prev); n.delete(val); return n }), 30_000)
      }
    }
  }, [wsEvents])

  const _cveListRaw = cves?.cves || cves || []
  const _iocListRaw = iocs?.iocs || iocs?.environment_matches || []
  const actorList = actors?.actors || actors || []
  const techniqueList = techniques?.techniques || techniques || []

  // FIX 5: "Relevant to my environment" filter
  const cveList = relevantOnly
    ? _cveListRaw.filter(c =>
        c.env_match === true
        || (c.affected_assets?.length > 0)
        || c.is_matched_in_env === true
        || c.asset_match
      )
    : _cveListRaw
  const iocList = relevantOnly
    ? _iocListRaw.filter(i =>
        i.seen_in_environment === true
        || i.matched_in_environment === true
        || i.seen_in_network === true
        || i.is_matched_in_env === true
      )
    : _iocListRaw

  const lastFeed = feedStatus?.last_update || feedStatus?.[0]?.last_fetch

  return (
    <div className="p-6 space-y-4 animate-fade-in">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-lg font-bold text-text-primary">Global Threat Landscape</h1>
          <p className="text-xs text-text-muted mt-0.5">Filtered for Banking Sector · MENA Region</p>
          {lastFeed && (
            <div className="text-[10px] text-text-muted mt-1 font-mono">
              Last feed update: {formatDistanceToNow(new Date(lastFeed), { addSuffix: true })}
            </div>
          )}
        </div>
        <div className="flex items-center gap-2">
          <Zap size={13} className="text-high" />
          <span className="text-xs text-text-muted">Live updates enabled</span>
        </div>
      </div>

      {/* Filters */}
      <div className="card p-3 flex flex-wrap items-center gap-3">
        <Filter size={13} className="text-text-muted" />

        <div className="flex gap-1">
          {TIME_RANGES.map(t => (
            <button
              key={t}
              onClick={() => setTimeRange(t)}
              className={`text-xs px-2.5 py-1 rounded transition-colors ${
                timeRange === t
                  ? 'bg-info/20 text-info border border-info/30'
                  : 'text-text-muted border border-border hover:text-text-primary'
              }`}
            >
              {t}
            </button>
          ))}
        </div>

        <div className="h-4 w-px bg-border" />

        <div className="flex gap-1">
          {SEVERITIES.map(s => (
            <button
              key={s}
              onClick={() => setSeverity(s)}
              className={`text-xs px-2.5 py-1 rounded transition-colors ${
                severity === s
                  ? 'bg-info/20 text-info border border-info/30'
                  : 'text-text-muted border border-border hover:text-text-primary'
              }`}
            >
              {s}
            </button>
          ))}
        </div>

        <div className="h-4 w-px bg-border" />

        <label className="flex items-center gap-2 cursor-pointer">
          <div
            onClick={() => setRelevantOnly(v => !v)}
            className={`w-8 h-4 rounded-full transition-colors ${relevantOnly ? 'bg-info' : 'bg-border'}`}
          >
            <div className={`w-3 h-3 rounded-full bg-white transition-transform m-0.5 ${relevantOnly ? 'translate-x-4' : ''}`} />
          </div>
          <span className="text-xs text-text-muted">Relevant to my environment</span>
        </label>
      </div>

      {/* 3-column layout — banking-filtered */}
      <div className="grid grid-cols-3 gap-4">
        {/* CVE Feed */}
        <div>
          <div className="flex items-center gap-2 mb-3">
            <Shield size={14} className="text-critical" />
            <span className="text-sm font-semibold text-text-primary">New Vulnerabilities</span>
            {cveList.length > 0 && (
              <span className="text-[10px] font-mono bg-critical/10 text-critical border border-critical/20 px-1.5 py-0.5 rounded ml-auto">
                {cveList.length}
              </span>
            )}
          </div>
          {cvesLoading ? (
            <div className="space-y-2">{[1,2,3].map(i => <SkeletonCard key={i} />)}</div>
          ) : cvesError ? (
            <ErrorState message="CVE feed unavailable" />
          ) : cveList.length === 0 ? (
            <EmptyState icon={Shield} title="No new CVEs" subtitle="CVE feed will update automatically" />
          ) : (
            <div className="space-y-2">
              {cveList.map((cve, i) => (
                <CVECard
                  key={cve.cve_id || cve.id || i}
                  cve={cve}
                  isNew={newCveIds.has(cve.cve_id || cve.id)}
                  isFlashing={newCveIds.has(cve.cve_id || cve.id)}
                />
              ))}
            </div>
          )}
        </div>

        {/* IOC Feed */}
        <div>
          <div className="flex items-center gap-2 mb-3">
            <AlertTriangle size={14} className="text-high" />
            <span className="text-sm font-semibold text-text-primary">New Malicious IOCs</span>
            {iocList.length > 0 && (
              <span className="text-[10px] font-mono bg-high/10 text-high border border-high/20 px-1.5 py-0.5 rounded ml-auto">
                {iocList.length}
              </span>
            )}
          </div>
          {iocsLoading ? (
            <div className="space-y-2">{[1,2,3].map(i => <SkeletonCard key={i} />)}</div>
          ) : iocsError ? (
            <ErrorState message="IOC feed unavailable" />
          ) : iocList.length === 0 ? (
            <EmptyState icon={AlertTriangle} title="No new IOCs" subtitle="IOC feed will update automatically" />
          ) : (
            <div className="space-y-2">
              {iocList.map((ioc, i) => (
                <IOCCard
                  key={ioc.value || ioc.ioc || i}
                  ioc={ioc}
                  isNew={newIocIds.has(ioc.value || ioc.ioc)}
                />
              ))}
            </div>
          )}
        </div>

        {/* Actors + Techniques */}
        <div>
          <div className="flex items-center gap-2 mb-3">
            <Cpu size={14} className="text-mitre" />
            <span className="text-sm font-semibold text-text-primary">TTPs & Threat Actors</span>
          </div>

          {/* Actors */}
          <div className="mb-4">
            <div className="text-[10px] uppercase tracking-widest text-text-muted font-semibold mb-2">
              Active Banking Sector Actors
            </div>
            {actorsLoading ? (
              <div className="space-y-2">{[1,2].map(i => <SkeletonCard key={i} />)}</div>
            ) : actorList.length === 0 ? (
              <div className="text-xs text-text-muted py-3">No actor data available</div>
            ) : (
              actorList.map((actor, i) => (
                <ActorCard key={actor.name || i} actor={actor} />
              ))
            )}
          </div>

          {/* Techniques */}
          <div>
            <div className="text-[10px] uppercase tracking-widest text-text-muted font-semibold mb-2">
              New / Updated Techniques
            </div>
            {techLoading ? (
              <div className="space-y-2">{[1,2].map(i => <SkeletonCard key={i} />)}</div>
            ) : techniqueList.length === 0 ? (
              <div className="text-xs text-text-muted py-3">No technique updates</div>
            ) : (
              techniqueList.map((t, i) => (
                <TechniqueCard key={t.technique_id || t.id || i} technique={t} />
              ))
            )}
          </div>
        </div>
      </div>

      {/* Global Threat Intelligence Feed — collapsible */}
      <div className="border border-border rounded-lg overflow-hidden">
        <button
          onClick={() => setGlobalExpanded(v => !v)}
          className="w-full flex items-center justify-between px-4 py-3 bg-surface hover:bg-border/20 transition-colors"
        >
          <div className="flex items-center gap-3">
            <Globe2 size={15} className="text-info" />
            <div className="text-left">
              <div className="text-sm font-semibold text-text-primary">Global Threat Intelligence Feed</div>
              <div className="text-[11px] text-text-muted">All new threats — not filtered by environment</div>
            </div>
          </div>
          {globalExpanded ? <ChevronUp size={14} className="text-text-muted" /> : <ChevronDown size={14} className="text-text-muted" />}
        </button>

        {globalExpanded && (
          <div className="p-4 grid grid-cols-3 gap-4 border-t border-border">
            {/* All CVEs */}
            <div>
              <div className="flex items-center gap-2 mb-3">
                <Shield size={13} className="text-critical" />
                <span className="text-sm font-semibold text-text-primary">All CVEs</span>
                {(globalCves?.cves?.length || 0) > 0 && (
                  <span className="text-[10px] font-mono bg-critical/10 text-critical border border-critical/20 px-1.5 py-0.5 rounded ml-auto">
                    {globalCves.cves.length}
                  </span>
                )}
              </div>
              {globalCvesLoading ? (
                <div className="space-y-2">{[1,2,3].map(i => <SkeletonCard key={i} />)}</div>
              ) : !(globalCves?.cves?.length) ? (
                <EmptyState icon={Shield} title="No CVEs in range" subtitle="Adjust the time range above" />
              ) : (
                <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
                  {(globalCves.cves || []).map((cve, i) => (
                    <CVECard key={cve.cve_id || cve.id || i} cve={cve} isNew={false} isFlashing={false} />
                  ))}
                </div>
              )}
            </div>

            {/* All IOCs */}
            <div>
              <div className="flex items-center gap-2 mb-3">
                <AlertTriangle size={13} className="text-high" />
                <span className="text-sm font-semibold text-text-primary">All IOCs</span>
                {(globalIocs?.iocs?.length || globalIocs?.environment_matches?.length || 0) > 0 && (
                  <span className="text-[10px] font-mono bg-high/10 text-high border border-high/20 px-1.5 py-0.5 rounded ml-auto">
                    {globalIocs?.iocs?.length || globalIocs?.environment_matches?.length}
                  </span>
                )}
              </div>
              {globalIocsLoading ? (
                <div className="space-y-2">{[1,2,3].map(i => <SkeletonCard key={i} />)}</div>
              ) : !(globalIocs?.iocs?.length || globalIocs?.environment_matches?.length) ? (
                <EmptyState icon={AlertTriangle} title="No IOCs in range" subtitle="Adjust the time range above" />
              ) : (
                <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
                  {(globalIocs?.iocs || globalIocs?.environment_matches || []).map((ioc, i) => (
                    <IOCCard key={ioc.value || ioc.ioc || ioc.ioc_value || i} ioc={ioc} isNew={false} />
                  ))}
                </div>
              )}
            </div>

            {/* All Actors */}
            <div>
              <div className="flex items-center gap-2 mb-3">
                <Cpu size={13} className="text-mitre" />
                <span className="text-sm font-semibold text-text-primary">All Tracked Actors</span>
                {actorList.length > 0 && (
                  <span className="text-[10px] font-mono bg-mitre/10 text-mitre border border-mitre/20 px-1.5 py-0.5 rounded ml-auto">
                    {actorList.length}
                  </span>
                )}
              </div>
              {actorsLoading ? (
                <div className="space-y-2">{[1,2,3].map(i => <SkeletonCard key={i} />)}</div>
              ) : actorList.length === 0 ? (
                <div className="text-xs text-text-muted py-3">No actor data available</div>
              ) : (
                <div className="max-h-96 overflow-y-auto pr-1">
                  {actorList.map((actor, i) => (
                    <ActorCard key={actor.name || i} actor={actor} />
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
