import React, { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { formatDistanceToNow, format } from 'date-fns'
import { Globe2, Users, Target, Activity, ChevronRight, X } from 'lucide-react'
import { getCampaigns } from '../api/endpoints'
import SeverityBadge from '../components/shared/SeverityBadge'
import MitreBadge from '../components/shared/MitreBadge'
import ThreatScoreBar from '../components/shared/ThreatScoreBar'
import ErrorState from '../components/shared/ErrorState'
import EmptyState from '../components/shared/EmptyState'
import { SkeletonCard } from '../components/shared/LoadingSkeleton'

function CampaignDetailPanel({ campaign, onClose }) {
  if (!campaign) return null
  const incidents = campaign.incidents || []
  const iocs = campaign.iocs || []
  const techniques = campaign.techniques || []
  return (
    <div className="card p-5 animate-fade-in">
      <div className="flex items-center justify-between mb-4">
        <div>
          <div className="font-bold text-text-primary">{campaign.name || campaign.campaign_name}</div>
          <div className="text-xs text-text-muted mt-0.5">{campaign.description}</div>
        </div>
        <button
          onClick={onClose}
          className="p-1.5 hover:bg-border/30 rounded transition-colors text-text-muted hover:text-text-primary"
        >
          <X size={14} />
        </button>
      </div>

      <div className="grid grid-cols-4 gap-3 mb-4">
        {[
          { label: 'Threat Score', value: Math.round(campaign.threat_score || 0), color: 'text-critical' },
          { label: 'Incidents', value: campaign.incident_count || 0, color: 'text-high' },
          { label: 'IOCs', value: iocs.length, color: 'text-info' },
          { label: 'Techniques', value: techniques.length, color: 'text-mitre' },
        ].map(({ label, value, color }) => (
          <div key={label} className="bg-bg rounded p-2 text-center">
            <div className={`font-mono text-lg font-bold ${color}`}>{value}</div>
            <div className="text-[10px] text-text-muted">{label}</div>
          </div>
        ))}
      </div>

      {techniques.length > 0 && (
        <div className="mb-4">
          <div className="text-[10px] uppercase tracking-wider text-text-muted font-semibold mb-2">MITRE Techniques</div>
          <div className="flex flex-wrap gap-1.5">
            {techniques.map(t => (
              <MitreBadge key={typeof t === 'object' ? t.id : t} techniqueId={typeof t === 'object' ? t.id : t} size="xs" />
            ))}
          </div>
        </div>
      )}

      {iocs.length > 0 && (
        <div className="mb-4">
          <div className="text-[10px] uppercase tracking-wider text-text-muted font-semibold mb-2">Source IPs / IOCs</div>
          <div className="flex flex-wrap gap-1.5">
            {iocs.map(ip => (
              <span key={ip} className="font-mono text-[10px] text-info bg-info/10 border border-info/20 px-2 py-0.5 rounded">{ip}</span>
            ))}
          </div>
        </div>
      )}

      {incidents.length > 0 && (
        <div>
          <div className="text-[10px] uppercase tracking-wider text-text-muted font-semibold mb-2">Related Incidents</div>
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-border text-[10px] text-text-muted uppercase tracking-wider">
                <th className="text-left py-1.5 font-medium">Ref</th>
                <th className="text-left py-1.5 font-medium">Severity</th>
                <th className="text-right py-1.5 font-medium">Score</th>
                <th className="text-left py-1.5 pl-3 font-medium">Source IP</th>
                <th className="text-right py-1.5 font-medium">Time</th>
              </tr>
            </thead>
            <tbody>
              {incidents.slice(0, 10).map((inc, i) => (
                <tr key={i} className="border-b border-border/50">
                  <td className="py-1.5 font-mono text-info">{inc.ref}</td>
                  <td className="py-1.5"><SeverityBadge severity={inc.severity} size="xs" /></td>
                  <td className={`py-1.5 text-right font-mono font-bold ${inc.score >= 75 ? 'text-critical' : inc.score >= 50 ? 'text-high' : 'text-low'}`}>{Math.round(inc.score)}</td>
                  <td className="py-1.5 pl-3 font-mono text-text-muted">{inc.src_ip || '—'}</td>
                  <td className="py-1.5 text-right font-mono text-text-muted">
                    {inc.time ? format(new Date(inc.time), 'MMM d HH:mm') : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

function CampaignCard({ campaign, onSelect }) {
  return (
    <div
      className="card p-4 hover:border-border/80 transition-all group cursor-pointer"
      onClick={() => onSelect(campaign)}
    >
      <div className="flex items-start justify-between gap-3 mb-3">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-high/10 border border-high/20 flex items-center justify-center flex-shrink-0">
            <Globe2 size={18} className="text-high" />
          </div>
          <div>
            <div className="font-semibold text-text-primary">{campaign.name || campaign.campaign_name}</div>
            {campaign.threat_actor && (
              <div className="text-xs text-text-muted mt-0.5">{campaign.threat_actor}</div>
            )}
          </div>
        </div>
        <SeverityBadge severity={campaign.severity} size="xs" />
      </div>

      {campaign.description && (
        <p className="text-xs text-text-muted mb-3 line-clamp-2">{campaign.description}</p>
      )}

      <div className="grid grid-cols-3 gap-3 mb-3">
        {campaign.incident_count !== undefined && (
          <div className="bg-bg rounded p-2 text-center">
            <div className="font-mono text-lg font-bold text-critical">{campaign.incident_count}</div>
            <div className="text-[10px] text-text-muted">Incidents</div>
          </div>
        )}
        {campaign.affected_assets !== undefined && (
          <div className="bg-bg rounded p-2 text-center">
            <div className="font-mono text-lg font-bold text-high">{campaign.affected_assets}</div>
            <div className="text-[10px] text-text-muted">Assets</div>
          </div>
        )}
        {campaign.ioc_count !== undefined && (
          <div className="bg-bg rounded p-2 text-center">
            <div className="font-mono text-lg font-bold text-info">{campaign.ioc_count}</div>
            <div className="text-[10px] text-text-muted">IOCs</div>
          </div>
        )}
      </div>

      {campaign.threat_score !== undefined && (
        <div className="mb-3">
          <div className="flex justify-between text-xs mb-1">
            <span className="text-text-muted">Threat Score</span>
          </div>
          <ThreatScoreBar score={campaign.threat_score} />
        </div>
      )}

      {campaign.techniques?.length > 0 && (
        <div className="flex flex-wrap gap-1 mb-3">
          {campaign.techniques.slice(0, 4).map(t => (
            <MitreBadge
              key={typeof t === 'object' ? t.id : t}
              techniqueId={typeof t === 'object' ? t.id : t}
              size="xs"
            />
          ))}
          {campaign.techniques.length > 4 && (
            <span className="text-[10px] text-text-muted">+{campaign.techniques.length - 4} more</span>
          )}
        </div>
      )}

      {campaign.targets?.length > 0 && (
        <div className="flex items-center gap-1.5 mb-3">
          <Target size={11} className="text-text-muted" />
          <div className="flex flex-wrap gap-1">
            {campaign.targets.map(t => (
              <span key={t} className="text-[10px] bg-border/50 text-text-muted px-1.5 py-0.5 rounded">{t}</span>
            ))}
          </div>
        </div>
      )}

      <div className="flex items-center justify-between text-[10px] text-text-muted pt-2 border-t border-border">
        <span>
          {campaign.first_seen
            ? `First seen ${formatDistanceToNow(new Date(campaign.first_seen), { addSuffix: true })}`
            : ''}
        </span>
        <span className="flex items-center gap-1 text-info group-hover:gap-2 transition-all" onClick={e => e.stopPropagation()}>
          View details <ChevronRight size={10} />
        </span>
      </div>
    </div>
  )
}

export default function Campaigns() {
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['campaigns'],
    queryFn: getCampaigns,
    refetchInterval: 60_000,
  })

  const campaigns = data?.campaigns || data || []
  const [selectedCampaign, setSelectedCampaign] = useState(null)

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      <div>
        <h1 className="text-lg font-bold text-text-primary">Campaigns</h1>
        <p className="text-xs text-text-muted mt-0.5">Grouped threat actor activity targeting the banking sector</p>
      </div>

      {/* Stats */}
      {campaigns.length > 0 && (
        <div className="grid grid-cols-4 gap-4">
          <div className="card p-3">
            <div className="text-xs text-text-muted uppercase tracking-wider">Active</div>
            <div className="text-2xl font-bold font-mono text-high mt-1">
              {campaigns.filter(c => c.status === 'active' || !c.status).length}
            </div>
          </div>
          <div className="card p-3">
            <div className="text-xs text-text-muted uppercase tracking-wider">Total Incidents</div>
            <div className="text-2xl font-bold font-mono text-critical mt-1">
              {campaigns.reduce((s, c) => s + (c.incident_count || 0), 0)}
            </div>
          </div>
          <div className="card p-3">
            <div className="text-xs text-text-muted uppercase tracking-wider">Total IOCs</div>
            <div className="text-2xl font-bold font-mono text-info mt-1">
              {campaigns.reduce((s, c) => s + (c.ioc_count || 0), 0)}
            </div>
          </div>
          <div className="card p-3">
            <div className="text-xs text-text-muted uppercase tracking-wider">Actors Tracked</div>
            <div className="text-2xl font-bold font-mono text-mitre mt-1">
              {new Set(campaigns.map(c => c.threat_actor).filter(Boolean)).size}
            </div>
          </div>
        </div>
      )}

      {isLoading ? (
        <div className="grid grid-cols-2 gap-4">
          {[1,2,3,4].map(i => <SkeletonCard key={i} className="h-48" />)}
        </div>
      ) : error ? (
        <ErrorState onRetry={refetch} />
      ) : campaigns.length === 0 ? (
        <EmptyState
          icon={Globe2}
          title="No campaigns tracked yet"
          subtitle="Campaigns are identified as incidents are correlated over time"
        />
      ) : (
        <>
          <div className="grid grid-cols-2 gap-4">
            {campaigns.map((c, i) => (
              <CampaignCard key={c.id || c.name || i} campaign={c} onSelect={setSelectedCampaign} />
            ))}
          </div>

          {selectedCampaign && (
            <CampaignDetailPanel
              campaign={selectedCampaign}
              onClose={() => setSelectedCampaign(null)}
            />
          )}
        </>
      )}
    </div>
  )
}
