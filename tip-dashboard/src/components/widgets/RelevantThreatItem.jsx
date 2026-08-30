import React, { useEffect, useState } from 'react'
import { Shield, AlertTriangle, Cpu, Globe2, ArrowRight } from 'lucide-react'
import { formatDistanceToNow } from 'date-fns'
import SeverityBadge from '../shared/SeverityBadge'
import MitreBadge from '../shared/MitreBadge'

const TYPE_ICONS = {
  CVE: { Icon: Shield, color: 'text-critical', bg: 'bg-critical/10' },
  IOC_MATCH: { Icon: AlertTriangle, color: 'text-critical', bg: 'bg-critical/10' },
  TECHNIQUE: { Icon: Cpu, color: 'text-mitre', bg: 'bg-mitre/10' },
  CAMPAIGN: { Icon: Globe2, color: 'text-high', bg: 'bg-high/10' },
}

export default function RelevantThreatItem({ item, isNew = false }) {
  const [flash, setFlash] = useState(isNew)

  useEffect(() => {
    if (isNew) {
      setFlash(true)
      const t = setTimeout(() => setFlash(false), 2000)
      return () => clearTimeout(t)
    }
  }, [isNew])

  const { Icon, color, bg } = TYPE_ICONS[item.type] || TYPE_ICONS.CVE
  const ts = item.timestamp ? new Date(item.timestamp) : null

  return (
    <div className={`
      flex gap-3 p-3 rounded-lg border border-border bg-surface/50
      hover:border-border/80 hover:bg-surface transition-all
      ${flash ? 'text-flash-new' : ''}
      ${item.type === 'IOC_MATCH' ? 'border-l-2 border-l-critical' : ''}
    `}>
      {/* Icon */}
      <div className={`w-8 h-8 rounded-md flex items-center justify-center flex-shrink-0 ${bg}`}>
        <Icon
          size={15}
          className={`${color} ${item.type === 'IOC_MATCH' ? 'animate-pulse' : ''}`}
        />
      </div>

      {/* Content */}
      <div className="flex-1 min-w-0">
        <div className="flex items-start justify-between gap-2 mb-1">
          <div className="flex items-center gap-2 flex-wrap">
            <SeverityBadge severity={item.priority || item.severity} size="xs" />
            {isNew && (
              <span className="text-[9px] font-bold px-1.5 py-0.5 bg-info/20 text-info border border-info/30 rounded animate-pulse">
                NEW
              </span>
            )}
          </div>
        </div>

        <div className="text-sm font-semibold text-text-primary truncate">{item.title}</div>
        <div className="text-xs text-text-muted mt-0.5 line-clamp-2">{item.detail}</div>

        {/* CVE extras */}
        {item.type === 'CVE' && (
          <div className="flex items-center gap-2 mt-1.5 flex-wrap">
            {item.cvss_score && (
              <span className="text-[10px] font-mono font-bold text-critical bg-critical/10 border border-critical/20 px-1.5 py-0.5 rounded">
                CVSS {item.cvss_score}
              </span>
            )}
            {item.is_kev && (
              <span className="text-[10px] font-bold text-high bg-high/10 border border-high/30 px-1.5 py-0.5 rounded animate-pulse">
                CISA KEV
              </span>
            )}
            {item.affected_asset_count > 0 && (
              <span className="text-[10px] font-bold text-critical bg-critical/10 border border-critical/20 px-1.5 py-0.5 rounded">
                {item.affected_asset_count} vulnerable assets
              </span>
            )}
          </div>
        )}

        {/* IOC_MATCH extras */}
        {item.type === 'IOC_MATCH' && (
          <div className="flex items-center gap-2 mt-1.5 flex-wrap">
            <span className="text-[10px] font-bold text-critical bg-critical/10 border border-critical/30 px-1.5 py-0.5 rounded animate-pulse-red-dot">
              SEEN IN YOUR NETWORK
            </span>
            {item.malware_family && (
              <span className="text-[10px] text-high bg-high/10 border border-high/20 px-1.5 py-0.5 rounded">
                {item.malware_family}
              </span>
            )}
          </div>
        )}

        {/* TECHNIQUE extras */}
        {item.type === 'TECHNIQUE' && (
          <div className="flex items-center gap-2 mt-1.5 flex-wrap">
            {item.technique_id && <MitreBadge techniqueId={item.technique_id} size="xs" />}
            {item.actors?.map(a => (
              <span key={a} className="text-[10px] text-text-muted bg-border/50 px-1.5 py-0.5 rounded">{a}</span>
            ))}
          </div>
        )}

        {/* Footer */}
        <div className="flex items-center justify-between mt-2">
          <div className="flex items-center gap-2 text-[10px] text-text-muted">
            {item.source && <span className="font-mono">{item.source}</span>}
            {ts && <span>· {formatDistanceToNow(ts, { addSuffix: true })}</span>}
          </div>
          <button className="flex items-center gap-1 text-[10px] text-info hover:text-info/80 transition-colors">
            View details <ArrowRight size={10} />
          </button>
        </div>
      </div>
    </div>
  )
}
