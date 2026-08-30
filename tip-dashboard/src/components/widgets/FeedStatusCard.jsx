import React from 'react'
import { CheckCircle, XCircle, Clock, RefreshCw } from 'lucide-react'
import { formatDistanceToNow } from 'date-fns'

export default function FeedStatusCard({ feed }) {
  const isOnline = feed?.status === 'ok' || feed?.status === 'online'
  const lastFetch = feed?.last_fetch ? new Date(feed.last_fetch) : null

  return (
    <div className="flex items-center justify-between py-2 border-b border-border last:border-0">
      <div className="flex items-center gap-2">
        {isOnline
          ? <CheckCircle size={13} className="text-low" />
          : <XCircle size={13} className="text-critical" />
        }
        <span className="text-sm text-text-primary">{feed?.name || 'Unknown Feed'}</span>
      </div>
      <div className="flex items-center gap-3">
        <span className="text-xs text-text-muted font-mono">
          {feed?.ioc_count ? `${feed.ioc_count.toLocaleString()} IOCs` : ''}
        </span>
        {lastFetch && (
          <div className="flex items-center gap-1 text-xs text-text-muted">
            <Clock size={10} />
            <span className="font-mono">{formatDistanceToNow(lastFetch, { addSuffix: true })}</span>
          </div>
        )}
        <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded border ${
          isOnline
            ? 'text-low bg-low/10 border-low/20'
            : 'text-critical bg-critical/10 border-critical/20'
        }`}>
          {isOnline ? 'ONLINE' : 'ERROR'}
        </span>
      </div>
    </div>
  )
}
