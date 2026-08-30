import React from 'react'
import { useQuery } from '@tanstack/react-query'
import { formatDistanceToNow, format } from 'date-fns'
import { Radio, CheckCircle, XCircle, Clock, RefreshCw } from 'lucide-react'
import { getFeedStatus } from '../api/endpoints'
import ErrorState from '../components/shared/ErrorState'
import EmptyState from '../components/shared/EmptyState'
import { SkeletonCard } from '../components/shared/LoadingSkeleton'

function FeedRow({ feed }) {
  const isOnline = feed.status === 'ok' || feed.status === 'online' || feed.status === 'active'
  const lastFetch = feed.last_fetch ? new Date(feed.last_fetch) : null

  return (
    <div className="flex items-center justify-between px-4 py-3 border-b border-border last:border-0 hover:bg-white/2 transition-colors">
      <div className="flex items-center gap-3">
        <div className={`w-2 h-2 rounded-full ${isOnline ? 'bg-low animate-pulse' : 'bg-critical'}`} />
        <div>
          <div className="text-sm font-medium text-text-primary">{feed.name}</div>
          {feed.url && <div className="text-[10px] font-mono text-text-muted">{feed.url}</div>}
        </div>
      </div>
      <div className="flex items-center gap-6 text-xs">
        <div className="text-text-muted font-mono text-right">
          <div className="text-text-primary font-semibold">{feed.ioc_count?.toLocaleString() || '—'}</div>
          <div className="text-[10px]">IOCs</div>
        </div>
        <div className="text-text-muted font-mono text-right">
          <div>{lastFetch ? formatDistanceToNow(lastFetch, { addSuffix: true }) : '—'}</div>
          <div className="text-[10px]">last fetch</div>
        </div>
        <span className={`text-[10px] font-bold px-2 py-1 rounded border ${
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

export default function FeedStatus() {
  const { data, isLoading, error, refetch, isFetching } = useQuery({
    queryKey: ['feed-status'],
    queryFn: getFeedStatus,
    refetchInterval: 60_000,
  })

  const feeds = data?.feeds || data || []
  const online = feeds.filter(f => f.status === 'ok' || f.status === 'online' || f.status === 'active').length

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-lg font-bold text-text-primary">Feed Status</h1>
          <p className="text-xs text-text-muted mt-0.5">Intelligence feed health and ingestion status</p>
        </div>
        <button
          onClick={() => refetch()}
          className={`flex items-center gap-2 text-xs text-info border border-info/30 px-3 py-1.5 rounded hover:bg-info/10 transition-colors ${isFetching ? 'opacity-50' : ''}`}
        >
          <RefreshCw size={12} className={isFetching ? 'animate-spin' : ''} />
          Refresh
        </button>
      </div>

      {feeds.length > 0 && (
        <div className="grid grid-cols-3 gap-4">
          <div className="card p-3">
            <div className="text-xs text-text-muted uppercase tracking-wider">Online Feeds</div>
            <div className="text-2xl font-bold font-mono text-low mt-1">{online}/{feeds.length}</div>
          </div>
          <div className="card p-3">
            <div className="text-xs text-text-muted uppercase tracking-wider">Total IOCs</div>
            <div className="text-2xl font-bold font-mono text-info mt-1">
              {feeds.reduce((s, f) => s + (f.ioc_count || 0), 0).toLocaleString()}
            </div>
          </div>
          <div className="card p-3">
            <div className="text-xs text-text-muted uppercase tracking-wider">Failing Feeds</div>
            <div className={`text-2xl font-bold font-mono mt-1 ${feeds.length - online > 0 ? 'text-critical' : 'text-low'}`}>
              {feeds.length - online}
            </div>
          </div>
        </div>
      )}

      <div className="card">
        {isLoading ? (
          <div className="p-4 space-y-2">
            {[1,2,3,4].map(i => <SkeletonCard key={i} />)}
          </div>
        ) : error ? (
          <ErrorState onRetry={refetch} />
        ) : feeds.length === 0 ? (
          <EmptyState icon={Radio} title="No feeds configured" subtitle="Configure intelligence feeds in the TIP backend" />
        ) : (
          feeds.map((feed, i) => <FeedRow key={feed.name || i} feed={feed} />)
        )}
      </div>
    </div>
  )
}
