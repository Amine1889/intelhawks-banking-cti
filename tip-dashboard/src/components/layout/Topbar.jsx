import React, { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Search, Shield, Wifi, WifiOff, Clock } from 'lucide-react'
import { format } from 'date-fns'
import LiveIndicator from '../shared/LiveIndicator'

export default function Topbar({ wsConnected, lastUpdated }) {
  const [query, setQuery] = useState('')
  const navigate = useNavigate()

  const handleSearch = (e) => {
    e.preventDefault()
    if (query.trim()) {
      // Route search: IP-like → IOC, otherwise → incidents
      const isIP = /^\d{1,3}(\.\d{1,3}){3}/.test(query.trim())
      if (isIP) {
        navigate(`/ioc-enrichment?q=${encodeURIComponent(query.trim())}`)
      } else {
        navigate(`/incidents?q=${encodeURIComponent(query.trim())}`)
      }
    }
  }

  return (
    <header className="h-14 bg-surface border-b border-border flex items-center px-4 gap-4 flex-shrink-0">
      {/* Brand */}
      <div className="flex items-center gap-2 w-56 flex-shrink-0">
        <Shield size={18} className="text-info" />
        <span className="text-sm font-semibold text-text-primary tracking-wide">
          Threat Intelligence Platform
        </span>
      </div>

      {/* Search */}
      <form onSubmit={handleSearch} className="flex-1 max-w-xl">
        <div className="relative">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-text-muted" />
          <input
            type="text"
            value={query}
            onChange={e => setQuery(e.target.value)}
            placeholder="Search incidents, IOCs, IPs, hashes..."
            className="w-full bg-bg border border-border rounded-md pl-8 pr-4 py-1.5 text-sm text-text-primary placeholder-text-muted focus:outline-none focus:border-info/50 focus:ring-1 focus:ring-info/20 font-mono"
          />
        </div>
      </form>

      <div className="flex items-center gap-4 ml-auto">
        {/* Last updated */}
        <div className="flex items-center gap-1.5 text-xs text-text-muted">
          <Clock size={12} />
          <span className="font-mono">
            {lastUpdated ? format(lastUpdated, 'HH:mm:ss') : '--:--:--'}
          </span>
        </div>

        {/* SSE connection status */}
        <div className={`flex items-center gap-1.5 text-xs ${wsConnected ? 'text-low' : 'text-critical'}`}>
          {wsConnected ? <Wifi size={13} /> : <WifiOff size={13} />}
          <span className="font-mono text-[11px]">
            {wsConnected ? 'LIVE' : 'RECONNECTING...'}
          </span>
        </div>

        {/* Live indicator */}
        <LiveIndicator />
      </div>
    </header>
  )
}
