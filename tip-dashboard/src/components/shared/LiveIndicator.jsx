import React from 'react'

export default function LiveIndicator() {
  return (
    <div className="flex items-center gap-2 bg-low/10 border border-low/20 rounded-full px-3 py-1">
      <span className="relative flex h-2 w-2">
        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-low opacity-75" />
        <span className="relative inline-flex rounded-full h-2 w-2 bg-low animate-pulse-dot" />
      </span>
      <span className="text-xs font-mono font-semibold text-low tracking-widest">LIVE</span>
    </div>
  )
}
