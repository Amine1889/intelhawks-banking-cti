import React from 'react'

function scoreColor(score) {
  if (score >= 80) return { bar: 'bg-critical', text: 'text-critical' }
  if (score >= 60) return { bar: 'bg-high', text: 'text-high' }
  if (score >= 40) return { bar: 'bg-medium', text: 'text-medium' }
  return { bar: 'bg-low', text: 'text-low' }
}

export default function ThreatScoreBar({ score, showLabel = true, height = 'h-1.5', className = '' }) {
  const pct = Math.min(100, Math.max(0, score || 0))
  const { bar, text } = scoreColor(pct)

  return (
    <div className={`flex items-center gap-2 ${className}`}>
      <div className={`flex-1 bg-border rounded-full overflow-hidden ${height}`}>
        <div
          className={`${height} ${bar} rounded-full transition-all duration-500`}
          style={{ width: `${pct}%` }}
        />
      </div>
      {showLabel && (
        <span className={`text-xs font-mono font-bold ${text} w-6 text-right`}>
          {Math.round(pct)}
        </span>
      )}
    </div>
  )
}
