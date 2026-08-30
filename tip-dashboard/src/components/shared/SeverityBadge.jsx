import React from 'react'

const SEVERITY_CONFIG = {
  CRITICAL: { bg: 'bg-critical/15', text: 'text-critical', border: 'border-critical/30', dot: 'bg-critical' },
  HIGH:     { bg: 'bg-high/15',     text: 'text-high',     border: 'border-high/30',     dot: 'bg-high' },
  MEDIUM:   { bg: 'bg-medium/15',   text: 'text-medium',   border: 'border-medium/30',   dot: 'bg-medium' },
  LOW:      { bg: 'bg-low/15',      text: 'text-low',      border: 'border-low/30',      dot: 'bg-low' },
  INFO:     { bg: 'bg-info/15',     text: 'text-info',     border: 'border-info/30',     dot: 'bg-info' },
}

export default function SeverityBadge({ severity, size = 'sm', showDot = false }) {
  const key = severity?.toUpperCase() || 'INFO'
  const cfg = SEVERITY_CONFIG[key] || SEVERITY_CONFIG.INFO

  const sizeClass = size === 'lg'
    ? 'text-sm px-3 py-1 font-bold'
    : size === 'xs'
    ? 'text-[10px] px-1.5 py-0.5'
    : 'text-xs px-2 py-0.5 font-semibold'

  return (
    <span className={`inline-flex items-center gap-1.5 rounded border ${cfg.bg} ${cfg.text} ${cfg.border} ${sizeClass}`}>
      {showDot && <span className={`w-1.5 h-1.5 rounded-full ${cfg.dot}`} />}
      {key}
    </span>
  )
}

export function severityColor(severity) {
  const map = {
    CRITICAL: '#ef4444',
    HIGH: '#f97316',
    MEDIUM: '#eab308',
    LOW: '#22c55e',
    INFO: '#3b82f6',
  }
  return map[severity?.toUpperCase()] || map.INFO
}

export function severityBorderClass(severity) {
  const map = {
    CRITICAL: 'border-l-critical',
    HIGH: 'border-l-high',
    MEDIUM: 'border-l-medium',
    LOW: 'border-l-low',
    INFO: 'border-l-info',
  }
  return map[severity?.toUpperCase()] || 'border-l-border'
}
