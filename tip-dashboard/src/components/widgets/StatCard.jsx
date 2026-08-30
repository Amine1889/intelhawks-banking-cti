import React from 'react'

export default function StatCard({ title, value, subtitle, icon: Icon, accent, trend, loading }) {
  const accentColors = {
    critical: 'text-critical border-critical/20 bg-critical/5',
    high: 'text-high border-high/20 bg-high/5',
    medium: 'text-medium border-medium/20 bg-medium/5',
    low: 'text-low border-low/20 bg-low/5',
    info: 'text-info border-info/20 bg-info/5',
    default: 'text-text-primary border-border bg-surface',
  }

  const iconColors = {
    critical: 'text-critical bg-critical/10',
    high: 'text-high bg-high/10',
    medium: 'text-medium bg-medium/10',
    low: 'text-low bg-low/10',
    info: 'text-info bg-info/10',
    default: 'text-text-muted bg-border',
  }

  const scheme = accent || 'default'

  return (
    <div className={`rounded-lg border p-4 flex flex-col gap-3 ${accentColors[scheme]}`}>
      <div className="flex items-start justify-between">
        <div className="text-xs font-semibold uppercase tracking-wider text-text-muted">{title}</div>
        {Icon && (
          <div className={`w-8 h-8 rounded-md flex items-center justify-center ${iconColors[scheme]}`}>
            <Icon size={15} />
          </div>
        )}
      </div>

      {loading ? (
        <div className="h-8 w-20 bg-border/50 rounded animate-pulse" />
      ) : (
        <div className={`text-3xl font-bold font-mono tracking-tight ${
          scheme !== 'default' ? accentColors[scheme].split(' ')[0] : 'text-text-primary'
        }`}>
          {value ?? '—'}
        </div>
      )}

      {subtitle && (
        <div className="text-xs text-text-muted">{subtitle}</div>
      )}

      {trend && (
        <div className={`text-xs font-mono ${trend.up ? 'text-critical' : 'text-low'}`}>
          {trend.up ? '↑' : '↓'} {trend.label}
        </div>
      )}
    </div>
  )
}
