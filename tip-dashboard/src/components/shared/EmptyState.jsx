import React from 'react'
import { ShieldCheck } from 'lucide-react'

export default function EmptyState({ icon: Icon = ShieldCheck, title = 'No data yet', subtitle }) {
  return (
    <div className="flex flex-col items-center justify-center py-12 text-center gap-3">
      <div className="w-12 h-12 rounded-full bg-border flex items-center justify-center">
        <Icon size={20} className="text-text-muted" />
      </div>
      <div>
        <div className="text-sm font-semibold text-text-muted">{title}</div>
        {subtitle && <div className="text-xs text-text-muted/60 mt-1">{subtitle}</div>}
      </div>
    </div>
  )
}
