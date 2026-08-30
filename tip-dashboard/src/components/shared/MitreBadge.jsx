import React from 'react'

export default function MitreBadge({ techniqueId, tactic, size = 'sm' }) {
  const sizeClass = size === 'lg'
    ? 'text-sm px-3 py-1'
    : size === 'xs'
    ? 'text-[10px] px-1.5 py-0.5'
    : 'text-xs px-2 py-0.5'

  return (
    <span
      className={`inline-flex items-center gap-1 rounded border bg-mitre/10 text-mitre border-mitre/30 font-mono font-semibold ${sizeClass}`}
      title={tactic || techniqueId}
    >
      {techniqueId}
      {tactic && <span className="text-mitre/60 font-sans font-normal">· {tactic}</span>}
    </span>
  )
}
