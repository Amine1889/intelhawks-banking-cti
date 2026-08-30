import React from 'react'

export function SkeletonLine({ className = '' }) {
  return (
    <div className={`bg-border/50 rounded animate-pulse ${className}`} />
  )
}

export function SkeletonCard({ className = '' }) {
  return (
    <div className={`bg-surface border border-border rounded-lg p-4 space-y-3 ${className}`}>
      <SkeletonLine className="h-4 w-3/4" />
      <SkeletonLine className="h-3 w-1/2" />
      <SkeletonLine className="h-3 w-2/3" />
    </div>
  )
}

export function SkeletonTable({ rows = 5 }) {
  return (
    <div className="space-y-2">
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="flex gap-4 px-4 py-3 border-b border-border animate-pulse">
          <SkeletonLine className="h-4 w-16" />
          <SkeletonLine className="h-4 w-24" />
          <SkeletonLine className="h-4 flex-1" />
          <SkeletonLine className="h-4 w-20" />
        </div>
      ))}
    </div>
  )
}
