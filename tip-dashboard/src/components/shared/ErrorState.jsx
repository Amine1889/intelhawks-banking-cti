import React from 'react'
import { WifiOff, RefreshCw } from 'lucide-react'

export default function ErrorState({ message = 'Unable to reach TIP API', onRetry }) {
  return (
    <div className="flex flex-col items-center justify-center py-12 text-center gap-3">
      <div className="w-12 h-12 rounded-full bg-critical/10 border border-critical/20 flex items-center justify-center">
        <WifiOff size={20} className="text-critical" />
      </div>
      <div>
        <div className="text-sm font-semibold text-text-primary">{message}</div>
        <div className="text-xs text-text-muted mt-1">Verify the backend is running on port 8000</div>
      </div>
      {onRetry && (
        <button
          onClick={onRetry}
          className="flex items-center gap-2 text-xs text-info border border-info/30 px-3 py-1.5 rounded hover:bg-info/10 transition-colors"
        >
          <RefreshCw size={12} />
          Retry
        </button>
      )}
    </div>
  )
}
