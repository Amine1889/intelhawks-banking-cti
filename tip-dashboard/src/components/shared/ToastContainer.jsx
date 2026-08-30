import React, { useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { X, AlertTriangle, Flame, Info } from 'lucide-react'

const TOAST_ICONS = {
  critical: Flame,
  high: AlertTriangle,
  info: Info,
}

const TOAST_STYLES = {
  critical: 'border-critical bg-critical/10 shadow-critical/20',
  high: 'border-high bg-high/10 shadow-high/20',
  info: 'border-info bg-info/10 shadow-info/20',
}

const TOAST_ICON_STYLES = {
  critical: 'text-critical',
  high: 'text-high',
  info: 'text-info',
}

function Toast({ toast, onDismiss }) {
  const navigate = useNavigate()
  const Icon = TOAST_ICONS[toast.type] || Info

  useEffect(() => {
    const timer = setTimeout(() => onDismiss(toast.id), 8000)
    return () => clearTimeout(timer)
  }, [toast.id, onDismiss])

  return (
    <div
      className={`
        flex items-start gap-3 p-3 rounded-lg border shadow-lg cursor-pointer
        animate-slide-in w-80 max-w-full
        ${TOAST_STYLES[toast.type] || TOAST_STYLES.info}
      `}
      onClick={() => {
        if (toast.link) navigate(toast.link)
        onDismiss(toast.id)
      }}
    >
      <Icon size={16} className={`flex-shrink-0 mt-0.5 ${TOAST_ICON_STYLES[toast.type]}`} />
      <div className="flex-1 min-w-0">
        <div className="text-xs font-bold text-text-primary">{toast.title}</div>
        <div className="text-xs text-text-muted mt-0.5 truncate">{toast.message}</div>
      </div>
      <button
        onClick={(e) => { e.stopPropagation(); onDismiss(toast.id) }}
        className="text-text-muted hover:text-text-primary flex-shrink-0"
      >
        <X size={13} />
      </button>
    </div>
  )
}

export default function ToastContainer({ toasts, onDismiss }) {
  if (!toasts.length) return null

  return (
    <div className="fixed top-4 right-4 z-50 flex flex-col gap-2">
      {toasts.map(toast => (
        <Toast key={toast.id} toast={toast} onDismiss={onDismiss} />
      ))}
    </div>
  )
}
