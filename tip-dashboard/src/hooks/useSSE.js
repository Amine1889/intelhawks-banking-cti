import { useEffect, useRef, useState } from 'react'

const SSE_URL = 'http://localhost:8000/api/v1/events'

export function useSSE(onMessage) {
  const [connected, setConnected] = useState(false)
  const esRef = useRef(null)
  const onMessageRef = useRef(onMessage)
  const retryRef = useRef(null)

  useEffect(() => {
    onMessageRef.current = onMessage
  }, [onMessage])

  useEffect(() => {
    let cancelled = false

    const connect = () => {
      if (cancelled) return

      const es = new EventSource(SSE_URL)
      esRef.current = es

      es.onopen = () => {
        if (!cancelled) {
          setConnected(true)
          console.log('SSE connected')
        }
      }

      es.onmessage = (e) => {
        try {
          const payload = JSON.parse(e.data)
          onMessageRef.current(payload)
        } catch {
          // ignore malformed events
        }
      }

      es.onerror = () => {
        es.close()
        if (!cancelled) {
          setConnected(false)
          retryRef.current = setTimeout(connect, 3000)
        }
      }
    }

    connect()

    return () => {
      cancelled = true
      clearTimeout(retryRef.current)
      esRef.current?.close()
    }
  }, [])

  return connected
}
