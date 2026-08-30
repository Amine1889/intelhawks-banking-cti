import React, { useState, useEffect } from 'react'
import Sidebar from './Sidebar'
import Topbar from './Topbar'

export default function Layout({ children, wsConnected, wsEvents }) {
  const [lastUpdated, setLastUpdated] = useState(new Date())

  useEffect(() => {
    const timer = setInterval(() => setLastUpdated(new Date()), 1000)
    return () => clearInterval(timer)
  }, [])

  return (
    <div className="h-screen flex flex-col bg-bg overflow-hidden">
      <Topbar wsConnected={wsConnected} lastUpdated={lastUpdated} />
      <div className="flex flex-1 overflow-hidden">
        <Sidebar />
        <main className="flex-1 overflow-y-auto grid-bg">
          {children}
        </main>
      </div>
    </div>
  )
}
