// frontend/src/App.jsx
import React, { useState, useCallback, useEffect } from 'react'
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import Layout from './components/layout/Layout'
import Dashboard from './pages/Dashboard'
import Incidents from './pages/Incidents'
import IncidentDetail from './pages/IncidentDetail'
import IOCEnrichment from './pages/IOCEnrichment'
import Campaigns from './pages/Campaigns'
import ThreatLandscape from './pages/ThreatLandscape'
import MLStatus from './pages/MLStatus'
import FeedStatus from './pages/FeedStatus'
import KPIMetrics from './pages/KPIMetrics'
import CTIIntelligence from './pages/CTIIntelligence'
import CVEDetail from './pages/CVEDetail'
import InfrastructureSettings from './pages/InfrastructureSettings'
import { useSSE } from './hooks/useSSE'
import ToastContainer from './components/shared/ToastContainer'

export default function App() {
  const [toasts, setToasts] = useState([])
  const [wsEvents, setWsEvents] = useState([])

  const handleSSEMessage = useCallback((event) => {
    const { type, data = {} } = event

    setWsEvents(prev => [event, ...prev].slice(0, 50))

    let toast = null

    if (type === 'new_incident') {
      const sev = (data.severity || '').toUpperCase()
      toast = {
        id: Date.now(),
        type: sev === 'CRITICAL' ? 'critical' : sev === 'HIGH' ? 'high' : 'info',
        title: `New Incident — ${sev || 'INFO'}`,
        message: data.title || `Incident ${data.ref || data.id}`,
        link: `/incidents/${data.id}`,
      }
    } else if (type === 'new_cve') {
      toast = {
        id: Date.now(),
        type: 'critical',
        title: 'New CVE Detected',
        message: `${data.cve_id || data.id} — CVSS ${data.cvss || '?'}`,
        link: `/cti`,
      }
    } else if (type === 'ioc_match') {
      toast = {
        id: Date.now(),
        type: 'critical',
        title: 'IOC Match in Your Network',
        message: `Known malicious indicator seen: ${data.ioc || data.value}`,
        link: '/ioc-enrichment',
      }
    } else if (type === 'incident_updated') {
      toast = {
        id: Date.now(),
        type: 'high',
        title: 'Incident Updated',
        message: `${data.ref || data.incident_id} score changed to ${data.score}`,
        link: `/incidents/${data.id || data.incident_id}`,
      }
    }

    if (toast) {
      setToasts(prev => [toast, ...prev].slice(0, 5))
      setTimeout(() => {
        setToasts(prev => prev.filter(t => t.id !== toast.id))
      }, 5000)
    }
  }, [])

  const wsConnected = useSSE(handleSSEMessage)

  useEffect(() => {
    console.log('SSE Status:', wsConnected ? 'CONNECTED' : 'DISCONNECTED')
  }, [wsConnected])

  const dismissToast = useCallback((id) => {
    setToasts(prev => prev.filter(t => t.id !== id))
  }, [])

  return (
    <BrowserRouter>
      <Layout wsConnected={wsConnected} wsEvents={wsEvents}>
        <Routes>
          {/* Default: redirect to CTI Intelligence as primary page */}
          <Route path="/" element={<Navigate to="/cti" replace />} />
          {/* CTI Intelligence — primary page */}
          <Route path="/cti" element={<CTIIntelligence />} />
          <Route path="/cti/:cveId" element={<CVEDetail />} />
          {/* SOC Operations (formerly Overview) */}
          <Route path="/dashboard" element={<Dashboard wsEvents={wsEvents} />} />
          <Route path="/incidents" element={<Incidents />} />
          <Route path="/incidents/:id" element={<IncidentDetail />} />
          <Route path="/ioc-enrichment" element={<IOCEnrichment />} />
          <Route path="/campaigns" element={<Campaigns />} />
          <Route path="/threat-landscape" element={<ThreatLandscape wsEvents={wsEvents} />} />
          <Route path="/ml-status" element={<MLStatus />} />
          <Route path="/feed-status" element={<FeedStatus />} />
          <Route path="/kpi" element={<KPIMetrics />} />
          <Route path="/settings/infrastructure" element={<InfrastructureSettings />} />
        </Routes>
      </Layout>
      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
    </BrowserRouter>
  )
}
