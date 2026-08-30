import client from './client'

// ===================================================================
// DASHBOARD
// ===================================================================
export const getDashboardStats = () =>
  client.get('/api/v1/dashboard/stats').then(r => r.data)

export const getEventsPerHour = () =>
  client.get('/api/v1/dashboard/events-per-hour').then(r => r.data)

export const getRecentIncidents = (limit = 5) =>
  client.get(`/api/v1/incidents?limit=${limit}&sort=desc`).then(r => r.data)

// ===================================================================
// INCIDENTS
// ===================================================================
export const getIncidents = (params = {}) =>
  client.get('/api/v1/incidents', { params }).then(r => r.data)

export const getIncident = (id) =>
  client.get(`/api/v1/incidents/${id}`).then(r => r.data)

export const getIncidentTimeline = (id) =>
  client.get(`/api/v1/incidents/${id}/timeline`).then(r => r.data)

export const getIncidentRecommendation = (id) =>
  client.get(`/api/v1/incidents/${id}/recommend`).then(r => r.data)

// ===================================================================
// IOC (Indicators of Compromise)
// ===================================================================
export const enrichIOC = (value, ioc_type = 'ip') =>
  client.get('/api/v1/ioc/enrich', { params: { ip: value, ioc: value, ioc_type } }).then(r => r.data)

export const getRecentIOCLookups = () =>
  client.get('/api/v1/ioc/recent').then(r => r.data)

// ===================================================================
// THREAT LANDSCAPE
// ===================================================================
export const getThreatLandscape = (params = {}) =>
  client.get('/api/v1/landscape', { params }).then(r => r.data)

export const getLandscapePanel = () =>
  client.get('/api/v1/landscape/panel').then(r => r.data)

export const getLandscapeCVEs = (params = {}) =>
  client.get('/api/v1/landscape/cves', { params }).then(r => r.data)

export const getLandscapeIOCs = (params = {}) =>
  client.get('/api/v1/landscape/iocs', { params }).then(r => r.data)

export const getLandscapeActors = (params = {}) =>
  client.get('/api/v1/landscape/actors', { params }).then(r => r.data)

export const getLandscapeTechniques = (params = {}) =>
  client.get('/api/v1/landscape/techniques', { params }).then(r => r.data)

// ===================================================================
// CAMPAIGNS
// ===================================================================
export const getCampaigns = (params = {}) =>
  client.get('/api/v1/campaigns', { params }).then(r => r.data)

export const getCampaign = (id) =>
  client.get(`/api/v1/campaigns/${id}`).then(r => r.data)

// ===================================================================
// FEEDS & ML
// ===================================================================
export const getFeedStatus = () =>
  client.get('/api/v1/feeds/status').then(r => r.data)

export const getMLStatus = () =>
  client.get('/api/v1/ml/status').then(r => r.data)

export const retrainModel = (model) =>
  client.post(`/api/v1/ml/train/${model}`).then(r => r.data)


// ===================================================================
// KPI
// ===================================================================
export const getKPI = () =>
  client.get('/api/v1/kpi').then(r => r.data)

// ===================================================================
// Bonus : SSE Status (utile pour debugger la connexion temps réel)
// ===================================================================
export const getSSEStatus = () =>
  client.get('/api/v1/events/status').then(r => r.data)

// ===================================================================
// CTI Intelligence
// ===================================================================
export const getCTIStats = () =>
  client.get('/api/v1/cti/stats').then(r => r.data)

export const getCTIVulnerabilities = (params = {}) =>
  client.get('/api/v1/cti/vulnerabilities', { params }).then(r => r.data)

export const getCTIVulnerability = (cveId) =>
  client.get(`/api/v1/cti/vulnerabilities/${cveId}`).then(r => r.data)

export const acknowledgeCTIVuln = (cveId, body) =>
  client.post(`/api/v1/cti/vulnerabilities/${cveId}/acknowledge`, body).then(r => r.data)

export const enrichCTIVuln = (cveId) =>
  client.post(`/api/v1/cti/vulnerabilities/${cveId}/enrich`).then(r => r.data)

export const getCTIAlerts = () =>
  client.get('/api/v1/cti/alerts').then(r => r.data)

export const getCTINews = () =>
  client.get('/api/v1/cti/news').then(r => r.data)

export const triggerCTIPull = () =>
  client.post('/api/v1/cti/trigger-pull').then(r => r.data)

export const getCTIAssets = () =>
  client.get('/api/v1/cti/assets').then(r => r.data)

export const triggerAssetRescan = () =>
  client.post('/api/v1/cti/assets/rescan').then(r => r.data)

export const getCTIMLStatus = () =>
  client.get('/api/v1/cti/ml/status').then(r => r.data)

export const retrainCTIML = () =>
  client.post('/api/v1/cti/ml/retrain').then(r => r.data)

// Infrastructure YAML
export const getInfrastructureYaml = () =>
  client.get('/api/v1/cti/infrastructure/yaml').then(r => r.data)

export const saveInfrastructureYaml = (raw_yaml) =>
  client.put('/api/v1/cti/infrastructure/yaml', { raw_yaml }).then(r => r.data)

export const addInfrastructureAsset = (asset) =>
  client.post('/api/v1/cti/infrastructure/assets', asset).then(r => r.data)

export const deleteInfrastructureAsset = (assetId) =>
  client.delete(`/api/v1/cti/infrastructure/assets/${assetId}`).then(r => r.data)