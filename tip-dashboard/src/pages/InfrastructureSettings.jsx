// Infrastructure Settings Page
// Route: /settings/infrastructure
// Manage config/infrastructure.yaml from the UI

import React, { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  Server, Plus, Trash2, Edit2, Save, RefreshCw,
  Download, Upload, ChevronDown, ChevronUp, Wifi, WifiOff, Shield
} from 'lucide-react'
import {
  getInfrastructureYaml, saveInfrastructureYaml,
  addInfrastructureAsset, deleteInfrastructureAsset,
  getCTIAssets, triggerAssetRescan
} from '../api/endpoints'

const CRITICALITY_COLORS = {
  CRITICAL: 'bg-red-500/20 text-red-400 border-red-500/30',
  HIGH:     'bg-orange-500/20 text-orange-400 border-orange-500/30',
  MEDIUM:   'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
  LOW:      'bg-green-500/20 text-green-400 border-green-500/30',
}

const EMPTY_ASSET = {
  id: '', hostname: '', ip: '', type: 'server',
  criticality: 'MEDIUM', os: '', services: [], tags: []
}

function AssetCard({ asset, onDelete, onEdit }) {
  const [expanded, setExpanded] = useState(false)
  const crit = asset.criticality || 'MEDIUM'
  const critClass = CRITICALITY_COLORS[crit.toUpperCase()] || CRITICALITY_COLORS.MEDIUM

  return (
    <div className={`bg-surface border rounded-lg transition-colors ${
      crit === 'CRITICAL' ? 'border-red-500/30' :
      crit === 'HIGH'     ? 'border-orange-500/30' : 'border-border'
    }`}>
      {/* Header */}
      <div className="flex items-center gap-3 p-4">
        <Server size={16} className="text-text-muted flex-shrink-0" />
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-mono text-sm font-semibold text-text-primary">{asset.hostname || asset.id}</span>
            <span className="text-xs text-text-muted font-mono">{asset.ip}</span>
            <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded border ${critClass}`}>
              {crit.toUpperCase()}
            </span>
            <span className="text-[10px] text-text-muted bg-white/5 px-1.5 py-0.5 rounded">{asset.type}</span>
            {asset.wazuh_synced ? (
              <span className="text-[10px] text-green-400 flex items-center gap-0.5">
                <Wifi size={9} /> Wazuh
              </span>
            ) : (
              <span className="text-[10px] text-text-muted flex items-center gap-0.5">
                <WifiOff size={9} /> YAML only
              </span>
            )}
          </div>
          <p className="text-xs text-text-muted mt-0.5">{asset.os || 'OS unknown'}</p>
        </div>
        <div className="flex items-center gap-1">
          <button onClick={() => onEdit(asset)}
            className="p-1.5 hover:bg-white/5 rounded text-text-muted hover:text-text-primary transition-colors">
            <Edit2 size={13} />
          </button>
          <button onClick={() => onDelete(asset.id || asset.hostname)}
            className="p-1.5 hover:bg-red-500/10 rounded text-text-muted hover:text-red-400 transition-colors">
            <Trash2 size={13} />
          </button>
          <button onClick={() => setExpanded(e => !e)}
            className="p-1.5 hover:bg-white/5 rounded text-text-muted transition-colors">
            {expanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
          </button>
        </div>
      </div>

      {/* Expanded details */}
      {expanded && (
        <div className="border-t border-border px-4 pb-4 pt-3 grid grid-cols-2 gap-3 text-xs">
          {(asset.services || asset.yaml_services || []).length > 0 && (
            <div>
              <p className="text-text-muted font-semibold mb-1">Services</p>
              {(asset.services || asset.yaml_services || []).map((s, i) => (
                <div key={i} className="flex items-center gap-2 py-0.5">
                  <span className="text-text-primary font-mono">{s.name || s.service}</span>
                  {(s.version) && <span className="text-text-muted">v{s.version}</span>}
                </div>
              ))}
            </div>
          )}
          {(asset.tags || []).length > 0 && (
            <div>
              <p className="text-text-muted font-semibold mb-1">Tags</p>
              <div className="flex flex-wrap gap-1">
                {asset.tags.map((t, i) => (
                  <span key={i} className="bg-info/10 text-info border border-info/20 px-1.5 py-0.5 rounded text-[10px]">
                    {t}
                  </span>
                ))}
              </div>
            </div>
          )}
          {asset.last_deep_scan && (
            <div className="col-span-2">
              <span className="text-text-muted">Last deep scan: </span>
              <span className="text-text-primary">{new Date(asset.last_deep_scan).toLocaleString()}</span>
            </div>
          )}
          {asset.packages?.length > 0 && (
            <div className="col-span-2">
              <span className="text-text-muted">{asset.packages.length} packages installed (from Wazuh)</span>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

function AssetForm({ asset, onSave, onCancel }) {
  const [form, setForm] = useState({ ...EMPTY_ASSET, ...asset })
  const [serviceInput, setServiceInput] = useState('')
  const [tagInput, setTagInput] = useState('')

  const set = (k, v) => setForm(f => ({ ...f, [k]: v }))

  const addService = () => {
    if (!serviceInput.trim()) return
    const [name, version] = serviceInput.split('@')
    setForm(f => ({ ...f, services: [...f.services, { name: name.trim(), version: (version || '').trim() }] }))
    setServiceInput('')
  }

  const removeService = (i) => setForm(f => ({ ...f, services: f.services.filter((_, idx) => idx !== i) }))

  const addTag = () => {
    if (!tagInput.trim()) return
    setForm(f => ({ ...f, tags: [...f.tags, tagInput.trim()] }))
    setTagInput('')
  }

  const removeTag = (i) => setForm(f => ({ ...f, tags: f.tags.filter((_, idx) => idx !== i) }))

  return (
    <div className="bg-surface border border-info/30 rounded-lg p-5 space-y-4">
      <p className="text-sm font-semibold text-text-primary">
        {asset.id ? `Edit: ${asset.hostname || asset.id}` : 'Add New Asset'}
      </p>

      <div className="grid grid-cols-2 gap-3">
        {[
          { label: 'ID', key: 'id',       placeholder: 'web-server-01' },
          { label: 'Hostname', key: 'hostname', placeholder: 'web-server-01' },
          { label: 'IP',       key: 'ip',       placeholder: '10.0.1.10' },
          { label: 'OS',       key: 'os',       placeholder: 'Ubuntu 22.04' },
        ].map(({ label, key, placeholder }) => (
          <div key={key}>
            <label className="text-xs text-text-muted mb-1 block">{label}</label>
            <input
              value={form[key] || ''}
              onChange={e => set(key, e.target.value)}
              placeholder={placeholder}
              className="w-full bg-transparent border border-border rounded px-2 py-1.5 text-sm text-text-primary focus:outline-none focus:border-info/50"
            />
          </div>
        ))}

        <div>
          <label className="text-xs text-text-muted mb-1 block">Type</label>
          <select value={form.type} onChange={e => set('type', e.target.value)}
            className="w-full bg-surface border border-border rounded px-2 py-1.5 text-sm text-text-primary focus:outline-none focus:border-info/50">
            {['server', 'workstation', 'firewall', 'dc', 'switch', 'router'].map(t => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
        </div>

        <div>
          <label className="text-xs text-text-muted mb-1 block">Criticality</label>
          <select value={form.criticality} onChange={e => set('criticality', e.target.value)}
            className="w-full bg-surface border border-border rounded px-2 py-1.5 text-sm text-text-primary focus:outline-none focus:border-info/50">
            {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(c => (
              <option key={c} value={c}>{c}</option>
            ))}
          </select>
        </div>
      </div>

      {/* Services */}
      <div>
        <label className="text-xs text-text-muted mb-1 block">Services (name@version, e.g. nginx@1.24.0)</label>
        <div className="flex gap-2">
          <input value={serviceInput} onChange={e => setServiceInput(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && addService()}
            placeholder="nginx@1.24.0"
            className="flex-1 bg-transparent border border-border rounded px-2 py-1 text-sm text-text-primary focus:outline-none focus:border-info/50" />
          <button onClick={addService} className="px-3 py-1 bg-info/10 text-info border border-info/30 rounded text-xs">Add</button>
        </div>
        <div className="flex flex-wrap gap-1 mt-2">
          {form.services.map((s, i) => (
            <span key={i} className="text-[11px] bg-white/5 border border-border text-text-muted px-2 py-0.5 rounded flex items-center gap-1">
              {s.name}{s.version ? `@${s.version}` : ''}
              <button onClick={() => removeService(i)} className="hover:text-red-400 ml-0.5">×</button>
            </span>
          ))}
        </div>
      </div>

      {/* Tags */}
      <div>
        <label className="text-xs text-text-muted mb-1 block">Tags</label>
        <div className="flex gap-2">
          <input value={tagInput} onChange={e => setTagInput(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && addTag()}
            placeholder="internet-facing"
            className="flex-1 bg-transparent border border-border rounded px-2 py-1 text-sm text-text-primary focus:outline-none focus:border-info/50" />
          <button onClick={addTag} className="px-3 py-1 bg-info/10 text-info border border-info/30 rounded text-xs">Add</button>
        </div>
        <div className="flex flex-wrap gap-1 mt-2">
          {form.tags.map((t, i) => (
            <span key={i} className="text-[11px] bg-info/10 text-info border border-info/20 px-2 py-0.5 rounded flex items-center gap-1">
              {t}
              <button onClick={() => removeTag(i)} className="hover:text-red-400 ml-0.5">×</button>
            </span>
          ))}
        </div>
      </div>

      <div className="flex gap-2 pt-2">
        <button onClick={() => onSave(form)}
          className="flex-1 flex items-center justify-center gap-2 py-2 bg-info/10 text-info border border-info/30 rounded text-sm hover:bg-info/20 transition-colors">
          <Save size={14} /> Save Asset
        </button>
        <button onClick={onCancel}
          className="px-4 py-2 border border-border rounded text-sm text-text-muted hover:bg-white/5 transition-colors">
          Cancel
        </button>
      </div>
    </div>
  )
}

export default function InfrastructureSettings() {
  const qc = useQueryClient()
  const [editingAsset, setEditingAsset] = useState(null)
  const [showAddForm, setShowAddForm] = useState(false)
  const [activeView, setActiveView] = useState('assets') // 'assets' | 'yaml'
  const [yamlText, setYamlText] = useState('')
  const [saveMsg, setSaveMsg] = useState('')

  const { data: infraData, isLoading: infraLoading } = useQuery({
    queryKey: ['infra-yaml'],
    queryFn:  getInfrastructureYaml,
    onSuccess: (d) => { if (d.raw_yaml) setYamlText(d.raw_yaml) }
  })

  const { data: mergedData, isLoading: assetsLoading, refetch: refetchAssets } = useQuery({
    queryKey: ['cti-assets-merged'],
    queryFn:  getCTIAssets,
    refetchInterval: 60_000,
  })

  const saveYamlMutation = useMutation({
    mutationFn: (raw_yaml) => saveInfrastructureYaml(raw_yaml),
    onSuccess: () => {
      setSaveMsg('Saved successfully')
      qc.invalidateQueries(['infra-yaml'])
      qc.invalidateQueries(['cti-assets-merged'])
      setTimeout(() => setSaveMsg(''), 3000)
    },
  })

  const addAssetMutation = useMutation({
    mutationFn: (asset) => addInfrastructureAsset(asset),
    onSuccess: () => {
      qc.invalidateQueries(['infra-yaml'])
      qc.invalidateQueries(['cti-assets-merged'])
      setShowAddForm(false)
      setEditingAsset(null)
    },
  })

  const deleteAssetMutation = useMutation({
    mutationFn: (id) => deleteInfrastructureAsset(id),
    onSuccess: () => {
      qc.invalidateQueries(['infra-yaml'])
      qc.invalidateQueries(['cti-assets-merged'])
    },
  })

  const handleTriggerRescan = async () => {
    try {
      await triggerAssetRescan()
      setTimeout(() => refetchAssets(), 2000)
    } catch (e) { console.error(e) }
  }

  const allAssets  = mergedData?.assets || infraData?.assets || []
  const wazuhCount = allAssets.filter(a => a.wazuh_synced).length
  const yamlCount  = allAssets.filter(a => a.manual_entry).length

  return (
    <div className="p-6 space-y-5 max-w-5xl">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-text-primary flex items-center gap-2">
            <Server size={20} className="text-info" /> Infrastructure Settings
          </h1>
          <p className="text-sm text-text-muted mt-0.5">
            {allAssets.length} total assets — {wazuhCount} Wazuh-synced, {yamlCount} manually defined
          </p>
        </div>
        <div className="flex gap-2">
          <button onClick={handleTriggerRescan}
            className="flex items-center gap-2 text-xs px-3 py-1.5 bg-surface border border-border rounded hover:bg-white/5 text-text-muted transition-colors">
            <RefreshCw size={13} /> Wazuh Rescan
          </button>
          <button onClick={() => setShowAddForm(true)}
            className="flex items-center gap-2 text-xs px-3 py-1.5 bg-info/10 text-info border border-info/30 rounded hover:bg-info/20 transition-colors">
            <Plus size={13} /> Add Asset
          </button>
        </div>
      </div>

      {/* View toggle */}
      <div className="flex gap-1 bg-surface border border-border rounded-lg p-1 w-fit">
        {[
          { key: 'assets', label: 'Asset List' },
          { key: 'yaml',   label: 'YAML Editor' },
        ].map(({ key, label }) => (
          <button key={key} onClick={() => setActiveView(key)}
            className={`text-xs px-4 py-1.5 rounded transition-colors ${
              activeView === key ? 'bg-info/10 text-info border border-info/20' : 'text-text-muted hover:text-text-primary'
            }`}>
            {label}
          </button>
        ))}
      </div>

      {/* Add/Edit form */}
      {(showAddForm || editingAsset) && (
        <AssetForm
          asset={editingAsset || EMPTY_ASSET}
          onSave={(a) => addAssetMutation.mutate(a)}
          onCancel={() => { setShowAddForm(false); setEditingAsset(null) }}
        />
      )}

      {activeView === 'assets' && (
        <div className="space-y-2">
          {(infraLoading || assetsLoading) ? (
            [...Array(4)].map((_, i) => (
              <div key={i} className="h-16 bg-surface border border-border rounded-lg animate-pulse" />
            ))
          ) : allAssets.length === 0 ? (
            <div className="text-center py-12 text-text-muted">
              <Server size={40} className="mx-auto mb-3 opacity-20" />
              <p>No assets defined yet</p>
              <p className="text-xs mt-1">Add assets manually or sync from Wazuh</p>
            </div>
          ) : (
            allAssets.map((asset, i) => (
              <AssetCard key={i} asset={asset}
                onEdit={(a) => { setEditingAsset(a); setShowAddForm(false) }}
                onDelete={(id) => {
                  if (window.confirm(`Delete asset ${id}?`)) {
                    deleteAssetMutation.mutate(id)
                  }
                }}
              />
            ))
          )}
        </div>
      )}

      {activeView === 'yaml' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <p className="text-xs text-text-muted">
              Edit <code className="text-info">config/infrastructure.yaml</code> directly.
              All changes are reflected immediately in the scoring engine.
            </p>
            {saveMsg && (
              <span className="text-xs text-green-400">{saveMsg}</span>
            )}
          </div>
          <textarea
            value={yamlText || infraData?.raw_yaml || ''}
            onChange={e => setYamlText(e.target.value)}
            className="w-full h-96 bg-surface border border-border rounded-lg p-4 font-mono text-xs text-text-primary focus:outline-none focus:border-info/50 resize-none"
            placeholder="# YAML content loading..."
            spellCheck={false}
          />
          <div className="flex gap-2">
            <button onClick={() => saveYamlMutation.mutate(yamlText)}
              disabled={saveYamlMutation.isLoading}
              className="flex items-center gap-2 px-4 py-2 bg-info/10 text-info border border-info/30 rounded text-sm hover:bg-info/20 transition-colors disabled:opacity-50">
              <Save size={14} />
              {saveYamlMutation.isLoading ? 'Saving…' : 'Save YAML'}
            </button>
            <a href={`data:text/yaml;charset=utf-8,${encodeURIComponent(yamlText || '')}`}
               download="infrastructure.yaml"
               className="flex items-center gap-2 px-4 py-2 border border-border rounded text-sm text-text-muted hover:bg-white/5 transition-colors">
              <Download size={14} /> Export
            </a>
          </div>
        </div>
      )}
    </div>
  )
}
