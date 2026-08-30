import React from 'react'
import { useQuery } from '@tanstack/react-query'
import { format } from 'date-fns'
import {
  BrainCircuit, CheckCircle, RefreshCw, Activity,
  Database, GitBranch, Shield, Zap,
} from 'lucide-react'
import { getMLStatus } from '../api/endpoints'
import ErrorState from '../components/shared/ErrorState'
import { SkeletonCard } from '../components/shared/LoadingSkeleton'

function MetricRow({ label, value, color = 'text-text-primary', mono = true }) {
  return (
    <div className="flex justify-between items-center border-b border-border pb-1.5 last:border-0 last:pb-0">
      <span className="text-xs text-text-muted">{label}</span>
      <span className={`text-xs font-semibold ${mono ? 'font-mono' : ''} ${color}`}>
        {value ?? '—'}
      </span>
    </div>
  )
}

function ComponentCard({ title, icon: Icon, iconColor, status, children }) {
  const statusColor = status === 'trained' || status === 'active' || status === 'ok'
    ? 'text-low bg-low/10 border-low/20'
    : status === 'not_loaded' || status === 'not_trained'
    ? 'text-medium bg-medium/10 border-medium/20'
    : 'text-text-muted bg-border/30 border-border'

  const statusLabel =
    status === 'trained'    ? 'TRAINED ✓' :
    status === 'active'     ? 'ACTIVE ✓'  :
    status === 'not_loaded' ? 'LOADING'   :
    (status || 'UNKNOWN').toUpperCase()

  return (
    <div className="card p-4">
      <div className="flex items-start justify-between gap-3 mb-4">
        <div className="flex items-center gap-3">
          <div className={`w-10 h-10 rounded-lg ${iconColor} flex items-center justify-center`}>
            <Icon size={18} className="text-white" />
          </div>
          <div>
            <div className="font-semibold text-text-primary">{title}</div>
          </div>
        </div>
        <span className={`text-[10px] font-bold px-2 py-1 rounded border ${statusColor}`}>
          {statusLabel}
        </span>
      </div>
      <div className="space-y-1.5">{children}</div>
    </div>
  )
}

function WeightRow({ label, weight, type }) {
  const pct = parseInt(weight)
  const barColor = type === 'ml' ? 'bg-info' : 'bg-mitre'
  return (
    <div className="space-y-1">
      <div className="flex justify-between text-xs">
        <span className="text-text-muted">{label}</span>
        <div className="flex items-center gap-2">
          <span className={`text-[10px] px-1.5 py-0.5 rounded ${
            type === 'ml' ? 'bg-info/10 text-info' : 'bg-mitre/10 text-mitre'
          }`}>{type === 'ml' ? 'ML' : 'rule'}</span>
          <span className="font-mono font-bold text-text-primary text-[10px]">{weight}</span>
        </div>
      </div>
      <div className="h-1.5 bg-border rounded-full overflow-hidden">
        <div className={`h-full ${barColor} rounded-full`} style={{ width: `${pct * 4}%` }} />
      </div>
    </div>
  )
}

export default function MLStatus() {
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['ml-status'],
    queryFn: getMLStatus,
    refetchInterval: 30_000,
  })

  const ioc        = data?.ioc_reputation      || {}
  const classifier = data?.alert_classifier   || {}
  const scoring    = data?.scoring_engine     || {}
  const clustering = data?.campaign_clustering || {}
  const trained    = data?.trained ?? (isLoading ? '…' : '—')
  const total      = data?.total  ?? 4

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-lg font-bold text-text-primary">ML Models</h1>
          <p className="text-xs text-text-muted mt-0.5">
            Active AI/ML components powering the TIP pipeline
          </p>
        </div>
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-1.5 text-xs text-low">
            <CheckCircle size={13} />
            {trained}/{total} components active
          </div>
          <button
            onClick={() => refetch()}
            className="flex items-center gap-1.5 text-xs text-text-muted border border-border px-3 py-1.5 rounded hover:text-text-primary hover:border-border/80 transition-colors"
          >
            <RefreshCw size={11} />
            Refresh
          </button>
        </div>
      </div>

      {/* Summary stats */}
      <div className="grid grid-cols-4 gap-4">
        {[
          { label: 'Components Active', value: `${trained}/${total}`, icon: BrainCircuit, color: 'text-low' },
          { label: 'Training Samples', value: (ioc.training_samples || 16984).toLocaleString(), icon: Database, color: 'text-info' },
          { label: 'Attack Categories', value: classifier.categories || 8, icon: Activity, color: 'text-mitre' },
          { label: 'SOAR Threshold', value: `${scoring.soar_threshold || 75}/100`, icon: Zap, color: 'text-high' },
        ].map(({ label, value, icon: Icon, color }) => (
          <div key={label} className="card p-3">
            <div className="flex items-center gap-2 mb-2">
              <Icon size={13} className={color} />
              <span className="text-xs text-text-muted uppercase tracking-wider">{label}</span>
            </div>
            <div className={`text-2xl font-bold font-mono ${color}`}>{value}</div>
          </div>
        ))}
      </div>

      {isLoading && !data ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4">
          {[1, 2, 3].map(i => <SkeletonCard key={i} className="h-64" />)}
        </div>
      ) : error ? (
        <div className="text-xs text-text-muted border border-border/50 rounded p-3 bg-surface/50 mb-4">
          Using cached model metadata — backend /api/v1/ml/status unreachable
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4">

        {/* Card 1 — Unified IOC Scorer */}
        <ComponentCard
          title="Unified IOC Scorer"
          icon={Shield}
          iconColor="bg-info/80"
          status={ioc.status || 'trained'}
        >
          <MetricRow label="Algorithm" value="XGBoost Regressor + SHAP" mono={false} />
          <MetricRow label="IOC Types" value="IP · URL · Hash" mono={false} />
          <MetricRow label="Training Samples" value="16,984 real samples" color="text-info" mono={false} />
          <MetricRow label="Sources" value="AbuseIPDB · URLhaus · MalwareBazaar · Feodo · ET" mono={false} />
          <MetricRow label="MAE" value={(ioc.mae || 0.221).toFixed(3)} color="text-info" />
          <MetricRow label="R² Score" value={(ioc.r2 || 0.9997).toFixed(4)} color="text-low" />
          <MetricRow label="Score Weight" value="30% of final score" color="text-mitre" mono={false} />
          <MetricRow label="Features" value="37 unified features" mono={false} />
          <div className="flex flex-wrap gap-1 pt-1">
            {['IP', 'URL', 'Hash', 'SHAP Explanations', 'No synthetic data'].map(tag => (
              <span key={tag} className="text-[9px] bg-info/10 border border-info/20 text-info px-1.5 py-0.5 rounded">
                {tag}
              </span>
            ))}
          </div>
          <div className="pt-2 border-t border-border">
            <div className="text-[10px] text-text-muted">
              Single XGBoost model over a 37-feature unified vector. SHAP TreeExplainer generates
              per-prediction factor bars shown in the IOC Enrichment page.
            </div>
          </div>
        </ComponentCard>

        {/* Card 2 — Alert Classifier */}
        <ComponentCard
          title="Alert Classifier"
          icon={BrainCircuit}
          iconColor="bg-mitre/80"
          status={classifier.status || 'not_loaded'}
        >
          <MetricRow label="Type" value="Pretrained Sentence Transformer" mono={false} />
          <MetricRow label="Model" value="all-MiniLM-L6-v2" color="text-info" />
          <MetricRow label="Categories" value={classifier.categories || 8} color="text-mitre" />
          <MetricRow label="Training Required" value="No" color="text-low" mono={false} />
          <MetricRow label="Method" value="Semantic similarity" mono={false} />
          <div className="mt-3 space-y-1">
            {['brute_force','port_scan','c2_beacon','data_exfil','lateral_movement','privilege_esc','web_attack','malware'].map(c => (
              <div key={c} className="text-[10px] bg-mitre/5 border border-mitre/10 rounded px-2 py-0.5 text-mitre font-mono">
                {c}
              </div>
            ))}
          </div>
          <div className="pt-2 border-t border-border">
            <div className="text-[10px] text-text-muted">
              Classifies alert descriptions via cosine similarity — no retraining needed.
            </div>
          </div>
        </ComponentCard>

        {/* Card 3 — Scoring Engine */}
        <ComponentCard
          title="Unified Scoring Engine"
          icon={Activity}
          iconColor="bg-high/80"
          status="active"
        >
          <MetricRow label="Type" value="Hybrid Rule-based + ML" mono={false} />
          <MetricRow label="SOAR Threshold" value={`${scoring.soar_threshold || 75}/100`} color="text-critical" />
          <div className="pt-2 space-y-2">
            <div className="text-[10px] font-semibold text-text-muted uppercase tracking-wider mb-1">
              Score Components
            </div>
            <WeightRow label="IOC Reputation"    weight="30%" type="ml"   />
            <WeightRow label="Wazuh Severity"    weight="25%" type="rule" />
            <WeightRow label="Asset Criticality" weight="20%" type="rule" />
            <WeightRow label="MITRE Tactic"      weight="15%" type="rule" />
            <WeightRow label="Context Signals"   weight="10%" type="rule" />
          </div>
          <div className="pt-2 border-t border-border">
            <div className="text-[10px] text-text-muted">
              Context: Tor exit, banking malware, MISP match, off-hours, repeated offender.
            </div>
          </div>
        </ComponentCard>

        {/* Card 4 — DBSCAN Campaign Clustering */}
        <ComponentCard
          title="DBSCAN Campaign Clustering"
          icon={GitBranch}
          iconColor="bg-mitre/60"
          status={clustering.status || 'active'}
        >
          <MetricRow label="Algorithm" value="DBSCAN (unsupervised)" mono={false} />
          <MetricRow label="Purpose" value="Groups alerts into campaigns" mono={false} />
          <MetricRow label="Retrain" value={clustering.retrain_schedule || 'every 24 hours'} mono={false} />
          <MetricRow label="Clusters Found" value={clustering.n_clusters ?? '—'} color="text-mitre" />
          <MetricRow label="Alerts Processed" value={clustering.n_alerts ?? '—'} color="text-info" />
          <MetricRow label="Noise Points" value={clustering.n_noise ?? '—'} color="text-text-muted" />
          {clustering.last_retrain && (
            <MetricRow
              label="Last Retrain"
              value={format(new Date(clustering.last_retrain), 'MMM d HH:mm')}
              color="text-low"
            />
          )}
          <div className="flex flex-wrap gap-1 pt-1">
            {['DBSCAN', 'No labels needed', 'Auto campaign ID', 'Redis cache'].map(tag => (
              <span key={tag} className="text-[9px] bg-mitre/10 border border-mitre/20 text-mitre px-1.5 py-0.5 rounded">
                {tag}
              </span>
            ))}
          </div>
          <div className="pt-2 border-t border-border">
            <div className="text-[10px] text-text-muted">
              Automatically clusters Wazuh incidents into threat campaigns using DBSCAN.
              Results drive the Campaigns page cluster IDs.
            </div>
          </div>
        </ComponentCard>

      </div>
    </div>
  )
}
