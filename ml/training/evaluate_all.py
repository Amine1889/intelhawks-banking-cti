# -*- coding: utf-8 -*-
"""
evaluate_all.py - Evaluate all trained TIP ML models.
Run from the project root:  python ml/training/evaluate_all.py
Requires train_all.py to have been run first.
"""
import io, sys
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

import os
import json
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime, timezone
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, f1_score, precision_score, recall_score,
    classification_report, confusion_matrix,
    mean_absolute_error, r2_score, mean_squared_error,
)

_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _root not in sys.path:
    sys.path.insert(0, _root)

os.makedirs("ml/plots", exist_ok=True)

# ---------------------------------------------------------------------------
# SECTION 1 — IOC Reputation Model
# ---------------------------------------------------------------------------

print("\n" + "=" * 60)
print("  IOC REPUTATION MODEL -- EVALUATION")
print("=" * 60)

from ml.ioc_reputation import IOCReputationScorer, IOCFeatures

scorer = IOCReputationScorer.load()

cache_path = "ml/saved/ioc_training_cache.npz"
if os.path.exists(cache_path):
    cache = np.load(cache_path)
    X_ioc, y_ioc = cache["X"], cache["y"]
    print(f"  Loaded IOC cache: {len(X_ioc)} samples from {cache_path}")
else:
    print("  WARNING: ioc_training_cache.npz not found — regenerating synthetic data")
    from ml.ioc_reputation import _generate_synthetic_training_data
    X_ioc, y_ioc = _generate_synthetic_training_data(5000)

X_train_ioc, X_test_ioc, y_train_ioc, y_test_ioc = train_test_split(
    X_ioc, y_ioc, test_size=0.15, random_state=42
)

y_pred_raw = scorer._model.predict(scorer._scaler.transform(X_test_ioc))

mae  = mean_absolute_error(y_test_ioc, y_pred_raw)
rmse = float(np.sqrt(mean_squared_error(y_test_ioc, y_pred_raw)))
r2   = r2_score(y_test_ioc, y_pred_raw)


def score_to_class(scores):
    out = []
    for s in scores:
        if   s < 20: out.append(0)
        elif s < 40: out.append(1)
        elif s < 60: out.append(2)
        elif s < 80: out.append(3)
        else:        out.append(4)
    return out


class_names = ["CLEAN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

y_test_cls_ioc = score_to_class(y_test_ioc)
y_pred_cls_ioc = score_to_class(y_pred_raw)

accuracy_ioc    = accuracy_score(y_test_cls_ioc, y_pred_cls_ioc)
f1_macro_ioc    = f1_score(y_test_cls_ioc, y_pred_cls_ioc, average="macro",     zero_division=0)
f1_weighted_ioc = f1_score(y_test_cls_ioc, y_pred_cls_ioc, average="weighted",  zero_division=0)
precision_ioc   = precision_score(y_test_cls_ioc, y_pred_cls_ioc, average="weighted", zero_division=0)
recall_ioc      = recall_score(y_test_cls_ioc, y_pred_cls_ioc, average="weighted",    zero_division=0)

print(f"\n  Test samples:      {len(y_test_ioc)}")
print(f"  --- Regression ---")
print(f"  MAE:               {mae:.3f}")
print(f"  RMSE:              {rmse:.3f}")
print(f"  R2:                {r2:.4f}")
print(f"  --- Classification (after severity binning) ---")
print(f"  Accuracy:          {accuracy_ioc:.4f}  ({accuracy_ioc*100:.1f}%)")
print(f"  F1 (macro):        {f1_macro_ioc:.4f}")
print(f"  F1 (weighted):     {f1_weighted_ioc:.4f}")
print(f"  Precision:         {precision_ioc:.4f}")
print(f"  Recall:            {recall_ioc:.4f}")
print()
print("  Per-class report:")
print(classification_report(
    y_test_cls_ioc, y_pred_cls_ioc,
    labels=list(range(5)),
    target_names=class_names,
    zero_division=0,
))

cm = confusion_matrix(y_test_cls_ioc, y_pred_cls_ioc, labels=list(range(5)))
plt.figure(figsize=(8, 6))
sns.heatmap(
    cm, annot=True, fmt="d", cmap="Blues",
    xticklabels=class_names,
    yticklabels=class_names,
)
plt.title("IOC Reputation -- Confusion Matrix")
plt.ylabel("True Severity")
plt.xlabel("Predicted Severity")
plt.tight_layout()
plt.savefig("ml/plots/ioc_reputation_confusion.png", dpi=150)
plt.close()
print("  Confusion matrix saved to ml/plots/ioc_reputation_confusion.png")

importances = scorer.feature_importances()
imp_names   = list(importances.keys())
imp_values  = list(importances.values())

plt.figure(figsize=(10, 6))
colors = ["#e53935" if v > 0.15 else "#1e88e5" for v in imp_values]
plt.barh(imp_names[::-1], imp_values[::-1], color=colors[::-1])
plt.xlabel("Feature Importance")
plt.title("IOC Reputation -- Feature Importances (Random Forest)")
plt.tight_layout()
plt.savefig("ml/plots/ioc_reputation_features.png", dpi=150)
plt.close()
print("  Feature importance chart saved to ml/plots/ioc_reputation_features.png")

edge_cases = [
    (
        "Known malicious Tor C2",
        IOCFeatures(
            abuseipdb_confidence=97,        is_tor_exit_node=1,
            is_datacenter_ip=0,             otx_pulse_count=5,
            otx_malware_families=2,         greynoise_classification=2,
            greynoise_riot=0,               virustotal_malicious_count=15,
            abuseipdb_report_count=1847,    abuseipdb_days_since_last_report=0,
            virustotal_suspicious_count=3,  is_known_vpn=0,
            asn_abuse_rate=0.9,             country_threat_index=0.95,
            days_since_first_seen=5,
        ),
        "CRITICAL",
    ),
    (
        "Unknown to AbuseIPDB but Feodo C2",
        IOCFeatures(
            abuseipdb_confidence=0,         is_tor_exit_node=0,
            otx_pulse_count=4,              otx_malware_families=2,
            greynoise_classification=2,     greynoise_riot=0,
            virustotal_malicious_count=8,   abuseipdb_report_count=0,
            abuseipdb_days_since_last_report=365,
            virustotal_suspicious_count=2,  is_known_vpn=0,
            is_datacenter_ip=1,             asn_abuse_rate=0.7,
            country_threat_index=0.85,      days_since_first_seen=10,
        ),
        "HIGH or CRITICAL",
    ),
    (
        "Known clean IP -- Google DNS",
        IOCFeatures(
            abuseipdb_confidence=0,         is_tor_exit_node=0,
            otx_pulse_count=0,              otx_malware_families=0,
            greynoise_classification=0,     greynoise_riot=1,
            virustotal_malicious_count=0,   abuseipdb_report_count=0,
            abuseipdb_days_since_last_report=365,
            virustotal_suspicious_count=0,  is_known_vpn=0,
            is_datacenter_ip=0,             asn_abuse_rate=0.01,
            country_threat_index=0.20,      days_since_first_seen=3000,
        ),
        "CLEAN",
    ),
    (
        "Tor exit node -- no other signals",
        IOCFeatures(
            abuseipdb_confidence=0,         is_tor_exit_node=1,
            otx_pulse_count=0,              otx_malware_families=0,
            greynoise_classification=1,     greynoise_riot=0,
            virustotal_malicious_count=0,   abuseipdb_report_count=0,
            abuseipdb_days_since_last_report=365,
            virustotal_suspicious_count=0,  is_known_vpn=0,
            is_datacenter_ip=0,             asn_abuse_rate=0.3,
            country_threat_index=0.40,      days_since_first_seen=200,
        ),
        "HIGH",
    ),
]

print("\n  Edge case tests:")
print(f"  {'Case':<42} {'Score':>6} {'Severity':<10} {'Expected':<22} {'Pass'}")
print("  " + "-" * 92)
for name, feat, expected in edge_cases:
    result  = scorer.score("test_ip", feat)
    options = expected.split(" or ")
    passed  = result.severity in options
    icon    = "PASS" if passed else "FAIL"
    print(f"  {name:<42} {result.reputation_score:>6.1f} "
          f"{result.severity:<10} {expected:<22} {icon}")

# ---------------------------------------------------------------------------
# SECTION 2 — Alert Clustering Model
# ---------------------------------------------------------------------------

print("\n\n" + "=" * 60)
print("  ALERT CLUSTERING MODEL -- EVALUATION")
print("=" * 60)

from ml.correlation_clustering import AlertClusterer, extract_features
from sklearn.metrics import silhouette_score, davies_bouldin_score
from sklearn.decomposition import PCA

clusterer = AlertClusterer.load()

import random
from datetime import timedelta

rng2 = random.Random(42)


def make_timestamp(hour_min: int, hour_max: int) -> str:
    base   = datetime(2026, 3, 1)
    offset = timedelta(
        hours  = rng2.randint(0, 167),
        minutes= rng2.randint(0, 59),
    )
    dt = base - offset
    dt = dt.replace(hour=rng2.randint(hour_min, hour_max), minute=rng2.randint(0, 59))
    return dt.isoformat()


all_alerts = []

for _ in range(52):
    all_alerts.append({
        "src_ip_asn": "AS60729", "dst_port": 22,
        "event_type": "failed_login", "country_code": "NL",
        "mitre_tactic": "credential-access",
        "alert_frequency": rng2.randint(30, 200),
        "timestamp": make_timestamp(2, 5),
    })
for _ in range(30):
    all_alerts.append({
        "src_ip_asn": "AS208091", "dst_port": rng2.randint(1, 65535),
        "event_type": "port_scan", "country_code": "RU",
        "mitre_tactic": "discovery",
        "alert_frequency": rng2.randint(100, 1000),
        "timestamp": make_timestamp(1, 3),
    })
for _ in range(441):
    all_alerts.append({
        "src_ip_asn": "AS13335", "dst_port": 80,
        "event_type": "c2_beacon", "country_code": "US",
        "mitre_tactic": "command-and-control",
        "alert_frequency": rng2.randint(50, 100),
        "timestamp": make_timestamp(0, 23),
    })
for _ in range(128):
    all_alerts.append({
        "src_ip_asn": "AS14061", "dst_port": 443,
        "event_type": "failed_login", "country_code": "US",
        "mitre_tactic": "credential-access",
        "alert_frequency": rng2.randint(20, 80),
        "timestamp": make_timestamp(10, 13),
    })
_asns      = ["AS15169", "AS8075", "AS16509"]
_ports     = [80, 443, 22]
_etypes    = ["successful_login", "dns_query", "file_access"]
_countries = ["TN", "DZ", "MA", "FR"]
for _ in range(300):
    all_alerts.append({
        "src_ip_asn": rng2.choice(_asns), "dst_port": rng2.choice(_ports),
        "event_type": rng2.choice(_etypes), "country_code": rng2.choice(_countries),
        "mitre_tactic": "discovery",
        "alert_frequency": rng2.randint(1, 5),
        "timestamp": make_timestamp(8, 17),
    })
rng2.shuffle(all_alerts)

X_raw_cl    = np.array([extract_features(a) for a in all_alerts])
X_scaled_cl = clusterer._scaler.transform(X_raw_cl)
labels      = clusterer._labels

mask         = labels != -1
X_valid      = X_scaled_cl[mask]
labels_valid = labels[mask]

if len(set(labels_valid)) > 1:
    sil_score = silhouette_score(X_valid, labels_valid)
    db_score  = davies_bouldin_score(X_valid, labels_valid)
else:
    sil_score = 0.0
    db_score  = 999.0

noise_ratio = float((labels == -1).sum()) / len(labels)

print(f"\n  Total alerts:         {len(labels)}")
print(f"  Clusters found:       {clusterer._cluster_ids}")
print(f"  Noise points:         {(labels == -1).sum()} ({noise_ratio*100:.1f}%)")
print(f"  Silhouette score:     {sil_score:.4f}   (target > 0.50, max=1.0)")
print(f"  Davies-Bouldin score: {db_score:.4f}   (target < 1.0, lower=better)")
print()
print("  Cluster composition:")
for cid in sorted(set(labels_valid)):
    count   = int((labels_valid == cid).sum())
    summary = clusterer.get_campaign_summary(cid)
    print(f"    Cluster {cid:2d}: {count:4d} alerts -- {summary.campaign_label}")

pca  = PCA(n_components=2, random_state=42)
X_2d = pca.fit_transform(X_scaled_cl)

plt.figure(figsize=(10, 7))
unique_labels = sorted(set(labels))
cmap_colors   = plt.cm.tab10(np.linspace(0, 1, len(unique_labels)))

for lbl, color in zip(unique_labels, cmap_colors):
    mask_l  = labels == lbl
    name    = "Noise" if lbl == -1 else f"Cluster {lbl}"
    marker  = "x" if lbl == -1 else "o"
    alpha   = 0.3 if lbl == -1 else 0.7
    plt.scatter(X_2d[mask_l, 0], X_2d[mask_l, 1],
                c=[color], label=name, marker=marker, alpha=alpha, s=30)

plt.title(f"Alert Clustering -- PCA 2D Projection\n"
          f"Silhouette={sil_score:.3f}  Davies-Bouldin={db_score:.3f}")
plt.legend(bbox_to_anchor=(1.05, 1), loc="upper left", fontsize=8)
plt.tight_layout()
plt.savefig("ml/plots/clustering_pca.png", dpi=150)
plt.close()
print("  PCA cluster plot saved to ml/plots/clustering_pca.png")

# ---------------------------------------------------------------------------
# SECTION 3 — Final combined summary
# ---------------------------------------------------------------------------

print("\n\n" + "=" * 60)
print("  FULL EVALUATION SUMMARY")
print("=" * 60)
print(f"  IOC Reputation")
print(f"    Accuracy:      {accuracy_ioc*100:.1f}%")
print(f"    F1 (weighted): {f1_weighted_ioc:.4f}")
print(f"    MAE:           {mae:.3f}")
print(f"    R2:            {r2:.4f}")
print()
print(f"  Alert Clustering")
print(f"    Silhouette:    {sil_score:.4f}")
print(f"    DB Score:      {db_score:.4f}")
print(f"    Noise ratio:   {noise_ratio*100:.1f}%")
print("=" * 60)
print("  Plots saved to ml/plots/")
print("=" * 60)

report = {
    "evaluated_at": datetime.now(timezone.utc).isoformat(),
    "ioc_reputation": {
        "mae":          round(float(mae),  3),
        "rmse":         round(float(rmse), 3),
        "r2":           round(float(r2),   4),
        "accuracy":     round(float(accuracy_ioc),    4),
        "f1_macro":     round(float(f1_macro_ioc),    4),
        "f1_weighted":  round(float(f1_weighted_ioc), 4),
    },
    "clustering": {
        "silhouette":      round(float(sil_score),   4),
        "davies_bouldin":  round(float(db_score),    4),
        "noise_ratio":     round(float(noise_ratio), 4),
        "n_clusters":      len(clusterer._cluster_ids),
    },
}
with open("ml/saved/evaluation_report.json", "w") as f:
    json.dump(report, f, indent=2)
print("\n  Full report saved to ml/saved/evaluation_report.json")
