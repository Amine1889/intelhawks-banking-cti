# -*- coding: utf-8 -*-
"""
train_all.py - Train all TIP ML models in sequence.
Run from the project root:  python ml/training/train_all.py
"""
import io, sys
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

import os
import json
import sys

# Ensure project root is on sys.path so `ml.*` imports resolve
_project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _project_root not in sys.path:
    sys.path.insert(0, _project_root)

import httpx
import numpy as np
from datetime import datetime, timezone
from dotenv import load_dotenv

load_dotenv()

# ---------------------------------------------------------------------------
# SECTION 1 — IOC Reputation Model (REAL DATA)
# ---------------------------------------------------------------------------

def fetch_abuseipdb_blacklist(api_key: str) -> list:
    if not api_key:
        print("  WARNING: No ABUSEIPDB_API_KEY in .env — skipping real data")
        return []
    try:
        response = httpx.get(
            "https://api.abuseipdb.com/api/v2/blacklist",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"confidenceMinimum": 25, "limit": 10000},
            timeout=30.0
        )
        if response.status_code != 200:
            print(f"  WARNING: AbuseIPDB returned {response.status_code} — {response.text[:200]}")
            return []
        data = response.json().get("data", [])
        print(f"  AbuseIPDB: {len(data)} real malicious IPs downloaded")
        return data
    except Exception as e:
        print(f"  WARNING: AbuseIPDB failed: {e}")
        return []


def fetch_feodo_tracker() -> set:
    try:
        response = httpx.get(
            "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
            timeout=15.0
        )
        data = response.json()
        ips = {entry["ip_address"] for entry in data}
        print(f"  Feodo Tracker: {len(ips)} banking malware C2 IPs")
        return ips
    except Exception as e:
        print(f"  WARNING: Feodo Tracker failed: {e}")
        return set()


def fetch_tor_exit_nodes() -> set:
    try:
        response = httpx.get(
            "https://check.torproject.org/tordnsel/exit-addresses",
            timeout=15.0
        )
        ips = set()
        for line in response.text.splitlines():
            if line.startswith("ExitAddress"):
                parts = line.split()
                if len(parts) >= 2:
                    ips.add(parts[1])
        print(f"  Tor Exit Nodes: {len(ips)} exit node IPs")
        return ips
    except Exception as e:
        print(f"  WARNING: Tor exit nodes failed: {e}")
        return set()


def build_training_data_from_real(
    abuseipdb_list: list,
    feodo_ips: set,
    tor_ips: set,
) -> tuple:
    from ml.ioc_reputation import IOCFeatures, COUNTRY_THREAT_INDEX, DEFAULT_COUNTRY_THREAT

    X_rows = []
    y_labels = []

    for entry in abuseipdb_list:
        ip            = entry.get("ipAddress", "")
        abuse_score   = float(entry.get("abuseConfidenceScore", 0))
        country       = entry.get("countryCode", "")
        total_reports = int(entry.get("totalReports", 0))
        usage_type    = (entry.get("usageType") or "").lower()

        last_reported = entry.get("lastReportedAt", "")
        try:
            last_dt    = datetime.fromisoformat(last_reported.replace("Z", "+00:00"))
            days_since = (datetime.now(timezone.utc) - last_dt).days
        except Exception:
            days_since = 30

        is_tor   = 1 if ip in tor_ips   else 0
        is_feodo = 1 if ip in feodo_ips else 0
        is_dc    = 1 if any(x in usage_type for x in
                            ["data center", "hosting", "isp"]) else 0

        country_risk = COUNTRY_THREAT_INDEX.get(country, DEFAULT_COUNTRY_THREAT)

        feat = IOCFeatures(
            abuseipdb_confidence              = abuse_score,
            abuseipdb_report_count            = min(total_reports, 5000),
            abuseipdb_days_since_last_report  = float(days_since),
            otx_pulse_count                   = 0,
            otx_malware_families              = is_feodo * 2,
            greynoise_classification          = 2 if abuse_score > 80 else 1,
            greynoise_riot                    = 0,
            virustotal_malicious_count        = 0,
            virustotal_suspicious_count       = 0,
            is_tor_exit_node                  = is_tor,
            is_known_vpn                      = 0,
            is_datacenter_ip                  = is_dc,
            asn_abuse_rate                    = min(total_reports / 1000, 1.0),
            country_threat_index              = country_risk,
            days_since_first_seen             = float(days_since),
        )

        score = abuse_score
        if is_feodo: score = max(score, 90.0)
        if is_tor:   score = max(score, 75.0)
        if total_reports > 1000: score = min(100.0, score + 10.0)

        X_rows.append(feat.to_array())
        y_labels.append(float(score))

    rng = np.random.default_rng(42)
    n_malicious    = len(X_rows)
    n_clean_needed = max(500, n_malicious // 4)

    for _ in range(n_clean_needed):
        clean_feat = IOCFeatures(
            abuseipdb_confidence             = float(rng.integers(0, 15)),
            abuseipdb_report_count           = int(rng.integers(0, 3)),
            abuseipdb_days_since_last_report = float(rng.integers(60, 365)),
            otx_pulse_count                  = 0,
            otx_malware_families             = 0,
            greynoise_classification         = 0,
            greynoise_riot                   = 1,
            virustotal_malicious_count       = 0,
            virustotal_suspicious_count      = 0,
            is_tor_exit_node                 = 0,
            is_known_vpn                     = 0,
            is_datacenter_ip                 = 0,
            asn_abuse_rate                   = float(rng.uniform(0, 0.05)),
            country_threat_index             = float(rng.uniform(0.15, 0.35)),
            days_since_first_seen            = float(rng.integers(100, 1000)),
        )
        X_rows.append(clean_feat.to_array())
        y_labels.append(float(rng.uniform(0, 10)))

    print(f"  Dataset: {n_malicious} malicious + {n_clean_needed} clean = {len(X_rows)} total")
    return np.array(X_rows), np.array(y_labels)


# --- Run IOC Reputation training ---

print("\n[1/2] Training IOC Reputation Model...")
print("  Fetching real threat intelligence data...")

api_key        = os.getenv("ABUSEIPDB_API_KEY", "")
abuseipdb_data = fetch_abuseipdb_blacklist(api_key)
feodo_ips      = fetch_feodo_tracker()
tor_ips        = fetch_tor_exit_nodes()

if len(abuseipdb_data) >= 100:
    X_ioc, y_ioc    = build_training_data_from_real(abuseipdb_data, feodo_ips, tor_ips)
    training_source = f"REAL (AbuseIPDB={len(abuseipdb_data)}, Feodo={len(feodo_ips)}, Tor={len(tor_ips)})"
else:
    print("  WARNING: Insufficient real data — falling back to synthetic")
    X_ioc, y_ioc    = None, None
    training_source = "SYNTHETIC (fallback — add ABUSEIPDB_API_KEY to .env for real data)"

from ml.ioc_reputation import IOCReputationScorer
ioc_scorer = IOCReputationScorer()

if X_ioc is None or y_ioc is None:
    from ml.ioc_reputation import _generate_synthetic_training_data
    X_ioc, y_ioc = _generate_synthetic_training_data(5000)

np.savez("ml/saved/ioc_training_cache.npz", X=X_ioc, y=y_ioc)
print("  IOC training cache saved to ml/saved/ioc_training_cache.npz")

metrics_ioc = ioc_scorer.train(X_ioc, y_ioc)
ioc_scorer.save()

print(f"  Source:  {training_source}")
print(f"  MAE:     {metrics_ioc['mae']}")
print(f"  R2:      {metrics_ioc['r2']}")
print(f"  Samples: {metrics_ioc['n_train']}")

# ---------------------------------------------------------------------------
# SECTION 2 — Alert Correlation Clustering (SYNTHETIC ALERTS)
# ---------------------------------------------------------------------------

print("\n[2/2] Training Alert Correlation Clustering...")

import random
from datetime import timedelta
from ml.correlation_clustering import AlertClusterer

rng2 = random.Random(42)


def make_timestamp(hour_min: int, hour_max: int) -> str:
    base   = datetime.now()
    offset = timedelta(
        hours  = rng2.randint(0, 167),
        minutes= rng2.randint(0, 59)
    )
    dt = base - offset
    dt = dt.replace(hour=rng2.randint(hour_min, hour_max), minute=rng2.randint(0, 59))
    return dt.isoformat()


all_alerts = []

# Campaign A — SSH Brute Force (52 alerts)
for _ in range(52):
    all_alerts.append({
        "src_ip_asn":      "AS60729",
        "dst_port":        22,
        "event_type":      "failed_login",
        "country_code":    "NL",
        "mitre_tactic":    "credential-access",
        "alert_frequency": rng2.randint(30, 200),
        "timestamp":       make_timestamp(2, 5),
    })

# Campaign B — Port Scan / Recon (30 alerts)
for _ in range(30):
    all_alerts.append({
        "src_ip_asn":      "AS208091",
        "dst_port":        rng2.randint(1, 65535),
        "event_type":      "port_scan",
        "country_code":    "RU",
        "mitre_tactic":    "discovery",
        "alert_frequency": rng2.randint(100, 1000),
        "timestamp":       make_timestamp(1, 3),
    })

# Campaign C — C2 Beacon (441 alerts, all hours)
for _ in range(441):
    all_alerts.append({
        "src_ip_asn":      "AS13335",
        "dst_port":        80,
        "event_type":      "c2_beacon",
        "country_code":    "US",
        "mitre_tactic":    "command-and-control",
        "alert_frequency": rng2.randint(50, 100),
        "timestamp":       make_timestamp(0, 23),
    })

# Campaign D — Credential Stuffing (128 alerts)
for _ in range(128):
    all_alerts.append({
        "src_ip_asn":      "AS14061",
        "dst_port":        443,
        "event_type":      "failed_login",
        "country_code":    "US",
        "mitre_tactic":    "credential-access",
        "alert_frequency": rng2.randint(20, 80),
        "timestamp":       make_timestamp(10, 13),
    })

# Campaign E — Normal noise (300 alerts)
asns      = ["AS15169", "AS8075", "AS16509"]
ports     = [80, 443, 22]
etypes    = ["successful_login", "dns_query", "file_access"]
countries = ["TN", "DZ", "MA", "FR"]
for _ in range(300):
    all_alerts.append({
        "src_ip_asn":      rng2.choice(asns),
        "dst_port":        rng2.choice(ports),
        "event_type":      rng2.choice(etypes),
        "country_code":    rng2.choice(countries),
        "mitre_tactic":    "discovery",
        "alert_frequency": rng2.randint(1, 5),
        "timestamp":       make_timestamp(8, 17),
    })

rng2.shuffle(all_alerts)

clusterer      = AlertClusterer()
result_cluster = clusterer.fit(all_alerts)
clusterer.save()

print(f"  Alerts trained on: {result_cluster.n_alerts_trained}")
print(f"  Clusters found:    {result_cluster.n_clusters}")
print(f"  Noise points:      {result_cluster.n_noise_points}")
print(f"  Cluster sizes:     {result_cluster.cluster_sizes}")

# ---------------------------------------------------------------------------
# SECTION 3 — Final summary
# ---------------------------------------------------------------------------

print("\n" + "=" * 60)
print("  ML MODEL TRAINING COMPLETE")
print("=" * 60)
print(f"  IOC Reputation    TRAINED   MAE={metrics_ioc['mae']}  R2={metrics_ioc['r2']}")
print(f"  Alert Clustering  TRAINED   Clusters={result_cluster.n_clusters}  Noise={result_cluster.n_noise_points}")
print("=" * 60)
print(f"  IOC data source: {training_source}")
print("=" * 60)
print("\n  Saved files in ml/saved/:")
for f in sorted(os.listdir("ml/saved/")):
    size = os.path.getsize(f"ml/saved/{f}")
    print(f"    {f:45s} {size/1024:7.1f} KB")

metadata = {
    "trained_at": datetime.now(timezone.utc).isoformat(),
    "ioc_reputation": {
        "source": training_source,
        "mae": metrics_ioc["mae"],
        "r2": metrics_ioc["r2"],
        "n_train": metrics_ioc["n_train"],
    },
    "correlation_clustering": {
        "n_alerts": result_cluster.n_alerts_trained,
        "n_clusters": result_cluster.n_clusters,
        "n_noise": result_cluster.n_noise_points,
    },
}
with open("ml/saved/training_metadata.json", "w") as f:
    json.dump(metadata, f, indent=2)
print("\n  Training metadata saved to ml/saved/training_metadata.json")
