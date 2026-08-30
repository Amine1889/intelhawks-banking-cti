"""
Build Combined Dataset
=======================
Loads the per-source CSVs from ml/datasets/real/ and converts
every row to a UnifiedIOCFeatures vector.
Output: ml/datasets/real/combined_dataset.npz

Run from project root:
  python ml/training/build_dataset.py
"""
from __future__ import annotations

import csv
import os
import sys

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

import numpy as np
from ml.unified_ioc_features import UnifiedIOCFeatures

DATA_DIR = os.path.join(_PROJECT_ROOT, "ml", "datasets", "real")


# --------------------------------------------------------------------------
# Loaders — each returns (list_of_UnifiedIOCFeatures, list_of_labels)
# --------------------------------------------------------------------------

def load_ip_rows(path: str, is_malicious: bool) -> tuple[list, list]:
    feats, labels = [], []
    if not os.path.exists(path):
        print(f"  SKIP (not found): {path}")
        return feats, labels
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                f15 = [float(row.get(k, 0) or 0) for k in [
                    "abuseipdb_confidence", "abuseipdb_report_count",
                    "abuseipdb_days_since_last_report",
                    "otx_pulse_count", "otx_malware_families",
                    "greynoise_classification", "greynoise_riot",
                    "virustotal_malicious_count", "virustotal_suspicious_count",
                    "is_tor_exit_node", "is_known_vpn", "is_datacenter_ip",
                    "asn_abuse_rate", "country_threat_index",
                    "days_since_first_seen",
                ]]
                label = float(row.get("label", 0) or 0)
                feat = UnifiedIOCFeatures(
                    ioc_type_ip                      = 1.0,
                    abuseipdb_confidence             = f15[0],
                    abuseipdb_report_count           = f15[1],
                    abuseipdb_days_since_last_report = f15[2],
                    otx_pulse_count                  = f15[3],
                    otx_malware_families             = f15[4],
                    greynoise_classification         = f15[5],
                    greynoise_riot                   = f15[6],
                    vt_malicious_count               = f15[7],
                    is_tor_exit_node                 = f15[9],
                    is_known_vpn                     = f15[10],
                    is_datacenter_ip                 = f15[11],
                    asn_abuse_rate                   = f15[12],
                    country_threat_index             = f15[13],
                )
                feat.compute_interactions()
                feats.append(feat.to_array())
                labels.append(label)
            except Exception:
                continue
    return feats, labels


def load_url_rows(path: str) -> tuple[list, list]:
    feats, labels = [], []
    if not os.path.exists(path):
        print(f"  SKIP (not found): {path}")
        return feats, labels
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                label = float(row.get("label", 0) or 0)
                feat = UnifiedIOCFeatures(
                    ioc_type_url             = 1.0,
                    urlhaus_found            = float(row.get("urlhaus_found", 0) or 0),
                    urlhaus_threat_type      = float(row.get("urlhaus_threat_type", 0) or 0),
                    url_has_ip_in_host       = float(row.get("url_has_ip_in_host", 0) or 0),
                    url_path_depth           = float(row.get("url_path_depth", 0) or 0),
                    url_suspicious_keywords  = float(row.get("url_suspicious_keywords", 0) or 0),
                    url_is_https             = float(row.get("url_is_https", 0) or 0),
                    url_domain_length        = float(row.get("url_domain_length", 0) or 0),
                    url_tld_risk             = float(row.get("url_tld_risk", 0) or 0),
                    vt_malicious_count       = float(row.get("vt_malicious_count", 0) or 0),
                    vt_detection_ratio       = float(row.get("vt_detection_ratio", 0) or 0),
                )
                feat.compute_interactions()
                feats.append(feat.to_array())
                labels.append(label)
            except Exception:
                continue
    return feats, labels


def load_hash_rows(path: str) -> tuple[list, list]:
    feats, labels = [], []
    if not os.path.exists(path):
        print(f"  SKIP (not found): {path}")
        return feats, labels
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                label = float(row.get("label", 0) or 0)
                feat = UnifiedIOCFeatures(
                    ioc_type_hash            = 1.0,
                    malwarebazaar_found      = float(row.get("malwarebazaar_found", 0) or 0),
                    file_type_risk           = float(row.get("file_type_risk", 0) or 0),
                    malwarebazaar_tag_count  = float(row.get("malwarebazaar_tag_count", 0) or 0),
                    is_banking_malware       = float(row.get("is_banking_malware", 0) or 0),
                    vt_first_seen_days_ago   = float(row.get("vt_first_seen_days_ago", 0) or 0),
                    vt_detection_ratio       = float(row.get("vt_detection_ratio", 0) or 0),
                    vt_malicious_count       = float(row.get("vt_malicious_count", 0) or 0),
                )
                feat.compute_interactions()
                feats.append(feat.to_array())
                labels.append(label)
            except Exception:
                continue
    return feats, labels


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main() -> None:
    print("=" * 60)
    print("  Building combined UnifiedIOCFeatures dataset")
    print("=" * 60)

    all_X: list[np.ndarray] = []
    all_y: list[float] = []

    # IPs
    for fname, is_mal in [("ip_malicious.csv", True), ("ip_clean.csv", False)]:
        fX, fy = load_ip_rows(os.path.join(DATA_DIR, fname), is_mal)
        all_X.extend(fX)
        all_y.extend(fy)
        print(f"  {fname:<25} {len(fX):>6} rows loaded")

    # URLs
    for fname in ["url_malicious.csv", "url_clean.csv"]:
        fX, fy = load_url_rows(os.path.join(DATA_DIR, fname))
        all_X.extend(fX)
        all_y.extend(fy)
        print(f"  {fname:<25} {len(fX):>6} rows loaded")

    # Hashes
    fX, fy = load_hash_rows(os.path.join(DATA_DIR, "hash_malicious.csv"))
    all_X.extend(fX)
    all_y.extend(fy)
    print(f"  {'hash_malicious.csv':<25} {len(fX):>6} rows loaded")

    if not all_X:
        print("\n  ERROR: No data loaded. Run download_real_data.py first.")
        sys.exit(1)

    X = np.array(all_X, dtype=float)
    y = np.array(all_y, dtype=float)

    names = UnifiedIOCFeatures.feature_names()
    out_path = os.path.join(DATA_DIR, "combined_dataset.npz")
    np.savez(out_path, X=X, y=y, feature_names=np.array(names))

    print(f"\n  Total samples: {len(X)}")
    print(f"  Features:      {X.shape[1]}")
    print(f"  Labels — min={y.min():.1f}  max={y.max():.1f}  "
          f"mean={y.mean():.1f}  std={y.std():.1f}")
    print(f"\n  Saved to {out_path}")
    print("\n  Done. Run ml/training/train_unified_scorer.py next.")


if __name__ == "__main__":
    main()
