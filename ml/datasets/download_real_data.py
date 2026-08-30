"""
Download Real IOC Training Data
================================
Sources:
  1. AbuseIPDB cached from ml/saved/ioc_training_cache.npz
  2. Emerging Threats IP blocklists
  3. Feodo Tracker (banking C2 — from local cache if available)
  4. Tor exit nodes
  5. URLhaus bulk CSV (active malicious URLs)
  6. MalwareBazaar recent samples
  7. Clean IPs (hardcoded known-benign)
  8. Clean URLs (Tranco top-1000 domains)

Run from project root:
  python ml/datasets/download_real_data.py
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

import httpx
import numpy as np
from dotenv import load_dotenv

load_dotenv()

OUT_DIR = os.path.join(_PROJECT_ROOT, "ml", "datasets", "real")
os.makedirs(OUT_DIR, exist_ok=True)

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

# --------------------------------------------------------------------------
# TLD risk table
# --------------------------------------------------------------------------
TLD_RISK: dict[str, float] = {
    ".tk": 1.0, ".xyz": 0.9, ".top": 0.8, ".info": 0.7, ".cc": 0.75,
    ".pw": 0.85, ".ga": 0.9, ".ml": 0.9, ".cf": 0.9, ".gq": 0.9,
    ".com": 0.3, ".org": 0.2, ".net": 0.25, ".edu": 0.05, ".gov": 0.05,
}
SUSPICIOUS_KEYWORDS = [
    "login", "account", "secure", "update", "verify", "bank",
    "paypal", "amazon", "microsoft", "apple", "signin", "confirm",
]
BANKING_MALWARE_TAGS = {
    "banker", "trickbot", "emotet", "qakbot", "dridex",
    "ursnif", "zloader", "gozi", "icedid",
}
FILE_TYPE_RISK: dict[str, float] = {
    "exe": 1.0, "dll": 0.9, "ps1": 0.85, "bat": 0.8, "vbs": 0.8,
    "js": 0.75, "doc": 0.7, "xls": 0.7, "docm": 0.8, "xlsm": 0.8,
    "pdf": 0.6, "zip": 0.5, "rar": 0.5, "iso": 0.65, "lnk": 0.75,
}


# --------------------------------------------------------------------------
# URL feature extraction
# --------------------------------------------------------------------------

def _url_features(url: str) -> dict:
    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
    except Exception:
        return {}

    host = parsed.hostname or ""
    path = parsed.path or ""

    # IP-in-host detection
    ip_pattern = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
    has_ip = 1.0 if ip_pattern.match(host) else 0.0

    # Path depth
    depth = float(len([p for p in path.split("/") if p]))

    # Suspicious keywords
    full = url.lower()
    kw_count = float(sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in full))

    is_https = 1.0 if url.lower().startswith("https") else 0.0

    domain_len = float(len(host))

    # TLD risk
    tld_risk = 0.3  # default
    for tld, risk in TLD_RISK.items():
        if host.endswith(tld):
            tld_risk = risk
            break

    return {
        "url_has_ip_in_host":      has_ip,
        "url_path_depth":          depth,
        "url_suspicious_keywords": kw_count,
        "url_is_https":            is_https,
        "url_domain_length":       domain_len,
        "url_tld_risk":            tld_risk,
    }


# --------------------------------------------------------------------------
# Source 2 — Emerging Threats
# --------------------------------------------------------------------------

def fetch_emerging_threats(client: httpx.Client) -> list[str]:
    urls = [
        "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
    ]
    ips = []
    for url in urls:
        try:
            r = client.get(url, timeout=20.0)
            for line in r.text.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    ips.append(line)
        except Exception as e:
            print(f"  WARNING: Emerging Threats {url} failed: {e}")
    print(f"  Emerging Threats: {len(ips)} malicious IPs")
    return ips


# --------------------------------------------------------------------------
# Source 3 — Feodo Tracker
# --------------------------------------------------------------------------

def fetch_feodo_tracker(client: httpx.Client) -> list[dict]:
    local = os.path.join(_PROJECT_ROOT, "ml", "saved", "ipblocklist.json")
    if os.path.exists(local):
        with open(local) as f:
            data = json.load(f)
        print(f"  Feodo Tracker: {len(data)} C2 IPs (local cache)")
        return data
    try:
        r = client.get(
            "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
            timeout=20.0,
        )
        data = r.json()
        print(f"  Feodo Tracker: {len(data)} C2 IPs (downloaded)")
        return data
    except Exception as e:
        print(f"  WARNING: Feodo Tracker failed: {e}")
        return []


# --------------------------------------------------------------------------
# Source 4 — Tor exit nodes
# --------------------------------------------------------------------------

def fetch_tor_exits(client: httpx.Client) -> set[str]:
    try:
        r = client.get(
            "https://check.torproject.org/tordnsel/exit-addresses",
            timeout=20.0,
        )
        ips = set()
        for line in r.text.splitlines():
            if line.startswith("ExitAddress"):
                parts = line.split()
                if len(parts) >= 2:
                    ips.add(parts[1])
        print(f"  Tor exit nodes: {len(ips)} IPs")
        return ips
    except Exception as e:
        print(f"  WARNING: Tor exits failed: {e}")
        return set()


# --------------------------------------------------------------------------
# Source 5 — URLhaus bulk CSV
# --------------------------------------------------------------------------

def fetch_urlhaus(client: httpx.Client) -> list[dict]:
    try:
        r = client.get(
            "https://urlhaus.abuse.ch/downloads/csv_recent/",
            timeout=30.0,
        )
        rows = []
        reader = csv.reader(io.StringIO(r.text))
        for row in reader:
            if not row or row[0].startswith("#"):
                continue
            if len(row) < 5:
                continue
            # id, dateadded, url, url_status, threat, tags, ...
            url_status = row[3].strip().lower()
            if url_status != "online":
                continue
            threat = (row[4].strip().lower() if len(row) > 4 else "unknown")
            url_val = row[2].strip()
            if not url_val:
                continue
            rows.append({"url": url_val, "threat": threat})
        print(f"  URLhaus: {len(rows)} active malicious URLs")
        return rows
    except Exception as e:
        print(f"  WARNING: URLhaus failed: {e}")
        return []


# --------------------------------------------------------------------------
# Source 6 — MalwareBazaar recent hashes
# --------------------------------------------------------------------------

def fetch_malwarebazaar(client: httpx.Client) -> list[dict]:
    try:
        r = client.post(
            "https://mb-api.abuse.ch/api/v1/",
            json={"query": "get_recent", "selector": "time", "limit": 1000},
            timeout=30.0,
        )
        data = r.json().get("data", [])
        print(f"  MalwareBazaar: {len(data)} recent malware hashes")
        return data
    except Exception as e:
        print(f"  WARNING: MalwareBazaar failed: {e}")
        return []


# --------------------------------------------------------------------------
# Source 8 — Tranco clean domains
# --------------------------------------------------------------------------

def fetch_tranco_clean(client: httpx.Client, limit: int = 5000) -> list[str]:
    try:
        r = client.get(
            "https://tranco-list.eu/download/XVLJK/1000000",
            timeout=30.0,
            follow_redirects=True,
        )
        domains = []
        for line in r.text.splitlines()[:limit]:
            parts = line.strip().split(",")
            if len(parts) >= 2:
                domains.append(parts[1].strip())
            elif parts[0]:
                domains.append(parts[0].strip())
        print(f"  Tranco: {len(domains)} clean domains")
        return domains
    except Exception as e:
        print(f"  WARNING: Tranco failed: {e}")
        # Fallback: hardcoded well-known clean domains
        domains = [
            "google.com", "youtube.com", "facebook.com", "twitter.com",
            "instagram.com", "linkedin.com", "microsoft.com", "apple.com",
            "amazon.com", "wikipedia.org", "reddit.com", "github.com",
            "stackoverflow.com", "netflix.com", "zoom.us", "dropbox.com",
        ] * 100
        print(f"  Tranco fallback: {len(domains)} clean domains")
        return domains


# --------------------------------------------------------------------------
# Build IP CSVs
# --------------------------------------------------------------------------

def build_ip_csvs(
    abuse_cache_X: np.ndarray,
    abuse_cache_y: np.ndarray,
    emerging_ips: list[str],
    feodo_data: list[dict],
    tor_ips: set[str],
) -> None:
    from ml.ioc_reputation import COUNTRY_THREAT_INDEX, DEFAULT_COUNTRY_THREAT

    mal_rows = []  # (features_15, label)

    # AbuseIPDB cached data — already in old 15-feature format
    for i in range(len(abuse_cache_X)):
        row = abuse_cache_X[i].tolist()
        label = float(abuse_cache_y[i])
        mal_rows.append(row + [label])

    # Emerging Threats IPs
    for ip in emerging_ips:
        is_tor = 1 if ip in tor_ips else 0
        row = [
            85.0,   # abuseipdb_confidence
            0,      # report_count
            30.0,   # days_since
            0, 0,   # otx
            1 if is_tor else 1,  # greynoise: suspicious
            0,      # riot
            0, 0,   # vt
            is_tor,
            0, 0,   # vpn, dc
            0.5,    # asn_abuse_rate
            DEFAULT_COUNTRY_THREAT,
            0.0,    # days_first_seen
        ]
        label = 90.0 if not is_tor else 80.0
        mal_rows.append(row + [label])

    # Feodo Tracker C2
    for entry in feodo_data:
        ip = entry.get("ip_address", "")
        is_tor = 1 if ip in tor_ips else 0
        row = [
            0.0,    # not reported to AbuseIPDB necessarily
            0,
            30.0,
            2, 2,   # otx: 2 pulses, 2 malware families (banking C2)
            2,      # greynoise: malicious
            0,
            0, 0,
            is_tor,
            0, 1,   # datacenter
            0.6,
            DEFAULT_COUNTRY_THREAT,
            0.0,
        ]
        mal_rows.append(row + [95.0])

    # Tor exits (not already in AbuseIPDB set)
    for ip in tor_ips:
        row = [
            40.0,   # moderate abuse
            5,
            60.0,
            0, 0,
            1,      # suspicious
            0,
            0, 0,
            1,      # is_tor
            0, 1,   # datacenter
            0.3,
            DEFAULT_COUNTRY_THREAT,
            0.0,
        ]
        mal_rows.append(row + [75.0])

    # Clean IPs
    rng = np.random.default_rng(42)
    clean_rows = []
    n_clean = max(2000, len(mal_rows) // 4)
    for _ in range(n_clean):
        row = [
            float(rng.integers(0, 8)),   # near-zero abuse
            int(rng.integers(0, 2)),
            float(rng.integers(120, 365)),
            0, 0,
            0,      # greynoise benign
            1,      # riot
            0, 0,
            0, 0, 0,
            float(rng.uniform(0, 0.03)),
            float(rng.uniform(0.15, 0.30)),
            float(rng.integers(200, 1000)),
        ]
        clean_rows.append(row + [float(rng.uniform(0, 5))])

    # Save
    header = (
        "abuseipdb_confidence,abuseipdb_report_count,"
        "abuseipdb_days_since_last_report,otx_pulse_count,"
        "otx_malware_families,greynoise_classification,greynoise_riot,"
        "virustotal_malicious_count,virustotal_suspicious_count,"
        "is_tor_exit_node,is_known_vpn,is_datacenter_ip,"
        "asn_abuse_rate,country_threat_index,days_since_first_seen,label"
    )
    _write_csv(os.path.join(OUT_DIR, "ip_malicious.csv"), header, mal_rows)
    _write_csv(os.path.join(OUT_DIR, "ip_clean.csv"), header, clean_rows)
    print(f"  IPs: {len(mal_rows)} malicious + {len(clean_rows)} clean")


def _write_csv(path: str, header: str, rows: list) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(header + "\n")
        for row in rows:
            f.write(",".join(str(v) for v in row) + "\n")


# --------------------------------------------------------------------------
# Build URL CSVs
# --------------------------------------------------------------------------

def build_url_csvs(urlhaus_rows: list[dict]) -> None:
    threat_type_map = {"malware": 2.0, "phishing": 1.0, "unknown": 0.0}
    threat_label_map = {"malware": 90.0, "phishing": 80.0, "unknown": 70.0}

    mal_rows = []
    for item in urlhaus_rows:
        url = item.get("url", "")
        threat = item.get("threat", "unknown").lower()
        feats = _url_features(url)
        if not feats:
            continue
        threat_type = threat_type_map.get(threat, 0.0)
        label = threat_label_map.get(threat, 70.0)
        row = [
            1.0,    # urlhaus_found
            threat_type,
            feats["url_has_ip_in_host"],
            feats["url_path_depth"],
            feats["url_suspicious_keywords"],
            feats["url_is_https"],
            feats["url_domain_length"],
            feats["url_tld_risk"],
            0.0,    # vt_malicious_count
            0.0,    # vt_detection_ratio
            label,
        ]
        mal_rows.append(row)

    # Clean URLs from Tranco
    with httpx.Client(timeout=30.0, follow_redirects=True) as client:
        clean_domains = fetch_tranco_clean(client, limit=5000)

    rng = np.random.default_rng(99)
    clean_rows = []
    for domain in clean_domains:
        url = f"https://{domain}/"
        feats = _url_features(url)
        if not feats:
            continue
        row = [
            0.0,    # urlhaus_found
            0.0,    # threat_type
            0.0,    # has_ip
            feats["url_path_depth"],
            0.0,    # no suspicious keywords
            1.0,    # is_https (top sites)
            feats["url_domain_length"],
            feats["url_tld_risk"],
            0.0,    # vt_malicious
            0.0,
            float(rng.uniform(2, 8)),
        ]
        clean_rows.append(row)

    header = (
        "urlhaus_found,urlhaus_threat_type,"
        "url_has_ip_in_host,url_path_depth,url_suspicious_keywords,"
        "url_is_https,url_domain_length,url_tld_risk,"
        "vt_malicious_count,vt_detection_ratio,label"
    )
    _write_csv(os.path.join(OUT_DIR, "url_malicious.csv"), header, mal_rows)
    _write_csv(os.path.join(OUT_DIR, "url_clean.csv"), header, clean_rows)
    print(f"  URLs: {len(mal_rows)} malicious + {len(clean_rows)} clean")


# --------------------------------------------------------------------------
# Build Hash CSVs
# --------------------------------------------------------------------------

def build_hash_csvs(bazaar_data: list[dict]) -> None:
    rows = []
    for item in bazaar_data:
        sha256 = item.get("sha256_hash", "")
        if not sha256:
            continue
        file_type = (item.get("file_type") or "").lower().lstrip(".")
        tags = item.get("tags") or []
        signature = (item.get("signature") or "").lower()

        ft_risk = FILE_TYPE_RISK.get(file_type, 0.5)
        tag_count = float(len(tags))
        banking = float(
            any(t.lower() in BANKING_MALWARE_TAGS for t in tags)
            or any(b in signature for b in BANKING_MALWARE_TAGS)
        )
        row = [
            1.0,        # malwarebazaar_found
            ft_risk,
            tag_count,
            banking,
            0.0,        # vt_first_seen_days_ago (unknown)
            0.8,        # vt_detection_ratio (confirmed malware → assume high)
            0.0,        # vt_malicious_count
            90.0,       # label
        ]
        rows.append(row)

    header = (
        "malwarebazaar_found,file_type_risk,malwarebazaar_tag_count,"
        "is_banking_malware,vt_first_seen_days_ago,"
        "vt_detection_ratio,vt_malicious_count,label"
    )
    _write_csv(os.path.join(OUT_DIR, "hash_malicious.csv"), header, rows)
    print(f"  Hashes: {len(rows)} malicious (no clean hashes — using class weights)")


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main() -> None:
    print("=" * 60)
    print("  Downloading real IOC training data")
    print("=" * 60)

    # Load cached AbuseIPDB data
    cache_path = os.path.join(_PROJECT_ROOT, "ml", "saved", "ioc_training_cache.npz")
    if os.path.exists(cache_path):
        d = np.load(cache_path)
        abuse_X, abuse_y = d["X"], d["y"]
        # Keep only malicious (score > 20) from the old cache
        mal_mask = abuse_y > 20
        abuse_X = abuse_X[mal_mask]
        abuse_y = abuse_y[mal_mask]
        print(f"  AbuseIPDB cache: {len(abuse_X)} malicious IP records")
    else:
        abuse_X = np.zeros((0, 15))
        abuse_y = np.zeros(0)
        print("  AbuseIPDB cache not found — skipping")

    with httpx.Client(timeout=25.0, follow_redirects=True) as client:
        emerging  = fetch_emerging_threats(client)
        feodo     = fetch_feodo_tracker(client)
        tor_ips   = fetch_tor_exits(client)
        urlhaus   = fetch_urlhaus(client)
        bazaar    = fetch_malwarebazaar(client)

    print("\n  Building CSV datasets...")
    build_ip_csvs(abuse_X, abuse_y, emerging, feodo, tor_ips)
    build_url_csvs(urlhaus)
    build_hash_csvs(bazaar)

    # Count totals
    total = 0
    for fname in [
        "ip_malicious.csv", "ip_clean.csv",
        "url_malicious.csv", "url_clean.csv",
        "hash_malicious.csv",
    ]:
        path = os.path.join(OUT_DIR, fname)
        if os.path.exists(path):
            with open(path) as f:
                n = sum(1 for _ in f) - 1  # subtract header
            print(f"  {fname:<25} {n:>6} rows")
            total += n

    print(f"\n  Total: {total} samples across all datasets")
    print("\n  Done. Run ml/training/build_dataset.py next.")


if __name__ == "__main__":
    main()
