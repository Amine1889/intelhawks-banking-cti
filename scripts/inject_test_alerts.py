# -*- coding: utf-8 -*-
"""
inject_test_alerts.py - End-to-end pipeline smoke test
=======================================================
Sends 65 realistic fake Wazuh alerts across 5 attack scenarios to the
TIP webhook endpoint, then verifies the full pipeline by querying the
incidents, recommendation, and dashboard APIs.

Usage:
    python scripts/inject_test_alerts.py [--host http://localhost:8000]
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import time
import uuid
from datetime import datetime, timezone

# Force UTF-8 output on Windows
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

try:
    import requests
except ImportError:
    print("ERROR: 'requests' not installed.  Run: pip install requests")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

parser = argparse.ArgumentParser()
parser.add_argument("--host", default="http://localhost:8000",
                    help="Base URL of the TIP API (default: http://localhost:8000)")
args = parser.parse_args()

BASE    = args.host.rstrip("/")
WEBHOOK = f"{BASE}/api/v1/wazuh/webhook"

CYAN  = "\033[96m"
GREEN = "\033[92m"
RED   = "\033[91m"
YELLOW = "\033[93m"
BOLD  = "\033[1m"
RESET = "\033[0m"

def _ts() -> str:
    return datetime.now(timezone.utc).isoformat()

def _post(alert: dict) -> dict | None:
    try:
        r = requests.post(WEBHOOK, json=alert, timeout=10)
        if r.status_code == 200:
            return r.json()
        print(f"  {RED}HTTP {r.status_code}: {r.text[:120]}{RESET}")
        return None
    except Exception as exc:
        print(f"  {RED}Request failed: {exc}{RESET}")
        return None

# ---------------------------------------------------------------------------
# Connectivity check
# ---------------------------------------------------------------------------

print(f"\n{BOLD}TIP Pipeline Smoke Test{RESET}")
print(f"Target: {BASE}\n")

try:
    r = requests.get(f"{BASE}/health", timeout=5)
    h = r.json()
    print(f"Health: {GREEN}{h}{RESET}\n")
except Exception as exc:
    print(f"{RED}Cannot reach {BASE}/health -is the container running?{RESET}")
    print(f"Error: {exc}")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Scenario 1 -SSH Brute Force (52 alerts)
# ---------------------------------------------------------------------------

print(f"{CYAN}{BOLD}[Scenario 1/5] SSH Brute Force -52 alerts{RESET}")
s1_results = []
for i in range(52):
    alert = {
        "id": f"fake_001_{i:03d}",
        "timestamp": _ts(),
        "rule": {
            "id": "5551",
            "level": 10,
            "description": "SSH brute force attempt",
            "groups": ["authentication_failed", "brute_force"],
            "mitre": {
                "id": ["T1110.001"],
                "tactic": ["Credential Access"],
            },
        },
        "data": {
            "srcip":   "185.220.101.47",
            "dstip":   "10.0.0.22",
            "dstport": "22",
            "protocol": "tcp",
        },
        "agent": {"name": "ubuntu-server", "ip": "10.0.0.22"},
    }
    result = _post(alert)
    s1_results.append(result)
    if i == 0:
        print(f"  Alert 0 ->{result}")
    elif i == 51:
        print(f"  Alert 51 ->{result}")

ok1 = sum(1 for r in s1_results if r and r.get("received"))
print(f"  Sent: 52  |  Accepted: {ok1}  |  "
      f"Incident: {s1_results[0].get('incident_ref') if s1_results[0] else 'N/A'}")

time.sleep(1)

# ---------------------------------------------------------------------------
# Scenario 2 -Successful login after brute force (1 alert)
# ---------------------------------------------------------------------------

print(f"\n{CYAN}{BOLD}[Scenario 2/5] Successful SSH Login -1 alert{RESET}")
alert_s2 = {
    "id": f"fake_002_{uuid.uuid4().hex[:8]}",
    "timestamp": _ts(),
    "rule": {
        "id": "5715",
        "level": 3,
        "description": "Successful SSH login",
        "groups": ["authentication_success"],
        "mitre": {"id": ["T1078"], "tactic": ["Initial Access"]},
    },
    "data": {
        "srcip": "185.220.101.47", "dstip": "10.0.0.22",
        "dstport": "22", "protocol": "tcp",
    },
    "agent": {"name": "ubuntu-server", "ip": "10.0.0.22"},
}
r2 = _post(alert_s2)
print(f"  Result ->{r2}")

time.sleep(1)

# ---------------------------------------------------------------------------
# Scenario 3 -Port Scan (1 alert)
# ---------------------------------------------------------------------------

print(f"\n{CYAN}{BOLD}[Scenario 3/5] Port Scan -1 alert{RESET}")
alert_s3 = {
    "id": f"fake_003_{uuid.uuid4().hex[:8]}",
    "timestamp": _ts(),
    "rule": {
        "id": "40101",
        "level": 8,
        "description": "Port scan detected",
        "groups": ["network_scan"],
        "mitre": {"id": ["T1046"], "tactic": ["Discovery"]},
    },
    "data": {
        "srcip": "92.63.197.18", "dstip": "10.0.0.1",
        "dstport": "445", "protocol": "tcp",
    },
    "agent": {"name": "windows-dc", "ip": "10.0.0.1"},
}
r3 = _post(alert_s3)
print(f"  Result ->{r3}")

time.sleep(1)

# ---------------------------------------------------------------------------
# Scenario 4 -C2 Beacon (10 alerts)
# ---------------------------------------------------------------------------

print(f"\n{CYAN}{BOLD}[Scenario 4/5] C2 Beacon -10 alerts{RESET}")
s4_results = []
for i in range(10):
    alert = {
        "id": f"fake_004_{i:03d}_{uuid.uuid4().hex[:6]}",
        "timestamp": _ts(),
        "rule": {
            "id": "87001",
            "level": 11,
            "description": "Possible C2 beacon",
            "groups": ["malware"],
            "mitre": {"id": ["T1071.001"], "tactic": ["Command and Control"]},
        },
        "data": {
            "srcip": "10.0.0.8", "dstip": "172.67.68.5",
            "dstport": "80", "protocol": "tcp",
        },
        "agent": {"name": "workstation-01", "ip": "10.0.0.8"},
    }
    result = _post(alert)
    s4_results.append(result)

ok4 = sum(1 for r in s4_results if r and r.get("received"))
print(f"  Sent: 10  |  Accepted: {ok4}  |  "
      f"Incident: {s4_results[0].get('incident_ref') if s4_results[0] else 'N/A'}")

time.sleep(1)

# ---------------------------------------------------------------------------
# Scenario 5 -Data Exfiltration (1 alert)
# ---------------------------------------------------------------------------

print(f"\n{CYAN}{BOLD}[Scenario 5/5] Data Exfiltration -1 alert{RESET}")
alert_s5 = {
    "id": f"fake_005_{uuid.uuid4().hex[:8]}",
    "timestamp": _ts(),
    "rule": {
        "id": "87002",
        "level": 13,
        "description": "Large outbound data transfer",
        "groups": ["network_anomaly"],
        "mitre": {"id": ["T1041"], "tactic": ["Exfiltration"]},
    },
    "data": {
        "srcip": "10.0.0.22", "dstip": "185.220.101.47",
        "dstport": "443", "protocol": "tcp",
        "size": "245760000",
    },
    "agent": {"name": "ubuntu-server", "ip": "10.0.0.22"},
}
r5 = _post(alert_s5)
print(f"  Result ->{r5}")

# ---------------------------------------------------------------------------
# Wait for DB to settle, then query results
# ---------------------------------------------------------------------------

print(f"\n{YELLOW}Waiting 3 seconds for pipeline to settle...{RESET}")
time.sleep(3)

total_sent     = 52 + 1 + 1 + 10 + 1   # = 65
total_accepted = ok1 + (1 if r2 and r2.get("received") else 0) \
               + (1 if r3 and r3.get("received") else 0) \
               + ok4 \
               + (1 if r5 and r5.get("received") else 0)

# ---------------------------------------------------------------------------
# 1. GET /api/v1/incidents
# ---------------------------------------------------------------------------

print(f"\n{BOLD}[Query 1] GET /api/v1/incidents{RESET}")
pipeline_ok = True
incidents_data = []
try:
    r = requests.get(f"{BASE}/api/v1/incidents", timeout=10)
    body = r.json()
    incidents_data = body.get("incidents", [])
    n_incidents = body.get("count", 0)
    print(f"  Incidents created: {GREEN}{n_incidents}{RESET}")
    for inc in incidents_data[:5]:
        label = inc.get("urgency_label", "?")
        score = inc.get("urgency_score", 0)
        color = GREEN if label in ("CRITICAL", "HIGH") else YELLOW
        print(f"    {color}{inc['incident_ref']}{RESET}  [{label} {score:.1f}]  "
              f"{inc.get('title', '')[:60]}")
except Exception as exc:
    print(f"  {RED}Failed: {exc}{RESET}")
    pipeline_ok = False
    n_incidents  = 0

# ---------------------------------------------------------------------------
# 2. GET /api/v1/incidents/{first_id}
# ---------------------------------------------------------------------------

first_ref = incidents_data[0]["incident_ref"] if incidents_data else None
print(f"\n{BOLD}[Query 2] GET /api/v1/incidents/{first_ref or '<none>'}{RESET}")
if first_ref:
    try:
        r = requests.get(f"{BASE}/api/v1/incidents/{first_ref}", timeout=10)
        inc_detail = r.json()
        print(f"  Ref:            {inc_detail.get('incident_ref')}")
        print(f"  Title:          {inc_detail.get('title', '')[:70]}")
        print(f"  Urgency:        {inc_detail.get('urgency_label')}  "
              f"({inc_detail.get('urgency_score', 0):.1f})")
        print(f"  Alerts:         {inc_detail.get('related_campaign_size')}")
        print(f"  Login success:  {inc_detail.get('has_successful_login')}")
        print(f"  Exfiltration:   {inc_detail.get('is_data_exfiltration')}")
        print(f"  Top reason:     {inc_detail.get('top_reason', '')[:80]}")
    except Exception as exc:
        print(f"  {RED}Failed: {exc}{RESET}")
        pipeline_ok = False
else:
    print(f"  {RED}No incidents to query{RESET}")
    pipeline_ok = False

# ---------------------------------------------------------------------------
# 3. GET /api/v1/incidents/{first_id}/recommend
# ---------------------------------------------------------------------------

print(f"\n{BOLD}[Query 3] GET /api/v1/incidents/{first_ref or '<none>'}/recommend{RESET}")
recommendation_text = ""
if first_ref:
    try:
        r = requests.get(f"{BASE}/api/v1/incidents/{first_ref}/recommend", timeout=10)
        rec = r.json()
        recommendation_text = rec.get("recommendation", "")
        print(f"  Priority: {rec.get('urgency_label')}  Score: {rec.get('urgency_score', 0):.1f}")
        print(f"\n  --- Recommendation (first 600 chars) ---")
        print("  " + recommendation_text[:600].replace("\n", "\n  "))
        print("  ...")
    except Exception as exc:
        print(f"  {RED}Failed: {exc}{RESET}")
        pipeline_ok = False
else:
    print(f"  {RED}No incident to recommend on{RESET}")
    pipeline_ok = False

# ---------------------------------------------------------------------------
# 4. GET /api/v1/dashboard/stats
# ---------------------------------------------------------------------------

print(f"\n{BOLD}[Query 4] GET /api/v1/dashboard/stats{RESET}")
try:
    r = requests.get(f"{BASE}/api/v1/dashboard/stats", timeout=10)
    stats = r.json()
    a = stats.get("alerts", {})
    i = stats.get("incidents", {})
    t = stats.get("top_incident")
    print(f"  Alerts -total: {a.get('total')}  last_24h: {a.get('last_24h')}  "
          f"high_severity: {a.get('high_severity')}")
    print(f"  Incidents -open: {i.get('open')}  critical: {i.get('critical')}  "
          f"high: {i.get('high')}  medium: {i.get('medium')}  low: {i.get('low')}")
    print(f"  With login: {i.get('with_login')}  "
          f"with exfil: {i.get('with_exfil')}  "
          f"avg urgency: {i.get('avg_urgency')}")
    if t:
        print(f"  Top incident: {t.get('ref')} [{t.get('urgency')}]  {t.get('title', '')[:50]}")
except Exception as exc:
    print(f"  {RED}Failed: {exc}{RESET}")
    pipeline_ok = False

# ---------------------------------------------------------------------------
# Final summary
# ---------------------------------------------------------------------------

status_str = f"{GREEN}{BOLD}WORKING{RESET}" if pipeline_ok else f"{RED}{BOLD}FAILED{RESET}"

print(f"\n{'=' * 65}")
print(f"{BOLD}  PIPELINE SUMMARY{RESET}")
print(f"{'=' * 65}")
print(f"  Alerts sent:        {total_sent}")
print(f"  Alerts accepted:    {total_accepted}")
print(f"  Incidents created:  {n_incidents}")
print(f"  Recommendation:     "
      f"{recommendation_text[:200].replace(chr(10), ' ')!r}" if recommendation_text
      else f"  Recommendation:     (none)")
print(f"  Pipeline status:    {status_str}")
print(f"{'=' * 65}\n")

sys.exit(0 if pipeline_ok else 1)
