"""
IOC Enrichment API
==================
GET /api/v1/ioc/enrich?ip=<value>  — enrich an IP/domain/hash
GET /api/v1/ioc/recent             — recent enrichment lookups
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from collections import deque

import httpx
from fastapi import APIRouter, HTTPException, Query, Request
from typing import Optional

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/ioc", tags=["ioc"])

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
OTX_API_KEY       = os.getenv("OTX_API_KEY", "")

# In-memory recent-lookups ring buffer (survives across requests in same process)
_recent: deque[dict] = deque(maxlen=50)


# ---------------------------------------------------------------------------
# GET /api/v1/ioc/enrich
# ---------------------------------------------------------------------------

@router.get("/enrich")
async def enrich_ioc(
    ip:       Optional[str] = Query(None, description="IP address to enrich (legacy param)"),
    ioc:      Optional[str] = Query(None, description="IP, domain, URL, or file hash to enrich"),
    ioc_type: str           = Query("ip", description="IOC type: ip | url | hash"),
) -> dict:
    """Multi-source IOC enrichment: GeoIP, AbuseIPDB, OTX, GreyNoise + unified XGBoost score."""
    raw_value = ioc or ip or ""
    value = raw_value.strip()
    if not value:
        raise HTTPException(status_code=422, detail="Provide ?ip= or ?ioc= parameter")

    # Auto-detect ioc_type when caller does not specify
    if ioc_type == "ip":
        parts = value.split(".")
        looks_like_ip = len(parts) == 4 and all(p.isdigit() for p in parts)
        if not looks_like_ip:
            # 64-char hex → likely SHA-256 hash; anything with / or ?  → URL
            if len(value) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in value):
                ioc_type = "hash"
            elif "/" in value or value.startswith("http"):
                ioc_type = "url"

    # Parallel enrichment — each source is best-effort
    geo_data: dict = {}
    abuse_data: dict = {}
    otx_data: dict = {}
    greynoise_data: dict = {}
    threat_score = 0.0

    async with httpx.AsyncClient(timeout=10.0) as client:
        # 1. GeoIP (ip-api.com — free, no key)
        try:
            r = await client.get(
                f"http://ip-api.com/json/{value}",
                params={"fields": "status,country,countryCode,city,org,isp,as,lat,lon,query"},
            )
            if r.status_code == 200:
                d = r.json()
                if d.get("status") == "success":
                    geo_data = {
                        "country_name": d.get("country", ""),
                        "country":      d.get("country", ""),
                        "city":         d.get("city", ""),
                        "asn":          d.get("as", ""),
                        "org":          d.get("org", ""),
                        "isp":          d.get("isp", ""),
                        "latitude":     d.get("lat"),
                        "longitude":    d.get("lon"),
                    }
        except Exception as exc:
            logger.debug("GeoIP lookup failed for %s: %s", value, exc)

        # 2. AbuseIPDB
        if ABUSEIPDB_API_KEY:
            try:
                r = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": value, "maxAgeInDays": 90},
                    headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                )
                if r.status_code == 200:
                    d = r.json().get("data", {})
                    abuse_score = int(d.get("abuseConfidenceScore", 0))
                    abuse_data = {
                        "score":         abuse_score,
                        "total_reports": d.get("totalReports", 0),
                        "last_reported": d.get("lastReportedAt", ""),
                        "isp":           d.get("isp", ""),
                        "country_code":  d.get("countryCode", ""),
                        "usage_type":    d.get("usageType", ""),
                        "is_tor":        d.get("isTor", False),
                    }
                    threat_score = max(threat_score, abuse_score)
            except Exception as exc:
                logger.debug("AbuseIPDB lookup failed for %s: %s", value, exc)

        # 3. AlienVault OTX
        if OTX_API_KEY:
            try:
                r = await client.get(
                    f"https://otx.alienvault.com/api/v1/indicators/IPv4/{value}/general",
                    headers={"X-OTX-API-KEY": OTX_API_KEY},
                )
                if r.status_code == 200:
                    d = r.json()
                    pulse_count = d.get("pulse_info", {}).get("count", 0)
                    families = list({
                        f
                        for p in d.get("pulse_info", {}).get("pulses", [])
                        for f in p.get("malware_families", [])
                    })
                    otx_data = {
                        "pulse_count":      pulse_count,
                        "malware_families": families[:5],
                        "threat_score":     min(100, pulse_count * 10),
                        "first_seen":       d.get("first_seen", ""),
                        "last_seen":        d.get("last_seen", ""),
                    }
                    if pulse_count > 0:
                        threat_score = max(threat_score, min(100, pulse_count * 10))
            except Exception as exc:
                logger.debug("OTX lookup failed for %s: %s", value, exc)

        # 4. GreyNoise Community (free, unauthenticated)
        try:
            r = await client.get(
                f"https://api.greynoise.io/v3/community/{value}",
                headers={"Accept": "application/json"},
            )
            if r.status_code == 200:
                d = r.json()
                greynoise_data = {
                    "classification": d.get("classification", "unknown"),
                    "name":           d.get("name", ""),
                    "tags":           d.get("tags", []),
                    "last_seen":      d.get("last_seen", ""),
                    "noise":          d.get("noise", False),
                    "riot":           d.get("riot", False),
                }
                if d.get("classification") == "malicious":
                    threat_score = max(threat_score, 70.0)
        except Exception as exc:
            logger.debug("GreyNoise lookup failed for %s: %s", value, exc)

    # MISP and additional feed enrichment (external IPs only)
    import asyncio
    misp_result    = {}
    additional_agg = {"feeds": {}, "blacklist_hits": [], "blacklisted": False, "blacklist_count": 0}
    is_ip = all(c.isdigit() or c == "." for c in value.split(".")[:4]) and len(value.split(".")) == 4

    if is_ip:
        try:
            from enrichment.misp_client import search_misp_ioc
            from enrichment.additional_feeds import enrich_ioc_all_feeds
            misp_result, additional_agg = await asyncio.gather(
                search_misp_ioc(value, "ip-src"),
                enrich_ioc_all_feeds(ip=value),
                return_exceptions=True,
            )
            if isinstance(misp_result, Exception):
                misp_result = {"matched": False, "source": "misp", "error": str(misp_result)}
            if isinstance(additional_agg, Exception):
                additional_agg = {"feeds": {}, "blacklist_hits": [], "blacklisted": False, "blacklist_count": 0}
        except Exception as exc:
            logger.debug("Extended enrichment failed: %s", exc)

    # URL enrichment — URLhaus lookup
    urlhaus_data: dict = {}
    if ioc_type == "url":
        try:
            async with httpx.AsyncClient(timeout=10.0) as uh_client:
                r = await uh_client.post(
                    "https://urlhaus-api.abuse.ch/v1/url/",
                    json={"url": value},
                    headers={"Content-Type": "application/json"},
                )
                if r.status_code == 200:
                    d = r.json()
                    if d.get("query_status") == "is_listed":
                        urlhaus_data = {
                            "threat":       d.get("threat", ""),
                            "url_status":   d.get("url_status", ""),
                            "tags":         d.get("tags", []),
                            "date_added":   d.get("date_added", ""),
                            "blacklisted":  True,
                        }
                        threat_score = max(threat_score, 85.0)
        except Exception as exc:
            logger.debug("URLhaus lookup failed for %s: %s", value, exc)

    # Hash enrichment — MalwareBazaar lookup
    bazaar_data: dict = {}
    if ioc_type == "hash":
        try:
            async with httpx.AsyncClient(timeout=10.0) as mb_client:
                r = await mb_client.post(
                    "https://mb-api.abuse.ch/api/v1/",
                    data={"query": "get_info", "hash": value},
                )
                if r.status_code == 200:
                    d = r.json()
                    if d.get("query_status") == "hash_found" and d.get("data"):
                        sample = d["data"][0]
                        bazaar_data = {
                            "file_name":      sample.get("file_name", ""),
                            "file_type":      sample.get("file_type", ""),
                            "signature":      sample.get("signature", ""),
                            "tags":           sample.get("tags", []),
                            "first_seen":     sample.get("first_seen", ""),
                            "last_seen":      sample.get("last_seen", ""),
                            "delivery_method": sample.get("delivery_method", ""),
                        }
                        threat_score = max(threat_score, 90.0)
        except Exception as exc:
            logger.debug("MalwareBazaar lookup failed for %s: %s", value, exc)

    # Unified XGBoost + SHAP score
    unified_score: dict = {}
    try:
        from ml.unified_ioc_scorer import get_unified_scorer
        from ml.unified_ioc_features import UnifiedIOCFeatures

        scorer = get_unified_scorer()
        feeds_for_scorer = (
            additional_agg.get("feeds", {})
            if isinstance(additional_agg, dict) else {}
        )

        if ioc_type == "ip":
            abuse_conf = abuse_data.get("score", 0) if isinstance(abuse_data, dict) else 0
            feat = UnifiedIOCFeatures(
                ioc_type_ip              = 1.0,
                abuseipdb_confidence     = float(abuse_conf),
                abuseipdb_report_count   = float(
                    abuse_data.get("total_reports", 0)
                    if isinstance(abuse_data, dict) else 0
                ),
                greynoise_classification = (
                    2.0 if greynoise_data.get("classification") == "malicious"
                    else 1.0 if greynoise_data.get("classification") == "suspicious"
                    else 0.0
                ),
                greynoise_riot           = float(greynoise_data.get("riot", False)),
                is_tor_exit_node         = float(
                    abuse_data.get("is_tor", False)
                    if isinstance(abuse_data, dict) else False
                ),
                vt_malicious_count       = 0.0,
                otx_pulse_count          = float(otx_data.get("pulse_count", 0)),
                blocklist_de_found       = float(
                    feeds_for_scorer.get("blocklist_de", {}).get("found", False)
                ),
                cinsscore_found          = float(
                    feeds_for_scorer.get("cinsscore", {}).get("found", False)
                ),
            )
        elif ioc_type == "url":
            from ml.datasets.download_real_data import _url_features
            url_feats = _url_features(value)
            feat = UnifiedIOCFeatures(
                ioc_type_url             = 1.0,
                url_has_ip_in_host       = url_feats.get("url_has_ip_in_host", 0),
                url_path_depth           = url_feats.get("url_path_depth", 0),
                url_suspicious_keywords  = url_feats.get("url_suspicious_keywords", 0),
                url_is_https             = url_feats.get("url_is_https", 0),
                url_domain_length        = url_feats.get("url_domain_length", 0),
                url_tld_risk             = url_feats.get("url_tld_risk", 0.3),
            )
        else:  # hash
            feat = UnifiedIOCFeatures(
                ioc_type_hash       = 1.0,
                vt_malicious_count  = 50.0 if bazaar_data else 0.0,
            )

        feat.compute_interactions()
        unified_score = scorer.score(value, feat, ioc_type=ioc_type)
        # Prefer unified score over heuristic threat_score
        threat_score = max(threat_score, unified_score["score"])
    except Exception as exc:
        logger.debug("Unified scorer unavailable: %s", exc)

    # Determine recommended action
    ioc_noun = {"url": "URL", "hash": "File hash"}.get(ioc_type, "IP")
    if threat_score >= 80:
        action = f"BLOCK — High-confidence malicious {ioc_noun}. Block at perimeter firewall immediately."
    elif threat_score >= 50:
        action = f"INVESTIGATE — Suspicious activity detected. Review connections and monitor."
    elif threat_score >= 20:
        action = f"MONITOR — Low-level threat signals. Add to watchlist."
    else:
        action = f"CLEAN — No significant threat signals detected."

    feeds_data = additional_agg.get("feeds", {}) if isinstance(additional_agg, dict) else {}

    result = {
        "ip":       value,
        "ioc":      value,
        "ioc_type": ioc_type,
        "threat_score": round(threat_score, 1),
        "score":        round(threat_score, 1),
        "recommended_action": action,
        "enrichment": {
            "geo":         geo_data,
            "abuseipdb":   abuse_data,
            "otx":         otx_data,
            "alienvault":  otx_data,
            "greynoise":   greynoise_data,
            "urlhaus":     urlhaus_data,
            "bazaar":      bazaar_data,
        },
        "misp":           misp_result if isinstance(misp_result, dict) else {},
        "blocklist_de":   feeds_data.get("blocklist_de", {}),
        "cinsscore":      feeds_data.get("cinsscore", {}),
        "sdhield":        feeds_data.get("sdhield", {}),
        "ransomware":     feeds_data.get("ransomware_tracker", {}),
        "blacklist_hits": additional_agg.get("blacklist_hits", []) if isinstance(additional_agg, dict) else [],
        "looked_up_at":   datetime.now(timezone.utc).isoformat(),
        "wazuh_matches":  [],
        "unified_score":  unified_score,
    }

    # Store in recent-lookups ring buffer
    _tags: set[str] = set()
    if greynoise_data.get("classification") == "malicious":
        _tags.add("malicious")
    _tags.update(otx_data.get("malware_families", [])[:2])
    if urlhaus_data.get("threat"):
        _tags.add(urlhaus_data["threat"])
    if bazaar_data.get("signature"):
        _tags.add(bazaar_data["signature"])
    _recent.appendleft({
        "ip":           value,
        "ioc":          value,
        "ioc_type":     ioc_type,
        "country":      geo_data.get("country_name", ""),
        "score":        round(threat_score, 1),
        "tags":         list(_tags),
        "looked_up_at": result["looked_up_at"],
    })

    return result


# ---------------------------------------------------------------------------
# GET /api/v1/ioc/recent
# ---------------------------------------------------------------------------

@router.get("/recent")
async def recent_lookups() -> list:
    """Return the last 10 enriched IOCs (in-memory ring buffer)."""
    return list(_recent)[:10]
