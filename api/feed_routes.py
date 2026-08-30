"""
Feed Status API
===============
GET /api/v1/feeds/status  — health and last-pull info for every registered feed
"""

from __future__ import annotations

import logging

from fastapi import APIRouter

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/feeds", tags=["feeds"])

_FEED_META = {
    "otx_ioc": {
        "name": "AlienVault OTX",
        "url": "https://otx.alienvault.com/api/v1/pulses/subscribed",
    },
    "ioc_feeds": {
        "name": "IOC Feeds (Emerging Threats / URLhaus / MalwareBazaar)",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
    },
    "otx_campaigns": {
        "name": "OTX Campaign Detection",
        "url": "https://otx.alienvault.com",
    },
    "ioc_matching": {
        "name": "IOC ↔ Wazuh Matching",
        "url": "internal",
    },
    "nvd": {
        "name": "NVD CVE Feed",
        "url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    },
    "cve_matching": {
        "name": "CVE ↔ Asset Matching",
        "url": "internal",
    },
    "cisa_rss": {
        "name": "CISA Advisories RSS",
        "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    },
    "mitre_attack": {
        "name": "MITRE ATT&CK Updates",
        "url": "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
    },
    "technique_matching": {
        "name": "Technique ↔ Alert Matching",
        "url": "internal",
    },
    "asset_sync": {
        "name": "Wazuh Asset Inventory Sync",
        "url": "internal",
    },
    "ml_retrain": {
        "name": "ML Model Retrain (24h)",
        "url": "internal",
    },
}


@router.get("/status")
async def get_feed_status() -> dict:
    """Health and last-pull time for every registered feed."""
    from threat_landscape.scheduler import get_feed_status as _status

    raw = _status()

    feeds: list[dict] = []
    for feed_id, meta in _FEED_META.items():
        info = raw.get(feed_id, {})
        last_run = info.get("last_run")
        success = info.get("success")
        item_count = info.get("item_count", 0)

        # Determine status
        if last_run is None:
            status = "pending"
        elif success is False:
            # Technique matching with 0 matches = no_data, not error
            if feed_id == "technique_matching":
                status = "no_data"
            else:
                status = "error"
        elif feed_id == "ioc_feeds":
            # IOC Feeds: ONLINE if Emerging Threats returned > 0 IOCs
            # (individual sub-feed failure = warning only)
            et_count = raw.get("ioc_feeds", {}).get("item_count", 0)
            status = "ok" if et_count > 0 else "error"
        elif feed_id == "technique_matching" and item_count == 0:
            status = "no_data"
        else:
            status = "ok"

        feeds.append({
            "id": feed_id,
            "name": meta["name"],
            "url": meta["url"],
            "status": status,
            "last_fetch": last_run,
            "ioc_count": item_count,
            "success": success,
        })

    return {"feeds": feeds, "total": len(feeds)}
