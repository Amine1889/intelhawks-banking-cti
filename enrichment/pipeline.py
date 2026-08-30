"""
Enrichment Pipeline
===================
Adds MISP, additional threat feed checks, and unified XGBoost IOC scoring
to enrichment results.  Called from the alert processing pipeline for
external IPs.
"""
from __future__ import annotations

import logging

logger = logging.getLogger(__name__)

from enrichment.misp_client import search_misp_ioc
from enrichment.additional_feeds import enrich_ioc_all_feeds


async def enrich_alert_ioc(source_ip: str, enriched: dict) -> dict:
    """
    Add MISP, additional threat feed, and unified IOC score enrichment.
    Returns the updated enriched dict.
    Only called for external (non-RFC1918) IPs.
    """
    if not source_ip:
        return enriched

    # MISP lookup
    try:
        misp_result = await search_misp_ioc(source_ip, "ip-src")
        enriched["misp"]         = misp_result
        enriched["misp_matched"] = misp_result.get("matched", False)
        if misp_result.get("matched"):
            enriched["is_banking_malware"] = (
                enriched.get("is_banking_malware", False)
                or any(
                    "banking" in t.lower() or "financial" in t.lower()
                    for t in misp_result.get("tags", [])
                )
            )
    except Exception as e:
        logger.error("MISP enrichment failed for %s: %s", source_ip, e)
        enriched["misp"]         = {"matched": False, "source": "misp", "error": str(e)}
        enriched["misp_matched"] = False

    # Additional threat feeds
    try:
        additional = await enrich_ioc_all_feeds(ip=source_ip)
        enriched["additional_feeds"] = additional["feeds"]
        enriched["blacklist_hits"]   = additional["blacklist_hits"]
        enriched["blacklisted"]      = additional["blacklisted"]
        enriched["blacklist_count"]  = additional["blacklist_count"]
    except Exception as e:
        logger.error("Additional feeds enrichment failed for %s: %s", source_ip, e)
        enriched["additional_feeds"] = {}
        enriched["blacklist_hits"]   = []
        enriched["blacklisted"]      = False
        enriched["blacklist_count"]  = 0

    # Unified XGBoost + SHAP IOC score
    try:
        from ml.unified_ioc_scorer import get_unified_scorer
        from ml.unified_ioc_features import UnifiedIOCFeatures

        scorer = get_unified_scorer()

        feeds = enriched.get("additional_feeds", {})
        feat = UnifiedIOCFeatures(
            ioc_type_ip                      = 1.0,
            abuseipdb_confidence             = enriched.get("abuseipdb_confidence", 0),
            abuseipdb_report_count           = enriched.get("abuseipdb_reports", 0),
            abuseipdb_days_since_last_report = enriched.get("abuseipdb_days", 365),
            greynoise_classification         = enriched.get("greynoise_class", 0),
            greynoise_riot                   = enriched.get("greynoise_riot", 0),
            is_tor_exit_node                 = float(enriched.get("is_tor", False)),
            is_datacenter_ip                 = float(enriched.get("is_datacenter", False)),
            asn_abuse_rate                   = enriched.get("asn_abuse_rate", 0),
            country_threat_index             = enriched.get("country_risk", 0.35),
            vt_malicious_count               = enriched.get("vt_malicious", 0),
            vt_detection_ratio               = enriched.get("vt_ratio", 0),
            otx_pulse_count                  = enriched.get("otx_pulses", 0),
            blocklist_de_found               = float(
                feeds.get("blocklist_de", {}).get("found", False)
            ),
            cinsscore_found                  = float(
                feeds.get("cinsscore", {}).get("found", False)
            ),
        )
        feat.compute_interactions()

        result = scorer.score(source_ip, feat, ioc_type="ip")
        enriched["ioc_reputation_score"] = result["score"]
        enriched["ioc_severity"]         = result["severity"]
        enriched["ioc_shap_explanation"] = result
    except Exception as e:
        logger.warning("Unified IOC scorer failed for %s: %s", source_ip, e)

    return enriched
