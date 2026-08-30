"""
Context Builder — Enrich Threat Items with Full Intelligence Context
=====================================================================
Combines raw feed data with asset info, MITRE mappings, actor profiles,
and relevance scores to build the complete context object used by
the dashboard and alerter.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from threat_landscape.feeds.cve_feed import CVERecord
from threat_landscape.feeds.ioc_feeds import IOCRecord
from threat_landscape.feeds.mitre_feed import MitreTechnique
from threat_landscape.feeds.campaign_feed import Campaign
from threat_landscape.feeds.banking_feed import BANKING_THREAT_ACTORS, get_actor_profile
from threat_landscape.relevance.cve_matcher import CveThreatAlert, Asset
from threat_landscape.relevance.ioc_matcher import IocMatchAlert
from threat_landscape.relevance.technique_matcher import TechniqueThreatAlert
from threat_landscape.relevance.sector_filter import RelevanceDecision

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Panel item — the unified format for the dashboard "Relevant Threat Feed"
# ---------------------------------------------------------------------------

@dataclass
class PanelItem:
    """
    Single item for the dashboard threat feed panel.
    Corresponds to GET /api/v1/landscape/panel
    """
    type: str                      # CVE / IOC_MATCH / TECHNIQUE / CAMPAIGN / ACTOR
    priority: str                  # CRITICAL / HIGH / MEDIUM
    icon: str                      # cve / ioc / mitre / campaign / actor
    title: str
    detail: str
    relevance_score: float
    source: str
    detected_at: datetime

    # Type-specific fields
    affected_assets: list[str] = field(default_factory=list)
    action: str = ""
    cisa_kev: bool = False
    banking_relevance: str = ""
    malware_family: str = ""
    threat_actor: str = ""
    first_seen_in_env: str = ""
    similar_to_your_incidents: list[str] = field(default_factory=list)
    banking_actors: list[str] = field(default_factory=list)
    ttps: list[str] = field(default_factory=list)
    region_match: bool = False
    sector_match: bool = False
    raw_id: str = ""

    def to_dict(self) -> dict:
        d = {
            "type": self.type,
            "priority": self.priority,
            "icon": self.icon,
            "title": self.title,
            "detail": self.detail,
            "relevance_score": round(self.relevance_score, 3),
            "source": self.source,
            "detected_at": self.detected_at.isoformat(),
        }
        if self.affected_assets:
            d["affected_assets"] = self.affected_assets
        if self.action:
            d["action"] = self.action
        if self.cisa_kev:
            d["cisa_kev"] = True
        if self.banking_relevance:
            d["banking_relevance"] = self.banking_relevance
        if self.malware_family:
            d["malware_family"] = self.malware_family
        if self.threat_actor:
            d["threat_actor"] = self.threat_actor
        if self.first_seen_in_env:
            d["first_seen_in_env"] = self.first_seen_in_env
        if self.similar_to_your_incidents:
            d["similar_to_your_incidents"] = self.similar_to_your_incidents
        if self.banking_actors:
            d["banking_actors"] = self.banking_actors
        if self.ttps:
            d["ttps"] = self.ttps
        if self.region_match:
            d["region_match"] = True
        if self.sector_match:
            d["sector_match"] = True
        return d


# ---------------------------------------------------------------------------
# Builder functions (one per threat type)
# ---------------------------------------------------------------------------

def build_cve_panel_item(alert: CveThreatAlert) -> PanelItem:
    asset_ips = [a.ip or a.hostname for a in alert.affected_assets[:5]]
    asset_str = ", ".join(asset_ips)

    title = f"{alert.cve_id}"
    if alert.cvss_score:
        title += f" (CVSS {alert.cvss_score:.1f})"

    # Build detail string
    detail_parts = [f"Affects {len(alert.affected_assets)} asset(s) in your environment"]
    if alert.is_kev:
        detail_parts.append("CISA KEV: ACTIVELY EXPLOITED")
    detail = " — ".join(detail_parts)

    return PanelItem(
        type="CVE",
        priority=alert.priority,
        icon="cve",
        title=title,
        detail=detail,
        relevance_score=alert.relevance_score / 100.0,
        source="NVD / CISA KEV",
        detected_at=alert.detected_at,
        affected_assets=asset_ips,
        action=alert.recommendation,
        cisa_kev=alert.is_kev,
        banking_relevance=alert.banking_note,
        raw_id=alert.cve_id,
    )


def build_ioc_match_panel_item(alert: IocMatchAlert) -> PanelItem:
    age_str = _time_ago(alert.first_seen_in_env) if alert.first_seen_in_env else "unknown"

    if alert.matched_in_environment:
        title = f"[ENV MATCH] {alert.ioc_value} — {alert.malware_family or alert.source_feed}"
        detail = f"Already seen in your network (first observed: {age_str})"
        priority = "CRITICAL"
    else:
        title = f"New IOC: {alert.ioc_value} — {alert.malware_family or alert.source_feed}"
        detail = f"Not yet seen in your environment | Source: {alert.source_feed}"
        priority = alert.severity

    return PanelItem(
        type="IOC_MATCH" if alert.matched_in_environment else "IOC",
        priority=priority,
        icon="ioc",
        title=title,
        detail=detail,
        relevance_score=0.95 if alert.matched_in_environment else alert.confidence * 0.6,
        source=alert.source_feed,
        detected_at=alert.detected_at,
        malware_family=alert.malware_family,
        threat_actor=alert.threat_actor,
        first_seen_in_env=age_str if alert.matched_in_environment else "",
        banking_actors=_get_actors_for_malware(alert.malware_family),
        ttps=_get_ttps_for_malware(alert.malware_family),
        raw_id=f"{alert.ioc_type}:{alert.ioc_value}",
    )


def build_technique_panel_item(alert: TechniqueThreatAlert) -> PanelItem:
    actor_str = ", ".join(alert.banking_sector_actors[:3]) if alert.banking_sector_actors else "unknown actors"
    title = f"{alert.technique_id} — {alert.technique_name}"
    detail = f"Used by {actor_str} in banking campaigns" if alert.banking_sector_actors else alert.detection_suggestion[:120]

    return PanelItem(
        type="TECHNIQUE",
        priority="HIGH" if alert.severity_score >= 7 else "MEDIUM",
        icon="mitre",
        title=title,
        detail=detail,
        relevance_score=alert.relevance_score,
        source="MITRE ATT&CK",
        detected_at=alert.detected_at,
        similar_to_your_incidents=alert.similar_incidents[:5],
        banking_actors=alert.banking_sector_actors,
        ttps=[alert.technique_id],
        raw_id=alert.technique_id,
    )


def build_campaign_panel_item(campaign: Campaign) -> PanelItem:
    actor_str = ", ".join(campaign.threat_actors[:2]) if campaign.threat_actors else "unknown"
    title = f"Active campaign: {campaign.name}"

    detail_parts: list[str] = []
    if campaign.target_regions:
        detail_parts.append(f"Targeting {', '.join(campaign.target_regions[:2])} region")
    if campaign.malware_families:
        detail_parts.append(f"malware: {', '.join(campaign.malware_families[:2])}")
    detail = " | ".join(detail_parts) or campaign.description[:150]

    return PanelItem(
        type="CAMPAIGN",
        priority=campaign.severity,
        icon="campaign",
        title=title,
        detail=detail,
        relevance_score=0.80 if campaign.is_banking_relevant else 0.55,
        source=campaign.source,
        detected_at=campaign.last_seen,
        threat_actor=actor_str,
        banking_actors=campaign.threat_actors,
        ttps=campaign.mitre_ttps[:5],
        region_match=campaign.region_match,
        sector_match=campaign.sector_match,
        banking_relevance="Active in financial sector campaigns" if campaign.is_banking_relevant else "",
        raw_id=campaign.campaign_id,
    )


# ---------------------------------------------------------------------------
# Panel ordering
# ---------------------------------------------------------------------------

_SORT_ORDER = {
    "IOC_MATCH": 0,    # Already in your env — most urgent
    "CVE": 1,          # Asset match
    "TECHNIQUE": 2,    # Incident similarity
    "CAMPAIGN": 3,     # Sector / region
    "IOC": 4,
    "ACTOR": 5,
}

_PRIORITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def sort_panel_items(items: list[PanelItem]) -> list[PanelItem]:
    """
    Sort order:
      1. IOC_MATCH (already in your env) — always first
      2. Then by CRITICAL > HIGH > MEDIUM
      3. Then by type order
      4. Then by relevance score descending
    """
    return sorted(
        items,
        key=lambda x: (
            _SORT_ORDER.get(x.type, 99),
            _PRIORITY_ORDER.get(x.priority, 4),
            -x.relevance_score,
        ),
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _time_ago(dt: datetime | None) -> str:
    if not dt:
        return "unknown"
    delta = datetime.now(timezone.utc) - (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))
    hours = delta.total_seconds() / 3600
    if hours < 1:
        mins = int(delta.total_seconds() / 60)
        return f"{mins}m ago"
    if hours < 24:
        return f"{int(hours)}h ago"
    days = int(hours / 24)
    return f"{days}d ago"


_MALWARE_TO_ACTOR: dict[str, list[str]] = {
    "trickbot": ["TA505"],
    "emotet": ["TA542"],
    "qakbot": ["TA570"],
    "dridex": ["Evil Corp"],
    "carbanak": ["FIN7"],
    "cobalt strike": ["Cobalt Group", "FIN7"],
    "lazarus": ["Lazarus Group"],
}

_MALWARE_TO_TTPS: dict[str, list[str]] = {
    "trickbot": ["T1566", "T1204", "T1055"],
    "emotet": ["T1566.001", "T1204.002", "T1071"],
    "qakbot": ["T1566", "T1059", "T1071"],
    "dridex": ["T1566", "T1204", "T1055", "T1071"],
}


def _get_actors_for_malware(family: str) -> list[str]:
    return _MALWARE_TO_ACTOR.get(family.lower(), [])


def _get_ttps_for_malware(family: str) -> list[str]:
    return _MALWARE_TO_TTPS.get(family.lower(), [])
