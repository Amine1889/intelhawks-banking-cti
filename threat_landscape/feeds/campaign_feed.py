"""
Campaign Feed — Active Threat Campaigns (OTX / MISP-compatible)
================================================================
Aggregates OTX pulses into structured campaign objects.
Each campaign groups related IOCs, TTPs, and actor intelligence
into a single actionable report for the dashboard.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from threat_landscape.feeds.ioc_feeds import OTXPulse, IOCRecord, BANKING_OTX_TAGS

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class Campaign:
    campaign_id: str               # pulse_id or derived hash
    name: str
    description: str
    source: str
    tags: list[str]
    malware_families: list[str]
    threat_actors: list[str]
    mitre_ttps: list[str]          # extracted T-IDs from description
    iocs: list[IOCRecord]
    first_seen: datetime
    last_seen: datetime
    target_sectors: list[str]
    target_regions: list[str]
    severity: str                  # CRITICAL / HIGH / MEDIUM
    is_banking_relevant: bool
    region_match: bool             # matches REGION env var
    sector_match: bool             # targets banking

    def to_dict(self) -> dict:
        return {
            "campaign_id": self.campaign_id,
            "name": self.name,
            "description": self.description[:300],
            "source": self.source,
            "tags": self.tags,
            "malware_families": self.malware_families,
            "threat_actors": self.threat_actors,
            "mitre_ttps": self.mitre_ttps,
            "ioc_count": len(self.iocs),
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "target_sectors": self.target_sectors,
            "target_regions": self.target_regions,
            "severity": self.severity,
            "is_banking_relevant": self.is_banking_relevant,
            "region_match": self.region_match,
            "sector_match": self.sector_match,
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

import re
import os

REGION = os.getenv("REGION", "MENA").upper()

_MITRE_PATTERN = re.compile(r"T\d{4}(?:\.\d{3})?")

_REGION_KEYWORDS: dict[str, list[str]] = {
    "MENA": ["mena", "middle east", "arab", "gulf", "saudi", "uae", "egypt", "jordan"],
    "EU": ["europe", "eu ", "western europe"],
    "US": ["united states", "us ", " usa", "north america"],
    "APAC": ["asia", "pacific", "southeast asia", "china", "japan", "korea"],
    "GLOBAL": ["global", "worldwide", "international"],
}

_SECTOR_KEYWORDS = [
    "bank", "finance", "financial", "swift", "payment",
    "atm", "credit", "insurance", "investment",
]

_SEVERITY_MAP = {
    "CRITICAL": ["lazarus", "apt38", "fin7", "evil corp", "apt", "nation-state"],
    "HIGH": ["ransomware", "c2", "command-and-control", "lateral", "exfiltration"],
}


def _extract_ttps(text: str) -> list[str]:
    return list(set(_MITRE_PATTERN.findall(text)))


def _detect_regions(text: str) -> list[str]:
    text_lower = text.lower()
    found: list[str] = []
    for region, keywords in _REGION_KEYWORDS.items():
        if any(kw in text_lower for kw in keywords):
            found.append(region)
    return found or ["unknown"]


def _detect_sectors(tags: list[str], text: str) -> list[str]:
    combined = " ".join(tags).lower() + " " + text.lower()
    sectors: list[str] = []
    for kw in _SECTOR_KEYWORDS:
        if kw in combined:
            sectors.append("financial")
            break
    if "healthcare" in combined:
        sectors.append("healthcare")
    if "energy" in combined or "ics" in combined or "ot" in combined:
        sectors.append("energy/ics")
    if "government" in combined or "public sector" in combined:
        sectors.append("government")
    return sectors or ["general"]


def _compute_severity(pulse: OTXPulse) -> str:
    combined = (pulse.name + " " + pulse.description + " " + " ".join(pulse.tags)).lower()
    for sev, keywords in _SEVERITY_MAP.items():
        if any(kw in combined for kw in keywords):
            return sev
    if len(pulse.iocs) > 100:
        return "HIGH"
    return "MEDIUM"


def _region_match(regions: list[str]) -> bool:
    return REGION in regions or "GLOBAL" in regions


def _sector_match(sectors: list[str]) -> bool:
    return "financial" in sectors


# ---------------------------------------------------------------------------
# Converter
# ---------------------------------------------------------------------------

def otx_pulse_to_campaign(pulse: OTXPulse) -> Campaign:
    """Convert an OTX pulse into a structured Campaign object."""
    combined_text = pulse.name + " " + pulse.description
    ttps = _extract_ttps(combined_text)
    regions = _detect_regions(combined_text)
    sectors = _detect_sectors(pulse.tags, combined_text)
    severity = _compute_severity(pulse)
    is_banking = pulse.is_banking_relevant()

    return Campaign(
        campaign_id=pulse.pulse_id,
        name=pulse.name,
        description=pulse.description,
        source="AlienVault_OTX",
        tags=pulse.tags,
        malware_families=pulse.malware_families,
        threat_actors=pulse.threat_actors,
        mitre_ttps=ttps,
        iocs=pulse.iocs,
        first_seen=pulse.created,
        last_seen=pulse.modified,
        target_sectors=sectors,
        target_regions=regions,
        severity=severity,
        is_banking_relevant=is_banking,
        region_match=_region_match(regions),
        sector_match=_sector_match(sectors),
    )


def build_campaigns_from_pulses(pulses: list[OTXPulse]) -> list[Campaign]:
    """Convert a list of OTX pulses into Campaigns, sorted by severity."""
    if not pulses:
        return []
    campaigns: list[Campaign] = []
    for p in pulses:
        try:
            campaigns.append(otx_pulse_to_campaign(p))
        except Exception as exc:
            logger.debug("Failed to build campaign from pulse %s: %s", getattr(p, "pulse_id", "?"), exc)
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    campaigns.sort(key=lambda c: severity_order.get(c.severity, 3))

    banking_count = sum(1 for c in campaigns if c.is_banking_relevant)
    logger.info(
        "Campaigns built: %d total, %d banking-relevant, %d region-matched",
        len(campaigns),
        banking_count,
        sum(1 for c in campaigns if c.region_match),
    )
    return campaigns
