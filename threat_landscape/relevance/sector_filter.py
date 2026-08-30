"""
Smart Relevance Filtering Engine
==================================
Scores every incoming threat item 0-1 and decides:
  >= 0.60 → Show in dashboard  (RELEVANT)
  >= 0.40 → Store but only notify if critical
  <  0.40 → Store silently (searchable, no alert)

Ensures analysts only see threats that matter to their environment.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

SHOW_THRESHOLD = float(os.getenv("MIN_RELEVANCE_SCORE", "0.60"))
NOTIFY_THRESHOLD = 0.40
SECTOR = os.getenv("SECTOR", "banking").lower()
REGION = os.getenv("REGION", "MENA").upper()

# ---------------------------------------------------------------------------
# Tag classification tables
# ---------------------------------------------------------------------------

# Sector relevance — tags → score (0.0-1.0)
SECTOR_TAG_SCORES: dict[str, float] = {
    # Directly banking
    "banking": 1.0,
    "finance": 1.0,
    "financial": 1.0,
    "swift": 1.0,
    "bank": 1.0,
    "fintech": 1.0,
    "payment": 1.0,
    "atm": 1.0,
    "banker": 1.0,
    "bank-trojan": 1.0,
    "financial-sector": 1.0,

    # High cross-sector relevance
    "credential-theft": 0.8,
    "ransomware": 0.8,
    "apt": 0.8,
    "data-exfiltration": 0.8,
    "c2": 0.75,
    "phishing": 0.75,
    "spearphishing": 0.75,

    # Moderate cross-sector
    "malware": 0.6,
    "trojan": 0.6,
    "backdoor": 0.6,
    "general": 0.5,

    # Mostly irrelevant to banking SOC
    "ics": 0.1,
    "scada": 0.1,
    "gaming": 0.05,
    "retail": 0.15,
    "healthcare": 0.20,
}

# Region relevance
REGION_SCORES: dict[str, dict[str, float]] = {
    "MENA": {
        "mena": 1.0, "middle east": 1.0, "arab": 0.9, "gulf": 0.95,
        "saudi": 0.9, "uae": 0.9, "egypt": 0.8,
        "global": 0.7, "worldwide": 0.7,
        "eastern europe": 0.4, "us": 0.3, "europe": 0.5,
    },
    "EU": {
        "europe": 1.0, "eu": 1.0, "western europe": 1.0,
        "global": 0.7, "mena": 0.4,
    },
    "US": {
        "us": 1.0, "north america": 1.0,
        "global": 0.7, "mena": 0.3,
    },
}

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class RelevanceDecision:
    item_id: str
    item_type: str
    relevance_score: float         # 0.0-1.0
    show_in_dashboard: bool
    notify_analyst: bool
    store_silently: bool
    score_breakdown: dict[str, float]

    def disposition(self) -> str:
        if self.show_in_dashboard:
            return "RELEVANT"
        if self.notify_analyst:
            return "NOTIFY_IF_CRITICAL"
        return "SILENT"


# ---------------------------------------------------------------------------
# Score components
# ---------------------------------------------------------------------------

def score_raw_severity(cvss_score: float = 0.0, severity_label: str = "") -> float:
    """Normalise raw threat severity to 0.0-1.0."""
    if cvss_score > 0:
        return min(1.0, cvss_score / 10.0)
    severity_map = {
        "CRITICAL": 1.0,
        "HIGH": 0.75,
        "MEDIUM": 0.50,
        "LOW": 0.25,
        "INFO": 0.10,
    }
    return severity_map.get(severity_label.upper(), 0.40)


def score_asset_match(
    exact_cpe_match: bool = False,
    same_product_family: bool = False,
) -> float:
    """
    Asset match score:
      1.0 — exact CPE match in our inventory
      0.5 — same product family (e.g. Apache but different version)
      0.0 — no match
    """
    if exact_cpe_match:
        return 1.0
    if same_product_family:
        return 0.5
    return 0.0


def score_sector_relevance(tags: list[str]) -> float:
    """Score how relevant this item's tags are to the banking sector."""
    if not tags:
        return 0.3   # unknown → moderate assumption

    scores: list[float] = []
    for tag in tags:
        tag_lower = tag.lower().replace("_", "-").replace(" ", "-")
        # Direct match
        if tag_lower in SECTOR_TAG_SCORES:
            scores.append(SECTOR_TAG_SCORES[tag_lower])
            continue
        # Partial match
        for key, val in SECTOR_TAG_SCORES.items():
            if key in tag_lower or tag_lower in key:
                scores.append(val)
                break

    if not scores:
        return 0.30  # no matching tags found
    return max(scores)   # take the highest-matching tag


def score_environment_match(
    ioc_in_wazuh: bool = False,
    same_asn_as_attacker: bool = False,
    same_country_as_attackers: bool = False,
) -> float:
    """
    How connected is this item to our own environment?
    1.0  — IOC already seen in Wazuh logs (CRITICAL)
    0.7  — same ASN as a known attacker in our incidents
    0.3  — same country as most of our attackers
    0.0  — no connection
    """
    if ioc_in_wazuh:
        return 1.0
    if same_asn_as_attacker:
        return 0.7
    if same_country_as_attackers:
        return 0.3
    return 0.0


def score_exploit_availability(
    exploit_available: bool = False,
    is_kev: bool = False,
) -> float:
    if is_kev:
        return 1.0   # KEV = confirmed active exploitation
    if exploit_available:
        return 0.80
    return 0.0


# ---------------------------------------------------------------------------
# Main scoring function
# ---------------------------------------------------------------------------

def compute_relevance_score(
    item_id: str,
    item_type: str,
    cvss_score: float = 0.0,
    severity_label: str = "MEDIUM",
    tags: list[str] | None = None,
    exact_asset_match: bool = False,
    product_family_match: bool = False,
    ioc_in_wazuh: bool = False,
    same_asn_as_attacker: bool = False,
    same_country_as_attackers: bool = False,
    exploit_available: bool = False,
    is_kev: bool = False,
) -> RelevanceDecision:
    """
    Compute the full relevance score using the weighted formula:

      relevance = (
        severity_score  * 0.25 +
        asset_match     * 0.30 +
        sector_rel      * 0.20 +
        env_match       * 0.15 +
        exploit         * 0.10
      )
    """
    tags = tags or []

    sev = score_raw_severity(cvss_score, severity_label)
    asset = score_asset_match(exact_asset_match, product_family_match)
    sector = score_sector_relevance(tags)
    env = score_environment_match(ioc_in_wazuh, same_asn_as_attacker, same_country_as_attackers)
    exploit = score_exploit_availability(exploit_available, is_kev)

    score = (
        sev    * 0.25
        + asset  * 0.30
        + sector * 0.20
        + env    * 0.15
        + exploit * 0.10
    )
    score = round(min(1.0, score), 4)

    # Override: env match always surfaces (analyst MUST know their env is hit)
    if ioc_in_wazuh:
        score = max(score, 0.90)

    # Override: KEV with asset match always surfaces
    if is_kev and exact_asset_match:
        score = max(score, 0.90)

    show = score >= SHOW_THRESHOLD
    notify = NOTIFY_THRESHOLD <= score < SHOW_THRESHOLD
    silent = score < NOTIFY_THRESHOLD

    return RelevanceDecision(
        item_id=item_id,
        item_type=item_type,
        relevance_score=score,
        show_in_dashboard=show,
        notify_analyst=notify,
        store_silently=silent,
        score_breakdown={
            "severity": round(sev, 3),
            "asset_match": round(asset, 3),
            "sector_relevance": round(sector, 3),
            "environment_match": round(env, 3),
            "exploit_availability": round(exploit, 3),
            "final_score": score,
        },
    )


# ---------------------------------------------------------------------------
# Convenience wrappers for each feed type
# ---------------------------------------------------------------------------

def score_cve_relevance(
    cve_id: str,
    cvss_score: float,
    is_kev: bool,
    exploit_available: bool,
    has_asset_match: bool,
    same_product_family: bool = False,
    tags: list[str] | None = None,
    max_asset_criticality: int = 5,
) -> RelevanceDecision:
    # Boost tags for high-criticality assets
    effective_tags = (tags or []).copy()
    if max_asset_criticality >= 8:
        effective_tags.append("banking")   # DC/firewall = banking-critical

    return compute_relevance_score(
        item_id=cve_id,
        item_type="CVE",
        cvss_score=cvss_score,
        tags=effective_tags,
        exact_asset_match=has_asset_match,
        product_family_match=same_product_family,
        exploit_available=exploit_available,
        is_kev=is_kev,
    )


def score_ioc_relevance(
    ioc_value: str,
    ioc_type: str,
    tags: list[str] | None = None,
    confidence: float = 0.5,
    ioc_in_wazuh: bool = False,
    malware_family: str = "",
) -> RelevanceDecision:
    effective_tags = (tags or []).copy()
    if malware_family:
        effective_tags.append(malware_family.lower())

    return compute_relevance_score(
        item_id=f"{ioc_type}:{ioc_value}",
        item_type="IOC",
        cvss_score=0.0,
        severity_label="HIGH" if confidence >= 0.8 else "MEDIUM",
        tags=effective_tags,
        ioc_in_wazuh=ioc_in_wazuh,
        exploit_available=confidence >= 0.90,
    )


def score_technique_relevance(
    technique_id: str,
    banking_actors: list[str],
    env_match: bool,
    severity_score: int,
    is_new: bool,
) -> RelevanceDecision:
    tags: list[str] = ["apt"] if banking_actors else []
    if is_new:
        tags.append("new-technique")

    return compute_relevance_score(
        item_id=technique_id,
        item_type="TECHNIQUE",
        cvss_score=severity_score,   # reuse as raw severity
        tags=tags,
        ioc_in_wazuh=env_match,
        exact_asset_match=bool(banking_actors),  # treat actor presence as "asset match"
    )
