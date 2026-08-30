"""
CVE Matcher — Match CVEs against YOUR asset inventory
=======================================================
For each new CVE, check whether any asset in tip_assets is vulnerable.
Only surfaces CVEs with relevance_score >= 50.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import asyncpg

from threat_landscape.feeds.cve_feed import CVERecord

logger = logging.getLogger(__name__)

DB_DSN = os.getenv("DATABASE_URL", "postgresql://tip_user:tip_pass@localhost:5432/tip_db")

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class Asset:
    ip: str
    hostname: str
    os: str
    os_version: str
    services: list[dict]      # [{"port": 22, "service": "openssh", "version": "8.2"}]
    packages: list[dict]      # [{"name": "openssl", "version": "1.1.1k"}]
    criticality: int          # 1-10
    asset_type: str           # server/workstation/dc/firewall
    wazuh_agent_id: str = ""

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "os": self.os,
            "criticality": self.criticality,
            "asset_type": self.asset_type,
        }


@dataclass
class CveThreatAlert:
    cve_id: str
    description: str
    cvss_score: float
    is_kev: bool
    exploit_available: bool
    attack_vector: str
    affected_assets: list[Asset]
    relevance_score: float
    recommendation: str
    banking_note: str
    detected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    priority: str = ""     # CRITICAL / HIGH / MEDIUM

    def to_dict(self) -> dict:
        return {
            "cve_id": self.cve_id,
            "description": self.description[:300],
            "cvss_score": self.cvss_score,
            "is_kev": self.is_kev,
            "exploit_available": self.exploit_available,
            "attack_vector": self.attack_vector,
            "affected_assets": [a.to_dict() for a in self.affected_assets],
            "affected_asset_count": len(self.affected_assets),
            "relevance_score": round(self.relevance_score, 1),
            "recommendation": self.recommendation,
            "banking_note": self.banking_note,
            "priority": self.priority,
            "detected_at": self.detected_at.isoformat(),
        }


# ---------------------------------------------------------------------------
# CPE matching
# ---------------------------------------------------------------------------

# Banking-targeted CVE keywords (for banking_note generation)
BANKING_CVE_KEYWORDS = {
    "outlook", "exchange", "swift", "payment", "banking",
    "active directory", "kerberos", "ldap", "smb", "rdp",
    "vpn", "citrix", "fortinet", "pulse secure",
}

# Products commonly found in banking environments
BANKING_CRITICAL_PRODUCTS = {
    "microsoft_exchange_server", "microsoft_outlook",
    "active_directory", "windows_server",
    "cisco_asa", "fortinet_fortigate",
    "citrix_adc", "pulse_connect_secure",
    "oracle_weblogic", "apache_tomcat",
    "openssl", "openssh",
}


def _cpe_to_parts(cpe: str) -> dict[str, str]:
    """Parse CPE 2.3 URI into component dict."""
    parts = cpe.split(":")
    if len(parts) < 6:
        return {}
    return {
        "part": parts[2],       # a=application, o=os, h=hardware
        "vendor": parts[3],
        "product": parts[4],
        "version": parts[5],
    }


def _version_matches(cpe_version: str, asset_version: str) -> bool:
    """
    Check if asset_version falls within CVE-affected range.
    Simplified: exact match, wildcard, or prefix match.
    """
    if cpe_version in ("*", "-", "ANY"):
        return True
    if not asset_version:
        return False
    # Normalise for comparison
    cpe_v = cpe_version.lower().strip()
    asset_v = asset_version.lower().strip()
    return cpe_v == asset_v or asset_v.startswith(cpe_v.rstrip("*"))


def _product_matches_service(cpe_product: str, cpe_vendor: str, service: dict) -> bool:
    """Check if a CPE product matches an asset service."""
    svc_name = (service.get("service") or service.get("name") or "").lower()
    svc_version = service.get("version") or ""
    cpe_prod = cpe_product.lower()
    cpe_vend = cpe_vendor.lower()

    # Product name match
    if cpe_prod in svc_name or svc_name in cpe_prod:
        return _version_matches(service.get("cpe_version", "*"), svc_version)

    # Vendor match on service name
    if cpe_vend in svc_name:
        return True

    return False


def _product_matches_package(cpe_product: str, cpe_vendor: str, package: dict) -> bool:
    """Check if a CPE product matches an installed package."""
    pkg_name = (package.get("name") or "").lower()
    pkg_version = package.get("version") or ""
    cpe_prod = cpe_product.lower().replace("_", " ").replace("-", " ")
    pkg_clean = pkg_name.replace("-", " ").replace("_", " ")

    if cpe_prod in pkg_clean or pkg_clean in cpe_prod:
        return _version_matches("*", pkg_version)   # version check simplified

    return False


def match_cve_to_asset(cve: CVERecord, asset: Asset) -> bool:
    """Return True if this CVE affects this asset."""
    if not cve.cpe_strings:
        # No CPE data: fallback to keyword matching on description
        desc_lower = cve.description.lower()
        os_lower = (asset.os or "").lower()
        return any(kw in desc_lower and kw in os_lower for kw in ["windows", "linux", "ubuntu", "centos"])

    for cpe in cve.cpe_strings:
        parts = _cpe_to_parts(cpe)
        if not parts:
            continue
        vendor = parts.get("vendor", "")
        product = parts.get("product", "")

        # Check services
        for service in (asset.services or []):
            if _product_matches_service(product, vendor, service):
                return True

        # Check packages
        for package in (asset.packages or []):
            if _product_matches_package(product, vendor, package):
                return True

        # Check OS
        os_lower = (asset.os or "").lower()
        if vendor.lower() in os_lower or product.lower() in os_lower:
            return True

    return False


# ---------------------------------------------------------------------------
# Relevance scoring
# ---------------------------------------------------------------------------

def compute_cve_relevance(
    cve: CVERecord,
    matched_assets: list[Asset],
) -> float:
    """
    Compute CVE relevance score 0-100 for the banking SOC dashboard.
    Only surfaces items >= 50.
    """
    if not matched_assets:
        return 0.0

    score = cve.cvss_score * 10               # 0-100 base
    if cve.is_in_cisa_kev:
        score += 30
    if cve.exploit_available:
        score += 20

    max_criticality = max(a.criticality for a in matched_assets)
    if max_criticality >= 8:
        score += 15
    elif max_criticality >= 6:
        score += 8

    # Banking environment bonus
    desc_lower = cve.description.lower()
    if any(kw in desc_lower for kw in BANKING_CVE_KEYWORDS):
        score += 10

    # Critical infrastructure asset bonus (DC, firewall)
    if any(a.asset_type in ("dc", "firewall") for a in matched_assets):
        score += 10

    return min(100.0, score)


def _generate_recommendation(cve: CVERecord, assets: list[Asset]) -> str:
    asset_list = ", ".join(a.ip or a.hostname for a in assets[:5])
    if len(assets) > 5:
        asset_list += f" (+{len(assets)-5} more)"

    if cve.is_in_cisa_kev:
        urgency = "IMMEDIATE — CISA confirmed active exploitation"
    elif cve.cvss_score >= 9.0:
        urgency = "URGENT — Critical CVSS score"
    else:
        urgency = "HIGH — Apply patch soon"

    return (
        f"[{urgency}] Patch {cve.affected_product or cve.cve_id} on: {asset_list}. "
        f"CVSS {cve.cvss_score:.1f} | Attack vector: {cve.attack_vector}"
    )


def _banking_note(cve: CVERecord) -> str:
    desc_lower = cve.description.lower()
    notes: list[str] = []

    if "outlook" in desc_lower or "exchange" in desc_lower:
        notes.append("Actively exploited in phishing campaigns targeting financial institutions")
    if "active directory" in desc_lower or "kerberos" in desc_lower:
        notes.append("Enables privilege escalation — critical for banking AD environments")
    if "rdp" in desc_lower or "remote desktop" in desc_lower:
        notes.append("RDP exploitation is a primary initial access vector in banking ransomware attacks")
    if "vpn" in desc_lower or "fortinet" in desc_lower or "pulse" in desc_lower:
        notes.append("VPN exploits are heavily used by APT groups targeting banking sector")

    if notes:
        return "Banking sector note: " + "; ".join(notes)
    return ""


def _priority_label(relevance: float, is_kev: bool) -> str:
    if is_kev or relevance >= 90:
        return "CRITICAL"
    if relevance >= 70:
        return "HIGH"
    if relevance >= 50:
        return "MEDIUM"
    return "LOW"


# ---------------------------------------------------------------------------
# Main matcher (uses DB)
# ---------------------------------------------------------------------------

class CVEMatcher:
    """
    Matches CVEs against the tip_assets PostgreSQL table.
    Call run_matching() during scheduled feed processing.
    """

    def __init__(self) -> None:
        self._pool: asyncpg.Pool | None = None

    async def _get_pool(self) -> asyncpg.Pool:
        if self._pool is None:
            self._pool = await asyncpg.create_pool(DB_DSN, min_size=1, max_size=5)
        return self._pool

    async def load_assets(self) -> list[Asset]:
        """Load all assets from the PostgreSQL tip_assets table."""
        pool = await self._get_pool()
        try:
            rows = await pool.fetch(
                "SELECT ip, hostname, os, os_version, services, packages, "
                "criticality, asset_type, wazuh_agent_id FROM tip_assets"
            )
            assets: list[Asset] = []
            for row in rows:
                import json
                services = row["services"] or []
                packages = row["packages"] or []
                if isinstance(services, str):
                    services = json.loads(services)
                if isinstance(packages, str):
                    packages = json.loads(packages)
                assets.append(Asset(
                    ip=row["ip"] or "",
                    hostname=row["hostname"] or "",
                    os=row["os"] or "",
                    os_version=row["os_version"] or "",
                    services=services,
                    packages=packages,
                    criticality=row["criticality"] or 5,
                    asset_type=row["asset_type"] or "workstation",
                    wazuh_agent_id=row["wazuh_agent_id"] or "",
                ))
            logger.info("Loaded %d assets from tip_assets", len(assets))
            return assets
        except Exception as exc:
            logger.error("Failed to load assets: %s", exc)
            return []

    async def match_cves(self, cves: list[CVERecord]) -> list[CveThreatAlert]:
        """
        Match a list of CVE records against all assets.
        Returns only alerts with relevance >= 50.
        """
        assets = await self.load_assets()
        if not assets:
            logger.warning("No assets loaded — CVE matching skipped")
            return []

        alerts: list[CveThreatAlert] = []
        for cve in cves:
            matched = [a for a in assets if match_cve_to_asset(cve, a)]
            if not matched:
                continue

            relevance = compute_cve_relevance(cve, matched)
            if relevance < 50:
                continue

            alert = CveThreatAlert(
                cve_id=cve.cve_id,
                description=cve.description,
                cvss_score=cve.cvss_score,
                is_kev=cve.is_in_cisa_kev,
                exploit_available=cve.exploit_available,
                attack_vector=cve.attack_vector,
                affected_assets=matched,
                relevance_score=relevance,
                recommendation=_generate_recommendation(cve, matched),
                banking_note=_banking_note(cve),
                priority=_priority_label(relevance, cve.is_in_cisa_kev),
            )
            alerts.append(alert)

        alerts.sort(key=lambda a: -(a.is_kev * 100 + a.relevance_score))
        logger.info(
            "CVE matching: %d CVEs → %d relevant alerts (threshold: 50)",
            len(cves), len(alerts),
        )
        return alerts

    async def store_alerts(self, alerts: list[CveThreatAlert]) -> None:
        """Upsert CVE threat alerts into threat_landscape_items table."""
        if not alerts:
            return
        pool = await self._get_pool()
        import json
        for alert in alerts:
            try:
                await pool.execute(
                    """
                    INSERT INTO threat_landscape_items
                        (item_type, item_id, title, description, severity, cvss_score,
                         source_feed, published_at, ingested_at, relevance_score,
                         is_relevant, is_matched_in_env, affected_assets,
                         banking_sector_tags, raw_data)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
                    ON CONFLICT (item_type, item_id) DO UPDATE
                        SET relevance_score = EXCLUDED.relevance_score,
                            affected_assets = EXCLUDED.affected_assets,
                            ingested_at = EXCLUDED.ingested_at
                    """,
                    "CVE", alert.cve_id,
                    f"{alert.cve_id} (CVSS {alert.cvss_score:.1f})",
                    alert.description[:500],
                    alert.priority,
                    alert.cvss_score,
                    "NVD",
                    alert.detected_at,
                    datetime.now(timezone.utc),
                    alert.relevance_score,
                    True,
                    True,
                    json.dumps([a.to_dict() for a in alert.affected_assets]),
                    json.dumps({"is_kev": alert.is_kev, "banking_note": alert.banking_note}),
                    json.dumps(alert.to_dict()),
                )
            except Exception as exc:
                logger.error("Failed to store CVE alert %s: %s", alert.cve_id, exc)
