"""
Feed 1 — CVE / Vulnerability Feed (CTI-upgraded)
==================================================
Pulls CVEs from NVD (NIST) and CISA KEV (Known Exploited Vulnerabilities).
Now runs every 15 minutes for the CTI pipeline.
Stores full context into cti_vulnerabilities table.

Backward-compatible: still exports pull_cves_with_kev_flag() for the
old landscape pipeline.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

logger = logging.getLogger(__name__)

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

MIN_CVSS   = float(os.getenv("MIN_CVSS_SCORE", "7.0"))
NVD_API_KEY = os.getenv("NVD_API_KEY", "")

# Reference URL classification patterns
_REF_PATCH_KEYWORDS    = ["patch", "fix", "update", "advisory", "security", "release", "hotfix"]
_REF_POC_KEYWORDS      = ["github.com", "exploit", "poc", "proof-of-concept"]
_REF_ADVISORY_KEYWORDS = ["advisory", "vendor", "bulletin", "alert"]


# ---------------------------------------------------------------------------
# Data classes (backward-compatible)
# ---------------------------------------------------------------------------

@dataclass
class CVERecord:
    cve_id:           str
    description:      str
    cvss_score:       float
    cvss_vector:      str
    attack_vector:    str
    affected_vendor:  str
    affected_product: str
    affected_version: str
    cpe_strings:      list[str]
    published_date:   datetime
    modified_date:    datetime
    is_in_cisa_kev:   bool = False
    exploit_available: bool = False
    # Extended fields for CTI pipeline
    title:               str = ""
    cvss_v3_severity:    str = ""
    attack_complexity:   str = ""
    privileges_required: str = ""
    user_interaction:    str = ""
    affected_products:   list[str] = field(default_factory=list)
    references:          list[dict] = field(default_factory=list)
    patch_url:           str | None = None
    patch_available:     bool = False
    source_raw: dict = field(default_factory=dict, repr=False)

    def to_dict(self) -> dict:
        return {
            "cve_id":            self.cve_id,
            "title":             self.title or self.cve_id,
            "description":       self.description,
            "cvss_v3_score":     self.cvss_score,
            "cvss_v3_vector":    self.cvss_vector,
            "cvss_v3_severity":  self.cvss_v3_severity,
            "attack_vector":     self.attack_vector,
            "attack_complexity": self.attack_complexity,
            "privileges_required": self.privileges_required,
            "user_interaction":  self.user_interaction,
            "affected_vendor":   self.affected_vendor,
            "affected_product":  self.affected_product,
            "affected_version":  self.affected_version,
            "cpe_list":          self.cpe_strings,
            "affected_products": self.affected_products,
            "published_date":    self.published_date.isoformat(),
            "last_modified":     self.modified_date.isoformat(),
            "is_cisa_kev":       self.is_in_cisa_kev,
            "patch_available":   self.patch_available,
            "patch_url":         self.patch_url,
            "references":        self.references,
        }


# ---------------------------------------------------------------------------
# Reference URL classifier
# ---------------------------------------------------------------------------

def _classify_ref(url: str) -> str:
    url_l = url.lower()
    if any(k in url_l for k in _REF_POC_KEYWORDS):
        return "poc"
    if any(k in url_l for k in _REF_PATCH_KEYWORDS):
        return "patch"
    if any(k in url_l for k in _REF_ADVISORY_KEYWORDS):
        return "advisory"
    return "other"


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def _parse_nvd_item(item: dict) -> CVERecord | None:
    try:
        cve = item.get("cve", item)
        cve_id = cve.get("id", "")

        # Description
        descriptions = cve.get("descriptions", [])
        description  = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            descriptions[0]["value"] if descriptions else "",
        )

        # CVSS — prefer v3.1, fall back
        metrics         = cve.get("metrics", {})
        cvss_score      = 0.0
        cvss_vector     = ""
        attack_vector   = "NETWORK"
        attack_complex  = "LOW"
        privs_req       = "NONE"
        user_int        = "NONE"
        severity_label  = ""

        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            ml = metrics.get(key, [])
            if ml:
                cd = ml[0].get("cvssData", {})
                cvss_score     = float(cd.get("baseScore", 0))
                cvss_vector    = cd.get("vectorString", "")
                attack_vector  = cd.get("attackVector", "NETWORK")
                attack_complex = cd.get("attackComplexity", "LOW")
                privs_req      = cd.get("privilegesRequired", "NONE")
                user_int       = cd.get("userInteraction", "NONE")
                severity_label = cd.get("baseSeverity", "")
                if not severity_label:
                    severity_label = ml[0].get("baseSeverity", "")
                break

        if cvss_score < MIN_CVSS:
            return None

        # CPE / affected products
        cpe_strings: list[str] = []
        products:    list[str] = []
        vendor = affected_product = affected_version = ""
        for config in cve.get("configurations", []):
            for node in config.get("nodes", []):
                for cpe_match in node.get("cpeMatch", []):
                    uri = cpe_match.get("criteria", "")
                    if uri:
                        cpe_strings.append(uri)
                        parts = uri.split(":")
                        if len(parts) >= 5:
                            if not vendor:
                                vendor = parts[3]
                            if not affected_product:
                                affected_product = parts[4]
                            if len(parts) > 5 and not affected_version:
                                affected_version = parts[5]
                            prod_label = f"{parts[3]}:{parts[4]}"
                            if prod_label not in products:
                                products.append(prod_label)

        # References — tag each URL
        refs: list[dict] = []
        patch_url: str | None = None
        for ref in cve.get("references", []):
            url  = ref.get("url", "")
            tags = ref.get("tags", [])
            tag  = _classify_ref(url)
            entry = {"url": url, "tag": tag, "nvd_tags": tags}
            refs.append(entry)
            if tag == "patch" and patch_url is None:
                patch_url = url

        published = datetime.fromisoformat(
            cve.get("published", "1970-01-01T00:00:00.000").replace("Z", "+00:00")
        ).replace(tzinfo=None)
        modified = datetime.fromisoformat(
            cve.get("lastModified", "1970-01-01T00:00:00.000").replace("Z", "+00:00")
        ).replace(tzinfo=None)

        # Title: first sentence of description (max 120 chars)
        title = description.split(".")[0][:120] if description else cve_id

        return CVERecord(
            cve_id           = cve_id,
            title            = title,
            description      = description,
            cvss_score       = cvss_score,
            cvss_vector      = cvss_vector,
            cvss_v3_severity = severity_label,
            attack_vector    = attack_vector,
            attack_complexity= attack_complex,
            privileges_required = privs_req,
            user_interaction = user_int,
            affected_vendor  = vendor,
            affected_product = affected_product,
            affected_version = affected_version,
            cpe_strings      = cpe_strings,
            affected_products= products,
            published_date   = published,
            modified_date    = modified,
            references       = refs,
            patch_url        = patch_url,
            patch_available  = patch_url is not None,
            source_raw       = item,
        )
    except Exception as exc:
        logger.debug("Failed to parse NVD item: %s", exc)
        return None


# ---------------------------------------------------------------------------
# Feed pull functions
# ---------------------------------------------------------------------------

async def pull_nvd_cves(
    hours_back: float = 0.25,   # 15 minutes default for CTI pipeline
    client: httpx.AsyncClient | None = None,
) -> list[CVERecord]:
    """Pull CVEs modified in the last `hours_back` hours from NVD."""
    now   = datetime.now(timezone.utc)
    start = now - timedelta(hours=hours_back)

    params: dict[str, Any] = {
        "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000") + "+00:00",
        "lastModEndDate":   now.strftime("%Y-%m-%dT%H:%M:%S.000") + "+00:00",
        "resultsPerPage":   200,
    }
    headers = {}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    records: list[CVERecord] = []
    start_index = 0
    own_client  = client is None
    if own_client:
        client = httpx.AsyncClient(timeout=30.0)

    try:
        while True:
            params["startIndex"] = start_index
            try:
                resp = await client.get(NVD_BASE_URL, params=params, headers=headers)
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPError as exc:
                logger.error("NVD API error: %s", exc)
                break

            vulnerabilities = data.get("vulnerabilities", [])
            for item in vulnerabilities:
                record = _parse_nvd_item(item)
                if record:
                    records.append(record)

            total       = data.get("totalResults", 0)
            start_index += len(vulnerabilities)
            if start_index >= total or not vulnerabilities:
                break
    finally:
        if own_client:
            await client.aclose()

    logger.info("NVD: pulled %d CVEs (CVSS >= %.1f) for last %.2fh",
                len(records), MIN_CVSS, hours_back)
    return records


async def pull_cisa_kev(
    client: httpx.AsyncClient | None = None,
) -> dict[str, dict]:
    """
    Pull the full CISA KEV list.
    Returns {cve_id: {date_added, product, vendor}} for rich matching.
    """
    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(timeout=30.0)

    kev_data: dict[str, dict] = {}
    try:
        resp = await client.get(CISA_KEV_URL)
        resp.raise_for_status()
        data = resp.json()
        for v in data.get("vulnerabilities", []):
            cve_id = v.get("cveID")
            if cve_id:
                kev_data[cve_id] = {
                    "date_added":  v.get("dateAdded"),
                    "product":     v.get("product", ""),
                    "vendor":      v.get("vendorProject", ""),
                    "description": v.get("shortDescription", ""),
                }
        logger.info("CISA KEV: loaded %d known-exploited CVEs", len(kev_data))
    except httpx.HTTPError as exc:
        logger.error("CISA KEV fetch error: %s", exc)
    finally:
        if own_client:
            await client.aclose()

    return kev_data


async def pull_cves_with_kev_flag(hours_back: float = 6.0) -> list[CVERecord]:
    """
    Backward-compatible wrapper for the landscape scheduler.
    Returns CVERecord list with is_in_cisa_kev flag set.
    """
    async with httpx.AsyncClient(timeout=30.0) as client:
        cves    = await pull_nvd_cves(hours_back, client)
        kev_map = await pull_cisa_kev(client)

    kev_ids = set(kev_map.keys())
    for record in cves:
        if record.cve_id in kev_ids:
            record.is_in_cisa_kev = True

    logger.info(
        "CVE feed complete: %d records, %d are CISA KEV",
        len(cves), sum(1 for c in cves if c.is_in_cisa_kev),
    )
    return cves


# ---------------------------------------------------------------------------
# DB upsert for CTI pipeline
# ---------------------------------------------------------------------------

async def ingest_cves_to_db(
    db_pool,
    records: list[CVERecord],
    kev_map: dict[str, dict],
) -> int:
    """
    Upsert CVE records into cti_vulnerabilities.
    Returns count of records upserted.
    """
    upserted = 0
    for record in records:
        try:
            is_kev    = record.cve_id in kev_map
            kev_info  = kev_map.get(record.cve_id, {})
            kev_date  = None
            if is_kev and kev_info.get("date_added"):
                try:
                    kev_date = datetime.fromisoformat(kev_info["date_added"]).replace(tzinfo=None)
                except Exception:
                    pass

            await db_pool.execute(
                """
                INSERT INTO cti_vulnerabilities (
                    cve_id, title, description,
                    cvss_v3_score, cvss_v3_severity, cvss_v3_vector,
                    attack_vector, attack_complexity,
                    privileges_required, user_interaction,
                    cpe_list, affected_products,
                    is_cisa_kev, cisa_kev_date,
                    patch_available, patch_url,
                    published_date, last_modified,
                    source, updated_at
                ) VALUES (
                    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                    $11::jsonb, $12::jsonb,
                    $13, $14,
                    $15, $16,
                    $17, $18,
                    'nvd', NOW()
                )
                ON CONFLICT (cve_id) DO UPDATE SET
                    title             = EXCLUDED.title,
                    description       = EXCLUDED.description,
                    cvss_v3_score     = EXCLUDED.cvss_v3_score,
                    cvss_v3_severity  = EXCLUDED.cvss_v3_severity,
                    cvss_v3_vector    = EXCLUDED.cvss_v3_vector,
                    attack_vector     = EXCLUDED.attack_vector,
                    attack_complexity = EXCLUDED.attack_complexity,
                    privileges_required = EXCLUDED.privileges_required,
                    user_interaction  = EXCLUDED.user_interaction,
                    cpe_list          = EXCLUDED.cpe_list,
                    affected_products = EXCLUDED.affected_products,
                    is_cisa_kev       = EXCLUDED.is_cisa_kev,
                    cisa_kev_date     = COALESCE(EXCLUDED.cisa_kev_date,
                                                 cti_vulnerabilities.cisa_kev_date),
                    patch_available   = EXCLUDED.patch_available,
                    patch_url         = COALESCE(EXCLUDED.patch_url,
                                                 cti_vulnerabilities.patch_url),
                    last_modified     = EXCLUDED.last_modified,
                    updated_at        = NOW()
                """,
                record.cve_id,
                record.title[:500] if record.title else record.cve_id,
                record.description,
                record.cvss_score,
                record.cvss_v3_severity or _severity_from_score(record.cvss_score),
                record.cvss_vector,
                record.attack_vector,
                record.attack_complexity,
                record.privileges_required,
                record.user_interaction,
                json.dumps(record.cpe_strings),
                json.dumps(record.affected_products),
                is_kev,
                kev_date,
                record.patch_available,
                record.patch_url,
                record.published_date,
                record.modified_date,
            )
            upserted += 1
        except Exception as exc:
            logger.debug("CVE upsert failed for %s: %s", record.cve_id, exc)

    logger.info("CVE feed: upserted %d records to cti_vulnerabilities", upserted)
    return upserted


def _severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"
