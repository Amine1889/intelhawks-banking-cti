"""
threat_landscape/feeds/poc_feed.py — GitHub PoC Exploit Monitor
================================================================
Queries poc-in-github.motikan2010.net for public exploit code.
Runs every 6 hours for CRITICAL/HIGH CVEs without a recent PoC check.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone

import httpx

logger = logging.getLogger(__name__)

POC_API_BASE = "https://poc-in-github.motikan2010.net/api/v1/"
BATCH_SIZE   = 20   # concurrent requests
DELAY_S      = 1.0  # polite delay between batches


async def check_poc_for_cve(
    cve_id: str,
    client: httpx.AsyncClient,
) -> dict:
    """
    Query PoC API for a single CVE.
    Returns {cve_id, has_public_poc, poc_urls, poc_count}.
    """
    try:
        resp = await client.get(POC_API_BASE, params={"cve_id": cve_id}, timeout=15.0)
        if resp.status_code == 200:
            data   = resp.json()
            pocs   = data.get("pocs", [])
            urls   = [p.get("html_url", "") for p in pocs if p.get("html_url")]
            return {
                "cve_id":        cve_id,
                "has_public_poc": len(pocs) > 0,
                "poc_urls":       urls,
                "poc_count":      len(pocs),
            }
    except Exception as exc:
        logger.debug("PoC check failed for %s: %s", cve_id, exc)
    return {"cve_id": cve_id, "has_public_poc": False, "poc_urls": [], "poc_count": 0}


async def check_poc_batch(cve_ids: list[str]) -> list[dict]:
    """Check PoC availability for a list of CVE IDs."""
    results: list[dict] = []
    async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as client:
        for i in range(0, len(cve_ids), BATCH_SIZE):
            batch = cve_ids[i : i + BATCH_SIZE]
            tasks = [check_poc_for_cve(cid, client) for cid in batch]
            batch_results = await asyncio.gather(*tasks, return_exceptions=True)
            for r in batch_results:
                if isinstance(r, dict):
                    results.append(r)
            if i + BATCH_SIZE < len(cve_ids):
                await asyncio.sleep(DELAY_S)
    return results


async def update_poc_status_in_db(db_pool) -> int:
    """
    Fetch CRITICAL/HIGH CVEs that haven't been PoC-checked in 6h,
    query the PoC API, and update the DB.
    Returns count of CVEs updated.
    """
    cutoff = datetime.utcnow() - timedelta(hours=6)

    try:
        rows = await db_pool.fetch(
            """
            SELECT cve_id FROM cti_vulnerabilities
            WHERE vuln_severity IN ('CRITICAL', 'HIGH')
              AND (updated_at < $1 OR poc_count IS NULL)
              AND status != 'acknowledged'
            LIMIT 200
            """,
            cutoff,
        )
    except Exception as exc:
        logger.error("PoC: could not fetch CVE list: %s", exc)
        return 0

    cve_ids = [r["cve_id"] for r in rows]
    if not cve_ids:
        logger.info("PoC: no CVEs require a check")
        return 0

    logger.info("PoC: checking %d CVEs", len(cve_ids))
    results = await check_poc_batch(cve_ids)

    updated = 0
    for r in results:
        try:
            import json
            await db_pool.execute(
                """
                UPDATE cti_vulnerabilities
                SET has_public_poc = $1,
                    poc_urls       = $2::jsonb,
                    poc_count      = $3,
                    updated_at     = NOW()
                WHERE cve_id = $4
                """,
                r["has_public_poc"],
                json.dumps(r["poc_urls"]),
                r["poc_count"],
                r["cve_id"],
            )
            # Create alert for newly discovered PoCs
            if r["has_public_poc"] and r["poc_count"] > 0:
                await _maybe_create_poc_alert(db_pool, r)
            updated += 1
        except Exception as exc:
            logger.debug("PoC DB update failed for %s: %s", r["cve_id"], exc)

    logger.info("PoC: updated %d CVEs", updated)
    return updated


async def _maybe_create_poc_alert(db_pool, poc_result: dict) -> None:
    """Create a vuln alert when public PoC is newly discovered."""
    try:
        import json
        cve_id = poc_result["cve_id"]
        row = await db_pool.fetchrow(
            "SELECT vuln_score, vuln_severity, affected_assets FROM cti_vulnerabilities WHERE cve_id = $1",
            cve_id,
        )
        if not row:
            return
        await db_pool.execute(
            """
            INSERT INTO cti_vuln_alerts
              (cve_id, alert_type, score, severity, affected_assets)
            VALUES ($1, 'public_poc_discovered', $2, $3, $4::jsonb)
            ON CONFLICT DO NOTHING
            """,
            cve_id,
            row["vuln_score"],
            row["vuln_severity"],
            row["affected_assets"] or "[]",
        )
    except Exception as exc:
        logger.debug("Could not create PoC alert: %s", exc)
