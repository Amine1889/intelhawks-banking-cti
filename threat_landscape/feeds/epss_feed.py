"""
threat_landscape/feeds/epss_feed.py — EPSS Score Feed
=======================================================
EPSS = Exploit Prediction Scoring System (FIRST.org)
Probability 0–1 that a CVE will be exploited within 30 days.
Refreshed daily from https://epss.cyentia.com/epss_scores-current.csv.gz
"""

from __future__ import annotations

import csv
import gzip
import io
import logging
from datetime import datetime, timezone

import httpx

logger = logging.getLogger(__name__)

EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"


async def pull_epss_scores(
    client: httpx.AsyncClient | None = None,
) -> dict[str, tuple[float, float]]:
    """
    Download and parse the EPSS CSV.
    Returns {cve_id: (epss_score, percentile)}.
    """
    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(timeout=120.0, follow_redirects=True)

    scores: dict[str, tuple[float, float]] = {}
    try:
        resp = await client.get(EPSS_URL)
        resp.raise_for_status()

        # Decompress
        buf = io.BytesIO(resp.content)
        with gzip.open(buf, "rt", encoding="utf-8") as gz:
            reader = csv.reader(gz)
            header_skipped = False
            for row in reader:
                if not header_skipped:
                    # First line may be a comment (#model_version, score_date)
                    if row and row[0].startswith("#"):
                        continue
                    # Second line is the actual header: cve,epss,percentile
                    header_skipped = True
                    continue
                if len(row) < 3:
                    continue
                cve_id    = row[0].strip().upper()
                try:
                    epss_val  = float(row[1])
                    pct_val   = float(row[2])
                except ValueError:
                    continue
                if cve_id.startswith("CVE-"):
                    scores[cve_id] = (epss_val, pct_val)

        logger.info("EPSS: loaded %d scores", len(scores))
    except httpx.HTTPError as exc:
        logger.error("EPSS feed error: %s", exc)
    except Exception as exc:
        logger.error("EPSS parse error: %s", exc)
    finally:
        if own_client:
            await client.aclose()

    return scores


async def update_epss_scores_in_db(db_pool, scores: dict[str, tuple[float, float]]) -> int:
    """
    Batch-update epss_score and epss_percentile in cti_vulnerabilities.
    Only updates rows that exist in the table.
    Returns count of rows updated.
    """
    if not scores:
        return 0

    updated = 0
    # Process in chunks to avoid huge queries
    chunk_size = 500
    items = list(scores.items())

    for i in range(0, len(items), chunk_size):
        chunk = items[i : i + chunk_size]
        cve_ids = [c[0] for c in chunk]
        try:
            rows = await db_pool.fetch(
                "SELECT cve_id FROM cti_vulnerabilities WHERE cve_id = ANY($1::text[])",
                cve_ids,
            )
            existing = {r["cve_id"] for r in rows}
            for cve_id, (epss_val, pct_val) in chunk:
                if cve_id in existing:
                    await db_pool.execute(
                        """
                        UPDATE cti_vulnerabilities
                        SET epss_score = $1, epss_percentile = $2, updated_at = NOW()
                        WHERE cve_id = $3
                        """,
                        epss_val, pct_val, cve_id,
                    )
                    updated += 1
        except Exception as exc:
            logger.error("EPSS DB update error (chunk %d): %s", i, exc)

    logger.info("EPSS: updated %d CVEs in DB", updated)
    return updated
