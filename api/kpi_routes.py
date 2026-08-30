"""
KPI API
========
GET /api/v1/kpi  — platform KPIs computed from PostgreSQL
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import asyncpg
from fastapi import APIRouter, Request

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/kpi", tags=["kpi"])


@router.get("")
async def get_kpi(request: Request) -> dict:
    """
    Query PostgreSQL and return platform KPIs for the last 30 days.
    All calculations are best-effort — returns zeros if data is insufficient.
    """
    pool: asyncpg.Pool = request.app.state.db_pool
    if not pool:
        return _empty_kpi()

    try:
        # --- Base stats ---
        stats = await pool.fetchrow(
            """
            SELECT
                COUNT(*)                                                    AS total,
                COUNT(*) FILTER (WHERE urgency_label = 'CRITICAL')         AS critical,
                COUNT(*) FILTER (WHERE urgency_label = 'HIGH')             AS high,
                COUNT(*) FILTER (WHERE urgency_label = 'MEDIUM')           AS medium,
                COUNT(*) FILTER (WHERE urgency_label = 'LOW')              AS low,
                AVG(EXTRACT(EPOCH FROM (updated_at - first_event_at))/3600)
                    FILTER (WHERE status = 'closed')                        AS avg_mttr_hours,
                COUNT(*) FILTER (WHERE status = 'closed'
                    AND top_reason ILIKE '%false positive%')                AS fp_count,
                COUNT(*) FILTER (WHERE status = 'closed')                  AS closed_count
            FROM incidents
            WHERE created_at >= NOW() - INTERVAL '30 days'
            """
        )

        total    = int(stats["total"] or 0)
        critical = int(stats["critical"] or 0)
        high     = int(stats["high"] or 0)
        medium   = int(stats["medium"] or 0)
        low      = int(stats["low"] or 0)

        mttr_hours = round(float(stats["avg_mttr_hours"] or 0), 2)
        fp_count   = int(stats["fp_count"] or 0)
        closed     = int(stats["closed_count"] or 0)
        fp_rate    = round((fp_count / closed * 100) if closed else 0, 1)

        # --- New column stats (may not exist if migration not run) ---
        try:
            ext_stats = await pool.fetchrow(
                """
                SELECT
                    COUNT(*) FILTER (WHERE misp_matched = TRUE)            AS misp_hits,
                    COUNT(*) FILTER (WHERE blacklist_hits IS NOT NULL
                        AND blacklist_hits != '[]'::jsonb)                 AS bl_hits,
                    COUNT(*) FILTER (WHERE llm_summary IS NOT NULL
                        AND llm_summary != '')                             AS llm_count,
                    COUNT(*) FILTER (WHERE shuffle_triggered = TRUE)       AS soar_count
                FROM incidents
                WHERE created_at >= NOW() - INTERVAL '30 days'
                """
            )
            misp_hits  = int(ext_stats["misp_hits"] or 0)
            bl_hits    = int(ext_stats["bl_hits"] or 0)
            llm_count  = int(ext_stats["llm_count"] or 0)
            soar_count = int(ext_stats["soar_count"] or 0)
        except Exception:
            misp_hits = bl_hits = llm_count = soar_count = 0

        # --- Enrichment coverage ---
        enriched_count   = await pool.fetchval(
            """
            SELECT COUNT(*) FROM wazuh_alerts
            WHERE timestamp >= NOW() - INTERVAL '30 days'
              AND src_ip IS NOT NULL
            """
        ) or 0
        total_alerts = await pool.fetchval(
            """
            SELECT COUNT(*) FROM wazuh_alerts
            WHERE timestamp >= NOW() - INTERVAL '30 days'
            """
        ) or 1
        enrichment_cov = round((int(enriched_count) / int(total_alerts)) * 100, 1)

        misp_match_rate   = round((misp_hits  / total * 100) if total else 0, 1)
        blacklist_hit_rate = round((bl_hits   / total * 100) if total else 0, 1)
        llm_coverage      = round((llm_count  / total * 100) if total else 0, 1)
        soar_rate         = round((soar_count / total * 100) if total else 0, 1)

        # --- Feed freshness ---
        feed_freshness: dict = {}
        try:
            feeds = await pool.fetch(
                """
                SELECT source_feed, MAX(ingested_at) AS last_ingested
                FROM threat_landscape_items
                GROUP BY source_feed
                ORDER BY last_ingested DESC
                LIMIT 10
                """
            )
            for f in feeds:
                feed_freshness[f["source_feed"]] = (
                    f["last_ingested"].isoformat() if f["last_ingested"] else None
                )
        except Exception:
            pass

        return {
            "mttr_hours":           mttr_hours,
            "false_positive_rate":  fp_rate,
            "enrichment_coverage":  enrichment_cov,
            "shuffle_trigger_rate": soar_rate,
            "llm_coverage":         llm_coverage,
            "alerts_by_severity": {
                "CRITICAL": critical,
                "HIGH":     high,
                "MEDIUM":   medium,
                "LOW":      low,
            },
            "misp_match_rate":      misp_match_rate,
            "blacklist_hit_rate":   blacklist_hit_rate,
            "feed_freshness":       feed_freshness,
            "total_incidents":      total,
            "period":               "last_30_days",
            "generated_at":         datetime.now(timezone.utc).isoformat(),
        }

    except Exception as exc:
        logger.error("KPI query failed: %s", exc)
        return _empty_kpi()


def _empty_kpi() -> dict:
    return {
        "mttr_hours":           0.0,
        "false_positive_rate":  0.0,
        "enrichment_coverage":  0.0,
        "shuffle_trigger_rate": 0.0,
        "llm_coverage":         0.0,
        "alerts_by_severity":   {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
        "misp_match_rate":      0.0,
        "blacklist_hit_rate":   0.0,
        "feed_freshness":       {},
        "total_incidents":      0,
        "period":               "last_30_days",
        "generated_at":         datetime.now(timezone.utc).isoformat(),
    }
