"""
Dashboard API — Summary Statistics
====================================
GET /api/v1/dashboard/stats
GET /api/v1/dashboard/events-per-hour
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import asyncpg
from fastapi import APIRouter, Request

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])


@router.get("/stats")
async def dashboard_stats(request: Request) -> dict:
    pool: asyncpg.Pool = request.app.state.db_pool
    if not pool:
        return _empty_stats()

    try:
        alert_row = await pool.fetchrow(
            """
            SELECT
              COUNT(*)                                                      AS total,
              COUNT(*) FILTER (WHERE ingested_at >= NOW()-INTERVAL '24h') AS last_24h,
              COUNT(DISTINCT src_ip)
                      FILTER (WHERE ingested_at >= NOW()-INTERVAL '24h') AS unique_ips_24h,
              COUNT(*) FILTER (WHERE rule_level >= 10)                    AS high_severity
            FROM wazuh_alerts
            """
        )

        inc_row = await pool.fetchrow(
            """
            SELECT
              COUNT(*)                                              AS open_total,
              COUNT(*) FILTER (WHERE urgency_label='CRITICAL')     AS critical,
              COUNT(*) FILTER (WHERE urgency_label='HIGH')         AS high,
              COUNT(*) FILTER (WHERE urgency_label='MEDIUM')       AS medium,
              COUNT(*) FILTER (WHERE urgency_label='LOW')          AS low,
              COUNT(*) FILTER (WHERE has_successful_login = TRUE)  AS with_login,
              COUNT(*) FILTER (WHERE is_data_exfiltration = TRUE)  AS with_exfil,
              COUNT(*) FILTER (WHERE is_lateral_movement = TRUE)   AS with_lateral,
              ROUND(AVG(urgency_score)::numeric, 2)                AS avg_urgency
            FROM incidents
            WHERE status = 'open'
            """
        )

        top = await pool.fetchrow(
            """
            SELECT incident_ref, title, urgency_label,
                   ROUND(urgency_score::numeric, 1) AS urgency_score, top_reason
            FROM incidents
            WHERE status = 'open'
            ORDER BY urgency_score DESC
            LIMIT 1
            """
        )

        cluster_row = await pool.fetchrow(
            """
            SELECT COUNT(DISTINCT cluster_id) FILTER (WHERE cluster_id >= 0) AS n_clusters
            FROM wazuh_alerts
            """
        )

        ioc_row = await pool.fetchrow(
            "SELECT COUNT(*) AS total_iocs FROM ioc_database"
        )

    except Exception as exc:
        logger.error("Dashboard stats failed: %s", exc)
        return {**_empty_stats(), "error": str(exc),
                "generated_at": datetime.now(timezone.utc).isoformat()}

    def _i(row, key, default=0):
        if row is None:
            return default
        v = row[key]
        return int(v) if v is not None else default

    def _f(row, key, default=0.0):
        if row is None:
            return default
        v = row[key]
        return float(v) if v is not None else default

    n_clusters = _i(cluster_row, "n_clusters")
    avg_urgency = _f(inc_row, "avg_urgency")

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),

        # --- Flat format consumed by the React dashboard ---
        "active_incidents":    _i(inc_row, "open_total"),
        "critical_count":      _i(inc_row, "critical"),
        "high_count":          _i(inc_row, "high"),
        "medium_count":        _i(inc_row, "medium"),
        "low_count":           _i(inc_row, "low"),
        "iocs_enriched":       _i(ioc_row, "total_iocs"),
        "avg_threat_score":    avg_urgency,
        "average_threat_score": avg_urgency,
        "active_campaigns":    n_clusters,
        "campaign_names":      [],
        "severity_distribution": {
            "CRITICAL": _i(inc_row, "critical"),
            "HIGH":     _i(inc_row, "high"),
            "MEDIUM":   _i(inc_row, "medium"),
            "LOW":      _i(inc_row, "low"),
        },

        # --- Nested format (kept for backwards compat) ---
        "alerts": {
            "total":           _i(alert_row, "total"),
            "last_24h":        _i(alert_row, "last_24h"),
            "unique_src_ips":  _i(alert_row, "unique_ips_24h"),
            "high_severity":   _i(alert_row, "high_severity"),
            "active_clusters": n_clusters,
        },
        "incidents": {
            "open":        _i(inc_row, "open_total"),
            "critical":    _i(inc_row, "critical"),
            "high":        _i(inc_row, "high"),
            "medium":      _i(inc_row, "medium"),
            "low":         _i(inc_row, "low"),
            "with_login":  _i(inc_row, "with_login"),
            "with_exfil":  _i(inc_row, "with_exfil"),
            "with_lateral": _i(inc_row, "with_lateral"),
            "avg_urgency": avg_urgency,
        },
        "top_incident": {
            "ref":     top["incident_ref"],
            "title":   top["title"],
            "urgency": top["urgency_label"],
            "score":   float(top["urgency_score"]),
            "reason":  top["top_reason"],
        } if top else None,
    }


@router.get("/events-per-hour")
async def events_per_hour(request: Request) -> list:
    """Wazuh alert counts grouped by hour for the last 24 hours."""
    pool: asyncpg.Pool = request.app.state.db_pool
    if not pool:
        return []

    try:
        rows = await pool.fetch(
            """
            SELECT EXTRACT(HOUR FROM ingested_at AT TIME ZONE 'UTC')::int AS hour,
                   COUNT(*) AS count
            FROM wazuh_alerts
            WHERE ingested_at >= NOW() - INTERVAL '24 hours'
            GROUP BY hour
            ORDER BY hour
            """
        )
    except Exception as exc:
        logger.warning("events-per-hour query failed: %s", exc)
        return []

    # Build full 24-hour array (fill gaps with 0)
    counts = {int(r["hour"]): int(r["count"]) for r in rows}
    return [{"hour": h, "count": counts.get(h, 0)} for h in range(24)]


def _empty_stats() -> dict:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "active_incidents": 0,
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "iocs_enriched": 0,
        "avg_threat_score": 0.0,
        "average_threat_score": 0.0,
        "active_campaigns": 0,
        "campaign_names": [],
        "severity_distribution": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
        "alerts": {"total": 0, "last_24h": 0, "unique_src_ips": 0,
                   "high_severity": 0, "active_clusters": 0},
        "incidents": {"open": 0, "critical": 0, "high": 0, "medium": 0,
                      "low": 0, "with_login": 0, "with_exfil": 0,
                      "with_lateral": 0, "avg_urgency": 0.0},
        "top_incident": None,
    }
