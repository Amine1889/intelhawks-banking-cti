"""
Campaign API
============
GET /api/v1/campaigns      — list threat actor campaigns
GET /api/v1/campaigns/{id} — single campaign detail
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone

import asyncpg
from fastapi import APIRouter, HTTPException, Query, Request

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/campaigns", tags=["campaigns"])

DB_DSN = os.getenv("DATABASE_URL", "postgresql://tip_user:tip_pass@localhost:5432/tip_db")
_pool: asyncpg.Pool | None = None


async def _get_pool() -> asyncpg.Pool:
    global _pool
    if _pool is None:
        _pool = await asyncpg.create_pool(DB_DSN, min_size=1, max_size=5)
    return _pool


@router.get("")
async def list_campaigns(
    request: Request,
    limit: int = Query(50, ge=1, le=200),
) -> dict:
    """
    Build campaign list from:
      1. Distinct cluster_ids in the incidents table (ML-clustered)
      2. Campaign-type landscape items stored by the IOC feed
    """
    pool = request.app.state.db_pool or await _get_pool()

    campaigns: list[dict] = []

    # --- Cluster-based campaigns (from incidents) ---
    try:
        rows = await pool.fetch(
            """
            SELECT cluster_id,
                   COUNT(*)                                AS incident_count,
                   MAX(urgency_score)                      AS max_urgency,
                   MIN(first_event_at)                     AS first_seen,
                   MAX(last_event_at)                      AS last_seen,
                   mode() WITHIN GROUP (ORDER BY urgency_label) AS dominant_label,
                   mode() WITHIN GROUP (ORDER BY mitre_tactic)  AS dominant_tactic,
                   SUM(related_campaign_size)              AS total_alerts
            FROM incidents
            WHERE cluster_id >= 0
            GROUP BY cluster_id
            ORDER BY max_urgency DESC
            LIMIT $1
            """,
            limit,
        )
        for row in rows:
            tactic = (row["dominant_tactic"] or "unknown").replace("-", " ").title()
            cluster_id = row["cluster_id"]

            # Fetch incident details for this cluster to extract IOCs
            incident_rows = await pool.fetch(
                """
                SELECT id, incident_ref, urgency_label, urgency_score,
                       source_ip, first_event_at
                FROM incidents
                WHERE cluster_id = $1
                ORDER BY urgency_score DESC
                LIMIT 50
                """,
                cluster_id,
            )
            campaign_incidents = [dict(r) for r in incident_rows]

            # Collect unique source IPs as IOCs
            campaign_iocs = list({
                inc.get("source_ip")
                for inc in campaign_incidents
                if inc.get("source_ip")
            })

            campaigns.append({
                "id":            f"cluster-{cluster_id}",
                "name":          f"Campaign C{cluster_id:03d} — {tactic}",
                "campaign_name": f"Campaign C{cluster_id:03d}",
                "threat_actor":  "Unknown",
                "severity":      row["dominant_label"] or "MEDIUM",
                "description":   f"Cluster of {row['incident_count']} related incidents using {tactic} tactics.",
                "incident_count": int(row["incident_count"]),
                "affected_assets": 0,
                "iocs":          campaign_iocs,
                "ioc_count":     len(campaign_iocs),
                "threat_score":  min(100, float(row["max_urgency"] or 0)),
                "techniques":    [row["dominant_tactic"]] if row["dominant_tactic"] else [],
                "targets":       ["banking", "finance"],
                "first_seen":    row["first_seen"].isoformat() if row["first_seen"] else None,
                "last_seen":     row["last_seen"].isoformat() if row["last_seen"] else None,
                "status":        "active",
                "source":        "ml_clustering",
                "incidents":     [
                    {
                        "id": str(i.get("id", "")),
                        "ref": i.get("incident_ref", ""),
                        "severity": i.get("urgency_label", ""),
                        "score": float(i.get("urgency_score") or 0),
                        "src_ip": i.get("source_ip", ""),
                        "time": i.get("first_event_at").isoformat() if i.get("first_event_at") else None,
                    }
                    for i in campaign_incidents
                ],
            })
    except Exception as exc:
        logger.warning("Cluster-based campaign query failed: %s", exc)

    # --- Landscape-based campaigns (from OTX / feed ingestion) ---
    try:
        landscape_rows = await pool.fetch(
            """
            SELECT item_id, title, description, severity, relevance_score,
                   ingested_at, raw_data
            FROM threat_landscape_items
            WHERE item_type = 'CAMPAIGN'
            ORDER BY relevance_score DESC, ingested_at DESC
            LIMIT 20
            """,
        )
        for row in landscape_rows:
            raw: dict = {}
            if row["raw_data"]:
                try:
                    raw = json.loads(row["raw_data"])
                except Exception:
                    pass
            campaigns.append({
                "id":            row["item_id"],
                "name":          row["title"],
                "campaign_name": row["title"],
                "threat_actor":  raw.get("threat_actor", "Unknown"),
                "severity":      row["severity"],
                "description":   (row["description"] or "")[:300],
                "incident_count": raw.get("incident_count", 0),
                "affected_assets": raw.get("affected_assets", 0),
                "ioc_count":     raw.get("ioc_count", 0),
                "threat_score":  float(row["relevance_score"] or 0),
                "techniques":    raw.get("techniques", []),
                "targets":       raw.get("targets", ["banking"]),
                "first_seen":    raw.get("first_seen") or (
                    row["ingested_at"].isoformat() if row["ingested_at"] else None
                ),
                "status":        "active",
                "source":        "threat_landscape",
            })
    except Exception as exc:
        logger.warning("Landscape campaign query failed: %s", exc)

    return {"count": len(campaigns), "campaigns": campaigns}


@router.get("/{campaign_id}")
async def get_campaign(campaign_id: str, request: Request) -> dict:
    """Return a single campaign by ID."""
    result = await list_campaigns(request=request, limit=200)
    for c in result["campaigns"]:
        if c["id"] == campaign_id:
            return c
    raise HTTPException(status_code=404, detail=f"Campaign '{campaign_id}' not found")
