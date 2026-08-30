"""
Dashboard API — Threat Landscape Endpoints
============================================
FastAPI router providing all /api/v1/landscape/* endpoints.

Endpoints:
  GET /api/v1/landscape/relevant         — relevant threat items (score >= 0.60)
  GET /api/v1/landscape/cves             — CVEs affecting YOUR assets
  GET /api/v1/landscape/iocs/matches     — IOCs seen in YOUR Wazuh logs
  GET /api/v1/landscape/actors           — active banking threat actors
  GET /api/v1/landscape/summary          — dashboard summary panel
  GET /api/v1/landscape/feed-status      — feed health + last-pull times
  GET /api/v1/landscape/panel            — full sorted panel items (dashboard widget)
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any

import asyncpg
from fastapi import APIRouter, Depends, Query, HTTPException
from pydantic import BaseModel

from threat_landscape.scheduler import get_feed_status
from threat_landscape.relevance.sector_filter import SHOW_THRESHOLD

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/landscape", tags=["threat-landscape"])

DB_DSN = os.getenv("DATABASE_URL", "postgresql://tip_user:tip_pass@localhost:5432/tip_db")
_pool: asyncpg.Pool | None = None


async def get_db() -> asyncpg.Pool:
    global _pool
    if _pool is None:
        _pool = await asyncpg.create_pool(DB_DSN, min_size=1, max_size=10)
    return _pool


# ---------------------------------------------------------------------------
# GET /api/v1/landscape/relevant
# ---------------------------------------------------------------------------

@router.get("/relevant")
async def get_relevant_items(
    item_type: str | None = Query(None, alias="type"),
    days: int = Query(7, ge=1, le=90),
    min_relevance: float = Query(SHOW_THRESHOLD, ge=0.0, le=1.0),
    limit: int = Query(50, ge=1, le=200),
    pool: asyncpg.Pool = Depends(get_db),
) -> dict:
    """
    Returns all relevant threat items (relevance >= threshold) sorted by relevance.
    Optionally filtered by type (CVE / IOC / IOC_MATCH / TECHNIQUE / CAMPAIGN / ACTOR).
    """
    since = datetime.now(timezone.utc) - timedelta(days=days)

    query = """
        SELECT item_type, item_id, title, description, severity, cvss_score,
               source_feed, published_at, ingested_at, relevance_score,
               is_matched_in_env, affected_assets, banking_sector_tags,
               mitre_techniques, raw_data
        FROM threat_landscape_items
        WHERE relevance_score >= $1
          AND ingested_at >= $2
    """
    params: list = [min_relevance * 100, since]

    if item_type:
        query += f" AND item_type = ${len(params)+1}"
        params.append(item_type.upper())

    query += f" ORDER BY relevance_score DESC, ingested_at DESC LIMIT ${len(params)+1}"
    params.append(limit)

    try:
        rows = await pool.fetch(query, *params)
    except Exception as exc:
        logger.error("DB query failed: %s", exc)
        raise HTTPException(status_code=503, detail="Database unavailable")

    items = [_row_to_dict(row) for row in rows]
    return {
        "count": len(items),
        "filters": {"type": item_type, "days": days, "min_relevance": min_relevance},
        "items": items,
    }


# ---------------------------------------------------------------------------
# GET /api/v1/landscape/cves
# ---------------------------------------------------------------------------

@router.get("/cves")
async def get_cve_alerts(
    days: int = Query(30, ge=1, le=180),
    kev_only: bool = Query(False),
    min_cvss: float = Query(7.0, ge=0.0, le=10.0),
    all: bool = Query(False),
    pool: asyncpg.Pool = Depends(get_db),
) -> dict:
    """CVEs. Without all=true returns only CVEs affecting YOUR assets."""
    since = datetime.now(timezone.utc) - timedelta(days=days)

    query = """
        SELECT item_id AS cve_id, title, description, severity, cvss_score,
               ingested_at, relevance_score, affected_assets, banking_sector_tags, raw_data
        FROM threat_landscape_items
        WHERE item_type = 'CVE'
          AND ingested_at >= $1
          AND cvss_score >= $2
    """
    params: list = [since, min_cvss]

    if not all:
        query += " AND is_matched_in_env = TRUE"

    if kev_only:
        query += " AND banking_sector_tags->>'is_kev' = 'true'"

    query += " ORDER BY relevance_score DESC, cvss_score DESC LIMIT 100"

    try:
        rows = await pool.fetch(query, *params)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc))

    cves = []
    import json
    for row in rows:
        raw = json.loads(row["raw_data"]) if row["raw_data"] else {}
        cves.append({
            "cve_id": row["cve_id"],
            "title": row["title"],
            "severity": row["severity"],
            "cvss_score": row["cvss_score"],
            "is_kev": raw.get("is_kev", False),
            "affected_assets": json.loads(row["affected_assets"]) if row["affected_assets"] else [],
            "recommendation": raw.get("recommendation", ""),
            "banking_note": raw.get("banking_note", ""),
            "relevance_score": row["relevance_score"],
            "detected_at": row["ingested_at"].isoformat() if row["ingested_at"] else None,
        })

    return {"count": len(cves), "cves": cves}


# ---------------------------------------------------------------------------
# GET /api/v1/landscape/iocs/matches
# ---------------------------------------------------------------------------

@router.get("/iocs/matches")
async def get_ioc_env_matches(
    days: int = Query(30, ge=1, le=90),
    all: bool = Query(False),
    pool: asyncpg.Pool = Depends(get_db),
) -> dict:
    """IOCs. Without all=true returns only IOCs seen in YOUR Wazuh logs."""
    since = datetime.now(timezone.utc) - timedelta(days=days)
    import json

    if all:
        # Return all IOCs from threat_landscape_items (global feed)
        try:
            rows = await pool.fetch(
                """
                SELECT item_id, title, description, severity, relevance_score,
                       ingested_at, raw_data, source_feed
                FROM threat_landscape_items
                WHERE item_type IN ('IOC', 'IOC_MATCH')
                  AND ingested_at >= $1
                ORDER BY relevance_score DESC, ingested_at DESC
                LIMIT 200
                """,
                since,
            )
        except Exception as exc:
            raise HTTPException(status_code=503, detail=str(exc))

        iocs = []
        for row in rows:
            raw = {}
            if row["raw_data"]:
                try:
                    raw = json.loads(row["raw_data"])
                except Exception:
                    pass
            iocs.append({
                "ioc": row["item_id"],
                "value": raw.get("ioc_value", row["item_id"]),
                "ioc_type": raw.get("ioc_type", "IPv4"),
                "type": raw.get("ioc_type", "IPv4"),
                "malware_family": raw.get("malware_family", ""),
                "threat_actor": raw.get("threat_actor", ""),
                "source_feed": row["source_feed"] or raw.get("source_feed", ""),
                "first_seen": raw.get("first_seen") or (row["ingested_at"].isoformat() if row["ingested_at"] else None),
                "last_seen": raw.get("last_seen") or (row["ingested_at"].isoformat() if row["ingested_at"] else None),
                "seen_in_network": False,
            })
        return {"count": len(iocs), "iocs": iocs, "environment_matches": []}

    # Original — env-matched only
    try:
        rows = await pool.fetch(
            """
            SELECT ioc_value, ioc_type, reputation_score, malware_family,
                   threat_actor, source_feeds, first_seen, last_seen,
                   tags, matching_wazuh_alerts
            FROM ioc_database
            WHERE matched_in_environment = TRUE
              AND last_seen >= $1
            ORDER BY last_seen DESC, reputation_score DESC
            LIMIT 100
            """,
            since,
        )
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc))

    matches = []
    for row in rows:
        matches.append({
            "ioc_value": row["ioc_value"],
            "value": row["ioc_value"],
            "ioc": row["ioc_value"],
            "ioc_type": row["ioc_type"],
            "type": row["ioc_type"],
            "reputation_score": row["reputation_score"],
            "malware_family": row["malware_family"] or "",
            "threat_actor": row["threat_actor"] or "",
            "source_feed": "",
            "source_feeds": json.loads(row["source_feeds"]) if row["source_feeds"] else [],
            "first_seen": row["first_seen"].isoformat() if row["first_seen"] else None,
            "last_seen": row["last_seen"].isoformat() if row["last_seen"] else None,
            "seen_in_network": True,
            "wazuh_alert_ids": json.loads(row["matching_wazuh_alerts"]) if row["matching_wazuh_alerts"] else [],
        })

    return {"count": len(matches), "environment_matches": matches, "iocs": matches}


# ---------------------------------------------------------------------------
# GET /api/v1/landscape/actors
# ---------------------------------------------------------------------------

@router.get("/actors")
async def get_active_banking_actors(
    pool: asyncpg.Pool = Depends(get_db),
) -> dict:
    """Active threat actors with banking sector relevance + environment overlap."""
    from threat_landscape.feeds.banking_feed import get_all_banking_actors

    all_actors = get_all_banking_actors()

    # Check which actors have generated alerts recently
    try:
        rows = await pool.fetch(
            """
            SELECT item_id, raw_data, ingested_at
            FROM threat_landscape_items
            WHERE item_type = 'ACTOR'
              AND ingested_at >= NOW() - INTERVAL '7 days'
            ORDER BY ingested_at DESC
            """,
        )
        active_actor_names = set()
        import json
        for row in rows:
            raw = json.loads(row["raw_data"]) if row["raw_data"] else {}
            for actor in raw.get("banking_actors", []):
                active_actor_names.add(actor)
    except Exception:
        active_actor_names = set()

    actors_list = []
    for name, profile in all_actors.items():
        otx_queried = profile.get("otx_queried", False)
        otx_pulses = int(profile.get("otx_pulse_count", 0))
        if not otx_queried:
            activity_level = "unknown"
        elif otx_pulses > 0 or name in active_actor_names:
            activity_level = "active"
        else:
            activity_level = "monitoring"

        actors_list.append({
            "name": name,
            "aliases": profile.get("aliases", []),
            "nation_state": profile.get("nation_state", "unknown"),
            "threat_level": profile.get("threat_level", "HIGH"),
            "targets": profile.get("targets", []),
            "common_ttps": profile.get("common_ttps", []),
            "regions": profile.get("regions", []),
            "known_for": profile.get("known_for", ""),
            "recently_active": name in active_actor_names,
            "activity_level": activity_level,
        })

    actors_list.sort(key=lambda a: (
        0 if a["recently_active"] else 1,
        0 if a["threat_level"] == "CRITICAL" else 1,
    ))

    return {"count": len(actors_list), "actors": actors_list}


# ---------------------------------------------------------------------------
# GET /api/v1/landscape/summary
# ---------------------------------------------------------------------------

@router.get("/summary")
async def get_landscape_summary(
    pool: asyncpg.Pool = Depends(get_db),
) -> dict:
    """Dashboard summary panel — counts and highest-priority item."""
    import json
    feed_status = get_feed_status()

    def _freshness(feed_name: str) -> str:
        info = feed_status.get(feed_name, {})
        last_run = info.get("last_run")
        if not last_run:
            return "never"
        try:
            dt = datetime.fromisoformat(last_run)
            delta = datetime.now(timezone.utc) - dt
            hours = int(delta.total_seconds() / 3600)
            mins = int(delta.total_seconds() / 60)
            return f"{mins}m ago" if mins < 60 else f"{hours}h ago"
        except ValueError:
            return "unknown"

    try:
        counts = await pool.fetchrow(
            """
            SELECT
              COUNT(*) FILTER (WHERE item_type='CVE' AND ingested_at >= NOW()-INTERVAL '24h') AS new_cves_24h,
              COUNT(*) FILTER (WHERE item_type IN ('IOC','IOC_MATCH') AND ingested_at >= NOW()-INTERVAL '24h' AND is_matched_in_env=TRUE) AS matched_iocs_24h,
              COUNT(*) FILTER (WHERE item_type='CAMPAIGN' AND ingested_at >= NOW()-INTERVAL '24h') AS new_campaigns_24h,
              COUNT(*) FILTER (WHERE item_type='TECHNIQUE' AND ingested_at >= NOW()-INTERVAL '24h') AS new_techniques_24h
            FROM threat_landscape_items
            WHERE relevance_score >= $1
            """,
            SHOW_THRESHOLD * 100,
        )

        top_item_row = await pool.fetchrow(
            """
            SELECT item_type, item_id, title, detail, severity, relevance_score, raw_data
            FROM landscape_alerts
            ORDER BY
              CASE priority WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 ELSE 2 END,
              relevance_score DESC
            LIMIT 1
            """,
        )
    except Exception:
        counts = None
        top_item_row = None

    top_item = None
    if top_item_row:
        raw = json.loads(top_item_row["raw_data"]) if top_item_row["raw_data"] else {}
        top_item = {
            "type": top_item_row["item_type"],
            "id": top_item_row["item_id"],
            "title": top_item_row["title"],
            "priority": top_item_row["severity"],
        }

    return {
        "new_relevant_cves_24h": counts["new_cves_24h"] if counts else 0,
        "new_matched_iocs_24h": counts["matched_iocs_24h"] if counts else 0,
        "active_banking_campaigns": counts["new_campaigns_24h"] if counts else 0,
        "new_techniques_in_wild": counts["new_techniques_24h"] if counts else 0,
        "highest_priority_item": top_item,
        "feed_freshness": {
            "nvd": _freshness("nvd"),
            "cisa_kev": _freshness("nvd"),  # pulled together
            "otx": _freshness("otx_ioc"),
            "feodo_tracker": _freshness("ioc_feeds"),
            "mitre_attack": _freshness("mitre_attack"),
            "asset_sync": _freshness("asset_sync"),
        },
    }


# ---------------------------------------------------------------------------
# GET /api/v1/landscape/feed-status
# ---------------------------------------------------------------------------

@router.get("/feed-status")
async def get_feed_health() -> dict:
    """Health and last-pull time for every registered feed."""
    status = get_feed_status()
    return {
        "feeds": {
            name: {
                **info,
                "status": "ok" if info.get("success") else "error",
            }
            for name, info in status.items()
        }
    }


# ---------------------------------------------------------------------------
# GET /api/v1/landscape/panel   ← main dashboard widget
# ---------------------------------------------------------------------------

@router.get("/panel")
async def get_panel_items(
    limit: int = Query(20, ge=1, le=100),
    pool: asyncpg.Pool = Depends(get_db),
) -> list[dict]:
    """
    Returns the sorted threat feed panel items for the dashboard widget.
    Never returns empty: falls back to recent CVEs/IOCs from threat_landscape_items.
    Sort order: IOC_MATCH → CVE → TECHNIQUE → CAMPAIGN.
    """
    import json

    panel: list[dict] = []

    try:
        rows = await pool.fetch(
            """
            SELECT item_type, item_id, priority, title, detail,
                   relevance_score, source, detected_at, raw_data
            FROM landscape_alerts
            ORDER BY
              CASE item_type
                WHEN 'IOC_MATCH' THEN 0
                WHEN 'CVE'       THEN 1
                WHEN 'TECHNIQUE' THEN 2
                WHEN 'CAMPAIGN'  THEN 3
                ELSE 4
              END,
              CASE priority
                WHEN 'CRITICAL' THEN 0
                WHEN 'HIGH'     THEN 1
                WHEN 'MEDIUM'   THEN 2
                ELSE 3
              END,
              relevance_score DESC
            LIMIT $1
            """,
            limit,
        )
        for row in rows:
            raw = json.loads(row["raw_data"]) if row["raw_data"] else {}
            item = {
                "type": row["item_type"],
                "priority": row["priority"],
                "title": row["title"],
                "detail": row["detail"],
                "source": row["source"],
                "detected_at": row["detected_at"].isoformat() if row["detected_at"] else None,
                **{k: v for k, v in raw.items() if k not in ("type", "title", "detail")},
            }
            panel.append(item)
    except Exception as exc:
        logger.warning("landscape_alerts panel query failed: %s", exc)

    # If landscape_alerts is empty, fall back to threat_landscape_items
    if not panel:
        try:
            fallback_rows = await pool.fetch(
                """
                SELECT item_type, item_id, title, description, severity,
                       cvss_score, relevance_score, ingested_at, raw_data,
                       banking_sector_tags, affected_assets
                FROM threat_landscape_items
                WHERE ingested_at >= NOW() - INTERVAL '30 days'
                  AND (
                    (item_type = 'CVE' AND cvss_score >= 7.0)
                    OR item_type IN ('IOC', 'IOC_MATCH', 'TECHNIQUE', 'CAMPAIGN')
                  )
                ORDER BY
                  CASE WHEN cvss_score >= 9.0 THEN 0 ELSE 1 END,
                  relevance_score DESC,
                  ingested_at DESC
                LIMIT $1
                """,
                limit,
            )
            for row in fallback_rows:
                raw = {}
                if row["raw_data"]:
                    try:
                        raw = json.loads(row["raw_data"])
                    except Exception:
                        pass
                priority = (
                    "CRITICAL" if (row["cvss_score"] or 0) >= 9.0 or row["severity"] == "CRITICAL"
                    else "HIGH" if (row["cvss_score"] or 0) >= 7.0
                    else "MEDIUM"
                )
                panel.append({
                    "type": row["item_type"],
                    "priority": priority,
                    "title": row["title"],
                    "detail": (row["description"] or "")[:200],
                    "source": raw.get("source_feed", "nvd"),
                    "detected_at": row["ingested_at"].isoformat() if row["ingested_at"] else None,
                    "cvss_score": row["cvss_score"],
                    "relevance_score": row["relevance_score"],
                    **{k: v for k, v in raw.items() if k not in ("type", "title", "detail")},
                })
        except Exception as exc:
            logger.warning("Fallback panel query failed: %s", exc)

    return panel


# ---------------------------------------------------------------------------
# GET /api/v1/landscape   ← generic overview (alias for summary)
# ---------------------------------------------------------------------------

@router.get("")
async def get_landscape_overview(
    days: int = Query(7, ge=1, le=90),
    pool: asyncpg.Pool = Depends(get_db),
) -> dict:
    """Generic landscape overview — returns counts + recent high-relevance items."""
    import json
    since = datetime.now(timezone.utc) - timedelta(days=days)
    try:
        rows = await pool.fetch(
            """
            SELECT item_type, item_id, title, severity, relevance_score,
                   ingested_at, affected_assets, raw_data
            FROM threat_landscape_items
            WHERE relevance_score >= $1 AND ingested_at >= $2
            ORDER BY relevance_score DESC, ingested_at DESC
            LIMIT 50
            """,
            SHOW_THRESHOLD * 100, since,
        )
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc))

    items = []
    for row in rows:
        raw = {}
        if row["raw_data"]:
            try:
                raw = json.loads(row["raw_data"])
            except Exception:
                pass
        items.append({
            "type": row["item_type"],
            "id": row["item_id"],
            "title": row["title"],
            "severity": row["severity"],
            "relevance_score": row["relevance_score"],
            "ingested_at": row["ingested_at"].isoformat() if row["ingested_at"] else None,
        })

    return {"count": len(items), "days": days, "items": items}


# ---------------------------------------------------------------------------
# GET /api/v1/landscape/iocs   ← alias for iocs/matches
# ---------------------------------------------------------------------------

@router.get("/iocs")
async def get_iocs(
    days: int = Query(30, ge=1, le=90),
    all: bool = Query(False),
    pool: asyncpg.Pool = Depends(get_db),
) -> dict:
    """Alias for /iocs/matches — IOCs seen in Wazuh logs, or all IOCs when all=true."""
    return await get_ioc_env_matches(days=days, all=all, pool=pool)


# ---------------------------------------------------------------------------
# GET /api/v1/landscape/techniques
# ---------------------------------------------------------------------------

@router.get("/techniques")
async def get_techniques(
    days: int = Query(30, ge=1, le=180),
    pool: asyncpg.Pool = Depends(get_db),
) -> dict:
    """MITRE ATT&CK techniques relevant to your environment."""
    import json
    since = datetime.now(timezone.utc) - timedelta(days=days)
    try:
        rows = await pool.fetch(
            """
            SELECT item_id, title, description, severity, relevance_score,
                   ingested_at, raw_data, banking_sector_tags
            FROM threat_landscape_items
            WHERE item_type = 'TECHNIQUE' AND ingested_at >= $1
            ORDER BY relevance_score DESC, ingested_at DESC
            LIMIT 100
            """,
            since,
        )
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc))

    techniques = []
    for row in rows:
        raw = {}
        if row["raw_data"]:
            try:
                raw = json.loads(row["raw_data"])
            except Exception:
                pass
        techniques.append({
            "technique_id": row["item_id"],
            "title": row["title"],
            "description": (row["description"] or "")[:300],
            "severity": row["severity"],
            "relevance_score": row["relevance_score"],
            "tactic": raw.get("tactic", ""),
            "actors": raw.get("actors", []),
            "detected_at": row["ingested_at"].isoformat() if row["ingested_at"] else None,
        })

    return {"count": len(techniques), "techniques": techniques}


# ---------------------------------------------------------------------------
# Utility
# ---------------------------------------------------------------------------

def _row_to_dict(row: asyncpg.Record) -> dict:
    import json
    d = dict(row)
    for key in ("affected_assets", "banking_sector_tags", "mitre_techniques", "raw_data"):
        if d.get(key) and isinstance(d[key], str):
            try:
                d[key] = json.loads(d[key])
            except (ValueError, TypeError):
                pass
    for key in ("published_at", "ingested_at"):
        if d.get(key) and hasattr(d[key], "isoformat"):
            d[key] = d[key].isoformat()
    return d
