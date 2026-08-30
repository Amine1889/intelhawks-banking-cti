"""
api/cti_routes.py — CTI Intelligence API
==========================================
All endpoints for the CTI vulnerability intelligence pipeline.

Routes registered under /api/v1/cti/
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/cti", tags=["cti"])

INFRA_YAML_PATH = Path(os.getenv("INFRA_YAML_PATH", "config/infrastructure.yaml"))


# ---------------------------------------------------------------------------
# Pydantic models
# ---------------------------------------------------------------------------

class AcknowledgeRequest(BaseModel):
    analyst:      str = ""
    note:         str = ""
    action_taken: str = ""


class InfraAssetRequest(BaseModel):
    id:          str
    hostname:    str = ""
    ip:          str = ""
    type:        str = "server"
    criticality: str = "MEDIUM"
    os:          str = ""
    services:    list[dict] = []
    tags:        list[str]  = []


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _get_pool(request: Request):
    pool = getattr(request.app.state, "db_pool", None)
    if pool is None:
        raise HTTPException(503, "Database not available")
    return pool


def _get_redis(request: Request):
    return getattr(request.app.state, "redis", None)


def _row_to_dict(row) -> dict:
    d = dict(row)
    for k, v in d.items():
        if isinstance(v, datetime):
            d[k] = v.isoformat()
    return d


def _parse_jsonb(val):
    if val is None:
        return None
    if isinstance(val, (dict, list)):
        return val
    try:
        return json.loads(val)
    except Exception:
        return val


# ---------------------------------------------------------------------------
# GET /api/v1/cti/vulnerabilities
# ---------------------------------------------------------------------------

@router.get("/vulnerabilities")
async def list_vulnerabilities(
    request:      Request,
    severity:     str | None = None,
    asset_matched: bool | None = None,
    cisa_kev:     bool | None = None,
    has_poc:      bool | None = None,
    no_patch:     bool | None = None,
    days:         int  | None = None,
    limit:        int = 50,
    offset:       int = 0,
    sort:         str = "score",
):
    pool = _get_pool(request)
    limit = min(limit, 200)

    conditions = ["1=1"]
    params: list[Any] = []
    idx = 1

    if severity:
        sevs = [s.strip().upper() for s in severity.split(",")]
        conditions.append(f"vuln_severity = ANY(${idx}::text[])")
        params.append(sevs)
        idx += 1

    if asset_matched is True:
        conditions.append("jsonb_array_length(affected_assets) > 0")
    elif asset_matched is False:
        conditions.append(
            "(affected_assets IS NULL OR jsonb_array_length(affected_assets) = 0)"
        )

    if cisa_kev is True:
        conditions.append("is_cisa_kev = TRUE")
    elif cisa_kev is False:
        conditions.append("is_cisa_kev = FALSE")

    if has_poc is True:
        conditions.append("has_public_poc = TRUE")
    elif has_poc is False:
        conditions.append("has_public_poc = FALSE")

    if no_patch is True:
        conditions.append("patch_available = FALSE")

    if days:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        conditions.append(f"published_date >= ${idx}")
        params.append(cutoff)
        idx += 1

    order_map = {
        "score":   "vuln_score DESC",
        "cvss":    "cvss_v3_score DESC NULLS LAST",
        "date":    "published_date DESC NULLS LAST",
        "epss":    "epss_score DESC NULLS LAST",
        "modified": "updated_at DESC",
    }
    order_clause = order_map.get(sort, "vuln_score DESC")
    where = " AND ".join(conditions)

    try:
        total = await pool.fetchval(
            f"SELECT COUNT(*) FROM cti_vulnerabilities WHERE {where}", *params
        )
        rows = await pool.fetch(
            f"""
            SELECT id, cve_id, title, description, cvss_v3_score, cvss_v3_severity,
                   cvss_v3_vector, attack_vector, attack_complexity,
                   epss_score, epss_percentile, has_public_poc, poc_count,
                   is_cisa_kev, cisa_kev_date, affected_products, affected_assets,
                   asset_criticality_max, vuln_score, vuln_severity, ml_score,
                   ml_confidence, score_explanation, patch_available, patch_url,
                   misp_matched, trending_in_news, news_mentions, banking_relevant,
                   threat_actors, mitre_techniques, status,
                   published_date, last_modified, updated_at, first_seen_in_tip,
                   llm_summary
            FROM cti_vulnerabilities
            WHERE {where}
            ORDER BY {order_clause}
            LIMIT ${idx} OFFSET ${idx+1}
            """,
            *params, limit, offset,
        )

        vulns = []
        for row in rows:
            d = _row_to_dict(row)
            for f in ("affected_products", "affected_assets", "threat_actors",
                      "mitre_techniques"):
                d[f] = _parse_jsonb(d.get(f)) or []
            vulns.append(d)

        return {"total": total, "vulnerabilities": vulns, "limit": limit, "offset": offset}
    except Exception as exc:
        logger.error("list_vulnerabilities: %s", exc, exc_info=True)
        raise HTTPException(500, str(exc))


# ---------------------------------------------------------------------------
# GET /api/v1/cti/vulnerabilities/{cve_id}
# ---------------------------------------------------------------------------

@router.get("/vulnerabilities/{cve_id}")
async def get_vulnerability(cve_id: str, request: Request):
    pool = _get_pool(request)
    try:
        row = await pool.fetchrow(
            "SELECT * FROM cti_vulnerabilities WHERE cve_id = $1",
            cve_id.upper(),
        )
        if not row:
            raise HTTPException(404, f"{cve_id} not found")

        d = _row_to_dict(row)
        for f in ("cpe_list", "affected_products", "affected_assets",
                  "threat_actors", "mitre_techniques", "misp_events",
                  "poc_urls", "news_sources", "mitigation_steps",
                  "llm_mitigation", "llm_long_term", "ml_features",
                  "score_breakdown"):
            d[f] = _parse_jsonb(d.get(f))

        return d
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("get_vulnerability %s: %s", cve_id, exc)
        raise HTTPException(500, str(exc))


# ---------------------------------------------------------------------------
# GET /api/v1/cti/stats
# ---------------------------------------------------------------------------

@router.get("/stats")
async def get_cti_stats(request: Request):
    pool  = _get_pool(request)
    redis = _get_redis(request)
    try:
        row = await pool.fetchrow(
            """
            SELECT
              COUNT(*)                                             AS total_tracked,
              COUNT(*) FILTER (WHERE vuln_severity='CRITICAL')    AS critical_count,
              COUNT(*) FILTER (WHERE vuln_severity='HIGH')        AS high_count,
              COUNT(*) FILTER (WHERE vuln_severity='MEDIUM')      AS medium_count,
              COUNT(*) FILTER (WHERE vuln_severity='LOW')         AS low_count,
              COUNT(*) FILTER (
                WHERE jsonb_array_length(affected_assets) > 0)    AS asset_matched_count,
              COUNT(*) FILTER (WHERE is_cisa_kev)                 AS cisa_kev_count,
              COUNT(*) FILTER (WHERE has_public_poc)              AS has_poc_count,
              COUNT(*) FILTER (WHERE patch_available = FALSE
                AND vuln_severity IN ('CRITICAL','HIGH'))         AS no_patch_critical,
              COUNT(*) FILTER (
                WHERE first_seen_in_tip >= NOW()-INTERVAL'24h')   AS new_last_24h,
              COUNT(*) FILTER (
                WHERE first_seen_in_tip >= NOW()-INTERVAL'7 days') AS new_last_7d
            FROM cti_vulnerabilities
            """
        )

        top_assets = await pool.fetch(
            """
            SELECT asset_id, COUNT(*) AS vuln_count
            FROM cti_vulnerabilities,
                 jsonb_array_elements_text(affected_assets) AS asset_id
            GROUP BY asset_id
            ORDER BY vuln_count DESC
            LIMIT 10
            """
        )

        top_actors = await pool.fetch(
            """
            SELECT actor, COUNT(*) AS count
            FROM cti_vulnerabilities,
                 jsonb_array_elements_text(threat_actors) AS actor
            GROUP BY actor
            ORDER BY count DESC
            LIMIT 10
            """
        )

        # ML model status
        from intelligence.vuln_scoring_engine import ml_status
        ml_info = ml_status()

        # Feed timestamps (from scheduler status)
        try:
            from threat_landscape.scheduler import get_feed_status
            feeds = get_feed_status()
        except Exception:
            feeds = {}

        return {
            **dict(row),
            "top_affected_assets": [dict(r) for r in top_assets],
            "top_threat_actors":   [dict(r) for r in top_actors],
            "feeds_last_updated":  feeds,
            "ml_model_version":    ml_info.get("model_version"),
            "last_training_date":  ml_info.get("last_trained"),
        }
    except Exception as exc:
        logger.error("get_cti_stats: %s", exc, exc_info=True)
        raise HTTPException(500, str(exc))


# ---------------------------------------------------------------------------
# POST /api/v1/cti/vulnerabilities/{cve_id}/acknowledge
# ---------------------------------------------------------------------------

@router.post("/vulnerabilities/{cve_id}/acknowledge")
async def acknowledge_vulnerability(
    cve_id: str, body: AcknowledgeRequest, request: Request
):
    pool = _get_pool(request)
    try:
        result = await pool.execute(
            """
            UPDATE cti_vulnerabilities
            SET status     = 'acknowledged',
                updated_at = NOW()
            WHERE cve_id = $1
            """,
            cve_id.upper(),
        )
        if result == "UPDATE 0":
            raise HTTPException(404, f"{cve_id} not found")
        return {"status": "acknowledged", "cve_id": cve_id,
                "analyst": body.analyst, "note": body.note}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(500, str(exc))


# ---------------------------------------------------------------------------
# GET /api/v1/cti/alerts
# ---------------------------------------------------------------------------

@router.get("/alerts")
async def get_vuln_alerts(request: Request, limit: int = 50):
    pool = _get_pool(request)
    try:
        rows = await pool.fetch(
            """
            SELECT a.id, a.cve_id, a.alert_type, a.triggered_at,
                   a.score, a.severity, a.affected_assets, a.acknowledged,
                   v.title, v.vuln_severity
            FROM cti_vuln_alerts a
            LEFT JOIN cti_vulnerabilities v ON v.cve_id = a.cve_id
            ORDER BY a.triggered_at DESC
            LIMIT $1
            """,
            limit,
        )
        result = []
        for row in rows:
            d = _row_to_dict(row)
            d["affected_assets"] = _parse_jsonb(d.get("affected_assets")) or []
            result.append(d)
        return {"alerts": result}
    except Exception as exc:
        raise HTTPException(500, str(exc))


# ---------------------------------------------------------------------------
# GET /api/v1/cti/news
# ---------------------------------------------------------------------------

@router.get("/news")
async def get_cti_news(request: Request, limit: int = 100):
    pool = _get_pool(request)
    try:
        rows = await pool.fetch(
            """
            SELECT id, title, url, source, published_at, cve_mentions, fetched_at
            FROM cti_news_items
            ORDER BY COALESCE(published_at, fetched_at) DESC
            LIMIT $1
            """,
            limit,
        )
        result = []
        for row in rows:
            d = _row_to_dict(row)
            d["cve_mentions"] = _parse_jsonb(d.get("cve_mentions")) or []
            result.append(d)
        return {"news": result, "total": len(result)}
    except Exception as exc:
        raise HTTPException(500, str(exc))


# ---------------------------------------------------------------------------
# POST /api/v1/cti/trigger-pull
# ---------------------------------------------------------------------------

@router.post("/trigger-pull")
async def trigger_feed_pull(request: Request):
    """Manually trigger a full CTI feed pull."""
    try:
        import asyncio
        from threat_landscape.scheduler import (
            job_pull_cti_cve_feeds,
            job_pull_epss,
            job_pull_security_news,
        )
        asyncio.create_task(job_pull_cti_cve_feeds())
        asyncio.create_task(job_pull_security_news())
        return {"status": "triggered", "message": "CTI feed pull started in background"}
    except ImportError as exc:
        return {"status": "partial", "message": f"Some jobs not available: {exc}"}
    except Exception as exc:
        raise HTTPException(500, str(exc))


# ---------------------------------------------------------------------------
# GET /api/v1/cti/assets
# ---------------------------------------------------------------------------

@router.get("/assets")
async def get_assets(request: Request):
    """Return merged asset inventory (Wazuh + YAML)."""
    pool = _get_pool(request)
    try:
        from intelligence.asset_inventory import get_all_assets
        assets = await get_all_assets(pool)
        return {"assets": assets, "total": len(assets)}
    except Exception as exc:
        logger.error("get_assets: %s", exc)
        raise HTTPException(500, str(exc))


# ---------------------------------------------------------------------------
# POST /api/v1/cti/assets/rescan
# ---------------------------------------------------------------------------

@router.post("/assets/rescan")
async def trigger_asset_rescan(request: Request):
    """Trigger immediate Wazuh deep scan for all agents."""
    try:
        import asyncio
        from threat_landscape.scheduler import job_wazuh_deep_scan
        asyncio.create_task(job_wazuh_deep_scan())
        return {"status": "triggered", "message": "Wazuh deep scan started"}
    except Exception as exc:
        raise HTTPException(500, str(exc))


# ---------------------------------------------------------------------------
# GET /api/v1/cti/ml/status
# ---------------------------------------------------------------------------

@router.get("/ml/status")
async def get_ml_status(request: Request):
    from intelligence.vuln_scoring_engine import ml_status
    return ml_status()


# ---------------------------------------------------------------------------
# POST /api/v1/cti/ml/retrain
# ---------------------------------------------------------------------------

@router.post("/ml/retrain")
async def retrain_ml(request: Request):
    pool = _get_pool(request)
    try:
        from intelligence.vuln_scoring_engine import retrain_vuln_model_from_db
        import asyncio
        asyncio.create_task(retrain_vuln_model_from_db(pool))
        return {"status": "triggered", "message": "ML model retraining started in background"}
    except Exception as exc:
        raise HTTPException(500, str(exc))


# ---------------------------------------------------------------------------
# Infrastructure YAML endpoints (for Settings > Infrastructure page)
# ---------------------------------------------------------------------------

@router.get("/infrastructure/yaml")
async def get_infrastructure_yaml():
    """Return raw YAML content and parsed asset list."""
    try:
        from intelligence.asset_inventory import _load_yaml_assets
        import yaml
        assets = _load_yaml_assets()
        raw_content = ""
        if INFRA_YAML_PATH.exists():
            raw_content = INFRA_YAML_PATH.read_text(encoding="utf-8")
        return {"assets": assets, "raw_yaml": raw_content}
    except Exception as exc:
        raise HTTPException(500, str(exc))


@router.put("/infrastructure/yaml")
async def save_infrastructure_yaml(request: Request):
    """Save raw YAML content to infrastructure.yaml."""
    try:
        body = await request.json()
        raw_yaml = body.get("raw_yaml", "")
        import yaml
        # Validate YAML
        parsed = yaml.safe_load(raw_yaml)
        if not isinstance(parsed, dict) or "assets" not in parsed:
            raise HTTPException(400, "YAML must contain an 'assets' key")
        INFRA_YAML_PATH.parent.mkdir(parents=True, exist_ok=True)
        INFRA_YAML_PATH.write_text(raw_yaml, encoding="utf-8")
        return {"status": "saved", "asset_count": len(parsed.get("assets", []))}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(500, str(exc))


@router.post("/infrastructure/assets")
async def add_infrastructure_asset(asset: InfraAssetRequest):
    """Add or update an asset in infrastructure.yaml."""
    try:
        from intelligence.asset_inventory import _load_yaml_assets, save_yaml_assets
        assets = _load_yaml_assets()
        # Find existing by id or hostname
        existing_idx = next(
            (i for i, a in enumerate(assets)
             if a.get("id") == asset.id or a.get("hostname") == asset.hostname),
            None,
        )
        new_asset = asset.dict()
        if existing_idx is not None:
            assets[existing_idx] = new_asset
            action = "updated"
        else:
            assets.append(new_asset)
            action = "added"
        save_yaml_assets(assets)
        return {"status": action, "asset": new_asset}
    except Exception as exc:
        raise HTTPException(500, str(exc))


@router.delete("/infrastructure/assets/{asset_id}")
async def delete_infrastructure_asset(asset_id: str):
    """Remove an asset from infrastructure.yaml."""
    try:
        from intelligence.asset_inventory import _load_yaml_assets, save_yaml_assets
        assets = _load_yaml_assets()
        new_list = [a for a in assets
                    if a.get("id") != asset_id and a.get("hostname") != asset_id]
        if len(new_list) == len(assets):
            raise HTTPException(404, f"Asset {asset_id} not found")
        save_yaml_assets(new_list)
        return {"status": "deleted", "asset_id": asset_id}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(500, str(exc))


# ---------------------------------------------------------------------------
# LLM enrichment endpoint
# ---------------------------------------------------------------------------

@router.post("/vulnerabilities/{cve_id}/enrich")
async def enrich_vulnerability_llm(cve_id: str, request: Request):
    """Trigger LLM enrichment for a specific CVE."""
    pool  = _get_pool(request)
    redis = _get_redis(request)
    try:
        row = await pool.fetchrow(
            "SELECT * FROM cti_vulnerabilities WHERE cve_id = $1",
            cve_id.upper(),
        )
        if not row:
            raise HTTPException(404, f"{cve_id} not found")

        vuln = dict(row)
        for f in ("affected_assets", "affected_products", "threat_actors",
                  "mitre_techniques"):
            vuln[f] = _parse_jsonb(vuln.get(f)) or []

        from llm.huggingface_client import generate_vuln_explanation
        explanation = await generate_vuln_explanation(vuln, redis)

        # Store back
        await pool.execute(
            """
            UPDATE cti_vulnerabilities SET
                llm_summary        = $1,
                llm_attack_scenario= $2,
                llm_mitigation     = $3::jsonb,
                llm_long_term      = $4::jsonb,
                llm_analyst_note   = $5,
                llm_generated_at   = NOW(),
                updated_at         = NOW()
            WHERE cve_id = $6
            """,
            explanation.get("summary"),
            explanation.get("attack_scenario"),
            json.dumps(explanation.get("immediate_mitigation", [])),
            json.dumps(explanation.get("long_term_mitigation", [])),
            explanation.get("analyst_note"),
            cve_id.upper(),
        )

        return {"status": "enriched", "cve_id": cve_id, **explanation}
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("enrich_vulnerability_llm %s: %s", cve_id, exc)
        raise HTTPException(500, str(exc))
