"""
Wazuh Webhook — Alert Ingestion Pipeline
=========================================
POST /api/v1/wazuh/webhook
  Receives a Wazuh-format alert JSON, normalises it, stores it in
  wazuh_alerts, classifies the alert, enriches with MISP + feeds,
  computes a unified threat score, generates LLM explanation, creates
  or updates an incident record, and triggers Shuffle if score >= threshold.
"""

from __future__ import annotations

import json
import logging
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import asyncpg
from fastapi import APIRouter, HTTPException, Request

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/wazuh", tags=["wazuh"])

CORRELATION_WINDOW_MINUTES = int(os.getenv("CORRELATION_WINDOW_MINUTES", 30))

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_INTERNAL_PREFIXES = (
    "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.",
    "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
    "172.29.", "172.30.", "172.31.", "192.168.",
)


def _is_internal(ip: str) -> bool:
    return any(ip.startswith(p) for p in _INTERNAL_PREFIXES)


def _asset_criticality(agent_name: str) -> int:
    n = (agent_name or "").lower()
    if any(x in n for x in ("dc", "domain-controller", "ad", "ldap")):
        return 10
    if any(x in n for x in ("firewall", "fw", "router", "gateway", "gw")):
        return 9
    if any(x in n for x in ("server", "srv", "db", "sql", "mail", "exchange")):
        return 8
    return 5  # workstation default


def _agent_to_asset_type(agent_name: str) -> str:
    """Map agent name to asset_type string for scoring_engine."""
    n = (agent_name or "").lower()
    if any(x in n for x in ("dc", "domain-controller", "ad", "ldap-server")):
        return "domain_controller"
    if any(x in n for x in ("swift", "payment", "pos")):
        return "swift_gateway"
    if any(x in n for x in ("core", "cbs", "banking-server")):
        return "core_banking"
    if any(x in n for x in ("db", "sql", "database", "oracle", "mysql", "postgres")):
        return "database"
    if any(x in n for x in ("auth", "kerberos", "radius")):
        return "authentication"
    if any(x in n for x in ("web", "http", "apache", "nginx", "iis", "tomcat")):
        return "web_server"
    if any(x in n for x in ("mail", "exchange", "smtp", "pop3", "imap")):
        return "mail_server"
    if any(x in n for x in ("server", "srv")):
        return "database"
    return "workstation"


def is_off_hours(timestamp: datetime | None) -> bool:
    """Return True if timestamp is outside business hours (08:00-20:00 weekday)."""
    if timestamp is None:
        return False
    hour    = timestamp.hour
    weekday = timestamp.weekday()
    return weekday >= 5 or hour < 8 or hour >= 20


_TACTIC_NORM: dict[str, str] = {
    "credential access":    "credential-access",
    "initial access":       "initial-access",
    "command and control":  "command-and-control",
    "lateral movement":     "lateral-movement",
    "privilege escalation": "privilege-escalation",
    "defense evasion":      "defense-evasion",
}


def _normalize(raw: dict) -> dict:
    rule  = raw.get("rule", {})
    data  = raw.get("data", {})
    agent = raw.get("agent", {})
    mitre = rule.get("mitre", {})

    tactics    = mitre.get("tactic", [])
    tactic_raw = tactics[0] if tactics else ""
    tactic     = _TACTIC_NORM.get(tactic_raw.lower(), tactic_raw.lower().replace(" ", "-"))

    techniques = mitre.get("id", [])
    technique  = techniques[0] if techniques else ""

    groups     = rule.get("groups", [])
    event_type = groups[0] if groups else "unknown"

    src_ip = data.get("srcip") or None
    dst_ip = data.get("dstip") or None
    try:
        dst_port = int(data.get("dstport", 0)) if data.get("dstport") else None
    except (ValueError, TypeError):
        dst_port = None

    return {
        "wazuh_id":         raw.get("id") or str(uuid.uuid4()),
        "timestamp":        datetime.now(timezone.utc),
        "rule_id":          int(rule.get("id", 0)) if rule.get("id") else None,
        "rule_level":       int(rule.get("level", 0)),
        "rule_description": rule.get("description", ""),
        "rule_group":       event_type,
        "src_ip":           src_ip,
        "dst_ip":           dst_ip,
        "dst_port":         dst_port,
        "event_type":       event_type,
        "mitre_tactic":     tactic,
        "mitre_technique":  technique,
        "agent_name":       agent.get("name", ""),
        "agent_id":         agent.get("id", ""),
        "raw_data":         json.dumps(raw),
    }


async def _next_ref(pool: asyncpg.Pool) -> str:
    row = await pool.fetchrow("SELECT COUNT(*) AS n FROM incidents")
    n = (row["n"] if row else 0) + 1
    return f"INC-{n:04d}"


async def _find_open_incident(
    pool: asyncpg.Pool, src_ip: str, event_type: str
) -> asyncpg.Record | None:
    """
    Return an existing open incident to merge into, or None to create a new one.

    Matches when ALL of:
      - same source_ip
      - same event_type
      - created within CORRELATION_WINDOW_MINUTES (default 30 min)
      - status is not 'closed'

    Any difference in src_ip or event_type, or an expired window,
    means a new incident should be created.
    """
    if not src_ip or not event_type:
        return None
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=CORRELATION_WINDOW_MINUTES)
    return await pool.fetchrow(
        """
        SELECT id, incident_ref, title,
               threat_score, ioc_reputation_score, asset_criticality,
               is_lateral_movement, is_data_exfiltration,
               has_successful_login, banking_sector_relevance,
               related_campaign_size, mitre_tactic, wazuh_alert_ids,
               shuffle_triggered
        FROM incidents
        WHERE status != 'closed'
          AND source_ip  = $1
          AND event_type = $2
          AND created_at >= $3
        ORDER BY created_at DESC
        LIMIT 1
        """,
        src_ip, event_type, cutoff,
    )


def _incident_title(norm: dict) -> str:
    desc  = norm.get("rule_description") or "Alert"
    src   = norm.get("src_ip") or "unknown"
    agent = norm.get("agent_name") or "unknown"
    return f"{desc} — src:{src} on {agent}"


def _derive_flags(norm: dict, raw: dict) -> dict:
    groups = raw.get("rule", {}).get("groups", [])
    tactic = norm["mitre_tactic"]
    desc   = (norm.get("rule_description") or "").lower()
    return {
        "is_auth_success": any(g in ("authentication_success",) for g in groups),
        "is_lateral":      "lateral" in tactic or "lateral" in desc,
        "is_exfil":        "exfil" in tactic or any(g.lower() in ("network_anomaly",) for g in groups)
                           and int(raw.get("data", {}).get("size", 0) or 0) > 1_000_000,
        "is_c2":           "command-and-control" in tactic or "c2" in desc
                           or any(g in ("malware",) for g in groups),
        "is_banking_rel":  any(x in desc for x in ("bank", "swift", "payment", "atm", "card", "financial"))
                           or norm["rule_level"] >= 12,
    }


async def _trigger_shuffle(incident_id: str, incident_data: dict) -> bool:
    """Trigger Shuffle SOAR playbook via webhook."""
    url = os.getenv("SHUFFLE_WEBHOOK_URL", "")
    if not url:
        logger.warning("SHUFFLE_WEBHOOK_URL not set")
        return False
    import httpx
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.post(url, json={
                "incident_id":  incident_id,
                "severity":     incident_data.get("severity", ""),
                "threat_score": incident_data.get("threat_score", 0),
                "source_ip":    incident_data.get("source_ip", ""),
                "event_type":   incident_data.get("event_type", ""),
                "timestamp":    datetime.now(timezone.utc).isoformat(),
            })
        success = r.status_code in (200, 201, 202)
        if success:
            logger.info("Shuffle triggered for %s", incident_id)
        return success
    except Exception as e:
        logger.error("Shuffle trigger failed: %s", e)
        return False


# ---------------------------------------------------------------------------
# POST /api/v1/wazuh/webhook
# ---------------------------------------------------------------------------

@router.post("/webhook")
async def wazuh_webhook(request: Request) -> dict:
    try:
        raw = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")

    pool: asyncpg.Pool = request.app.state.db_pool
    if not pool:
        raise HTTPException(status_code=503, detail="Database unavailable")

    norm  = _normalize(raw)
    flags = _derive_flags(norm, raw)

    # ------------------------------------------------------------------
    # 1. Store alert
    # ------------------------------------------------------------------
    try:
        row = await pool.fetchrow(
            """
            INSERT INTO wazuh_alerts
              (wazuh_id, timestamp, rule_id, rule_level, rule_description,
               rule_group, src_ip, dst_ip, dst_port, event_type,
               mitre_tactic, mitre_technique, agent_name, agent_id,
               raw_data, alert_frequency, cluster_id)
            VALUES ($1,$2,$3,$4,$5,$6,
                    $7::inet, $8::inet, $9, $10, $11, $12,
                    $13, $14, $15::jsonb, 0, -1)
            ON CONFLICT (wazuh_id) DO UPDATE SET ingested_at = NOW()
            RETURNING id
            """,
            norm["wazuh_id"], norm["timestamp"],
            norm["rule_id"], norm["rule_level"], norm["rule_description"],
            norm["rule_group"],
            norm["src_ip"], norm["dst_ip"], norm["dst_port"],
            norm["event_type"], norm["mitre_tactic"], norm["mitre_technique"],
            norm["agent_name"], norm["agent_id"], norm["raw_data"],
        )
        alert_db_id = str(row["id"])
    except Exception as exc:
        logger.error("Alert insert failed: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail=f"DB insert failed: {exc}")

    # ------------------------------------------------------------------
    # 2. Cluster prediction (best-effort, correlation clustering kept)
    # ------------------------------------------------------------------
    cluster_id = -1
    clusterer  = getattr(request.app.state, "clusterer", None)
    if clusterer:
        try:
            cluster_id = int(clusterer.predict_cluster({
                "src_ip_asn":      "",
                "dst_port":        norm["dst_port"] or 0,
                "event_type":      norm["event_type"],
                "timestamp":       norm["timestamp"].isoformat(),
                "alert_frequency": 0,
                "country_code":    "",
                "mitre_tactic":    norm["mitre_tactic"],
            }))
            await pool.execute(
                "UPDATE wazuh_alerts SET cluster_id=$1 WHERE id=$2",
                cluster_id, uuid.UUID(alert_db_id),
            )
        except Exception as exc:
            logger.debug("Cluster prediction skipped: %s", exc)

    # ------------------------------------------------------------------
    # 3. Skip incident creation for very low-level noise
    # ------------------------------------------------------------------
    if norm["rule_level"] < 3:
        return {"received": True, "alert_id": alert_db_id,
                "cluster_id": cluster_id, "incident_id": None}

    # ------------------------------------------------------------------
    # 4. Classify alert with sentence transformer
    # ------------------------------------------------------------------
    try:
        from ml.alert_classifier import alert_classifier
        classification = alert_classifier.classify(
            norm.get("rule_description", "")
        )
    except Exception as exc:
        logger.debug("Alert classification skipped: %s", exc)
        classification = {
            "category": "unknown", "confidence": 0.0,
            "technique": "", "tactic": norm["mitre_tactic"] or "",
            "all_scores": {}, "method": "rule_based_fallback",
        }

    # ------------------------------------------------------------------
    # 5. IOC reputation score (ML model)
    # ------------------------------------------------------------------
    src_ip     = norm["src_ip"] or ""
    agent_name = norm["agent_name"] or ""
    asset_c    = _asset_criticality(agent_name)

    ioc_score = 0.0
    ioc_scorer = getattr(request.app.state, "ioc_scorer", None)
    if ioc_scorer and src_ip and not _is_internal(src_ip):
        try:
            from ml.ioc_reputation import IOCFeatures
            ioc_feat = IOCFeatures(
                abuseipdb_confidence     = min(norm["rule_level"] * 6.5, 100.0),
                greynoise_classification = 2 if norm["rule_level"] >= 10 else 1,
            )
            ioc_score = ioc_scorer.score(src_ip, ioc_feat).reputation_score
        except Exception:
            pass

    # ------------------------------------------------------------------
    # 6. Enrichment — MISP + additional feeds (external IPs only)
    # ------------------------------------------------------------------
    enriched_ctx: dict = {}
    if src_ip and not _is_internal(src_ip):
        try:
            from enrichment.pipeline import enrich_alert_ioc
            enriched_ctx = await enrich_alert_ioc(src_ip, {})
        except Exception as exc:
            logger.warning("Enrichment pipeline failed: %s", exc)

    # ------------------------------------------------------------------
    # 7. Compute unified threat score
    # ------------------------------------------------------------------
    from intelligence.scoring_engine import compute_score

    asset_type   = _agent_to_asset_type(agent_name)
    mitre_tactic = classification.get("tactic") or norm["mitre_tactic"] or ""
    mitre_tactics = [mitre_tactic] if mitre_tactic else []

    existing_count = 1
    existing = await _find_open_incident(pool, src_ip, norm["event_type"])
    if existing:
        existing_count = int(existing.get("related_campaign_size", 1)) + 1

    scoring = compute_score(
        rule_level         = norm["rule_level"],
        ioc_reputation     = ioc_score,
        asset_type         = asset_type,
        mitre_tactics      = mitre_tactics,
        is_tor_exit        = enriched_ctx.get("is_tor_exit", False),
        is_banking_malware = (
            enriched_ctx.get("is_banking_malware", False) or flags["is_banking_rel"]
        ),
        repeated_offender  = bool(existing),
        off_hours          = is_off_hours(norm["timestamp"]),
        alert_count        = existing_count,
        misp_matched       = enriched_ctx.get("misp_matched", False),
    )

    urgency_score = scoring.final_score
    urgency_label = scoring.severity
    top_reason    = scoring.explanation

    # ------------------------------------------------------------------
    # 8. Create or update incident
    # ------------------------------------------------------------------
    if existing:
        # --- UPDATE existing incident ---
        inc_id  = existing["id"]
        inc_ref = existing["incident_ref"]

        new_lateral = existing["is_lateral_movement"]      or flags["is_lateral"]
        new_exfil   = existing["is_data_exfiltration"]     or flags["is_exfil"]
        new_login   = existing["has_successful_login"]     or flags["is_auth_success"]
        new_banking = existing["banking_sector_relevance"] or flags["is_banking_rel"]
        new_threat  = max(float(existing["threat_score"] or 0), urgency_score)
        new_ioc     = max(float(existing["ioc_reputation_score"] or 0), ioc_score)
        new_size    = int(existing["related_campaign_size"]) + 1
        tactic      = norm["mitre_tactic"] or existing["mitre_tactic"] or ""

        prev_ids = existing["wazuh_alert_ids"]
        if isinstance(prev_ids, str):
            prev_ids = json.loads(prev_ids)
        prev_ids = list(prev_ids or [])
        prev_ids.append(alert_db_id)

        try:
            await pool.execute(
                """
                UPDATE incidents SET
                  threat_score=$1, ioc_reputation_score=$2,
                  is_lateral_movement=$3, is_data_exfiltration=$4,
                  has_successful_login=$5, banking_sector_relevance=$6,
                  related_campaign_size=$7, urgency_score=$8,
                  urgency_label=$9, top_reason=$10,
                  mitre_tactic=$11, last_event_at=$12,
                  wazuh_alert_ids=$13::jsonb, cluster_id=$14,
                  score_components=$15::jsonb, score_explanation=$16,
                  alert_category=$17,
                  updated_at=NOW()
                WHERE id=$18
                """,
                new_threat, new_ioc,
                new_lateral, new_exfil, new_login, new_banking,
                new_size, urgency_score, urgency_label, top_reason,
                tactic, datetime.now(timezone.utc),
                json.dumps(prev_ids), cluster_id,
                json.dumps(scoring.components), scoring.explanation,
                classification.get("category", "unknown"),
                inc_id,
            )
        except Exception as exc:
            logger.warning("Incident update with new columns failed, retrying without: %s", exc)
            await pool.execute(
                """
                UPDATE incidents SET
                  threat_score=$1, ioc_reputation_score=$2,
                  is_lateral_movement=$3, is_data_exfiltration=$4,
                  has_successful_login=$5, banking_sector_relevance=$6,
                  related_campaign_size=$7, urgency_score=$8,
                  urgency_label=$9, top_reason=$10,
                  mitre_tactic=$11, last_event_at=$12,
                  wazuh_alert_ids=$13::jsonb, cluster_id=$14,
                  updated_at=NOW()
                WHERE id=$15
                """,
                new_threat, new_ioc,
                new_lateral, new_exfil, new_login, new_banking,
                new_size, urgency_score, urgency_label, top_reason,
                tactic, datetime.now(timezone.utc),
                json.dumps(prev_ids), cluster_id, inc_id,
            )

        incident_id = str(inc_id)
        logger.info("Updated incident %s  urgency=%s (%.1f)", inc_ref, urgency_label, urgency_score)

        # SSE broadcast
        try:
            from core.sse import sse_manager
            await sse_manager.broadcast("incident_updated", {
                "id":           incident_id,
                "incident_id":  incident_id,
                "ref":          inc_ref,
                "severity":     urgency_label,
                "score":        round(urgency_score, 1),
                "threat_score": round(new_threat, 1),
            })
        except Exception:
            pass

    else:
        # --- CREATE new incident ---
        inc_ref = await _next_ref(pool)
        title   = _incident_title(norm)
        now     = datetime.now(timezone.utc)

        # Generate LLM explanation for new incidents
        incident_context = {
            "id":               inc_ref,
            "event_type":       norm.get("event_type", ""),
            "source_ip":        src_ip,
            "destination_ip":   norm.get("dst_ip") or "",
            "port":             norm.get("dst_port") or "",
            "threat_score":     urgency_score,
            "severity":         urgency_label,
            "ioc_reputation":   ioc_score,
            "score_explanation": scoring.explanation,
            "mitre_techniques": [classification.get("technique", "")],
            "mitre_tactics":    mitre_tactics,
            "alert_count":      1,
            "malware_family":   "",
            "misp":             enriched_ctx.get("misp", {}),
            "blacklist_hits":   enriched_ctx.get("blacklist_hits", []),
        }

        try:
            from llm.huggingface_client import generate_explanation
            llm_output = await generate_explanation(
                incident_context, request.app.state.redis
            )
        except Exception as exc:
            logger.warning("LLM generation failed: %s", exc)
            llm_output = {
                "summary":           f"{urgency_label} severity alert from {src_ip or 'unknown'}.",
                "immediate_actions": ["Investigate source IP", "Check asset exposure"],
                "analyst_note":      "Verify if targeted asset handles financial data.",
                "source":            "rule_based_fallback",
            }

        misp_data = enriched_ctx.get("misp", {})

        try:
            row = await pool.fetchrow(
                """
                INSERT INTO incidents
                  (incident_ref, title, status,
                   threat_score, ioc_reputation_score, asset_criticality,
                   is_lateral_movement, is_data_exfiltration,
                   has_successful_login, cve_match_found, banking_sector_relevance,
                   related_campaign_size, cluster_id, mitre_tactic,
                   urgency_score, urgency_label, top_reason,
                   first_event_at, last_event_at, wazuh_alert_ids,
                   score_components, score_explanation, alert_category,
                   llm_summary, llm_actions, llm_analyst_note, llm_source,
                   misp_matched, misp_data, blacklist_hits, shuffle_triggered,
                   source_ip, event_type, ioc_shap_explanation)
                VALUES ($1,$2,'open',
                        $3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,
                        $14,$15,$16,$17,$18,$19::jsonb,
                        $20::jsonb,$21,$22,
                        $23,$24::jsonb,$25,$26,
                        $27,$28::jsonb,$29::jsonb,$30,
                        $31,$32,$33::jsonb)
                RETURNING id
                """,
                inc_ref, title,
                urgency_score, ioc_score, asset_c,
                flags["is_lateral"], flags["is_exfil"],
                flags["is_auth_success"], False, flags["is_banking_rel"],
                1, cluster_id, norm["mitre_tactic"],
                urgency_score, urgency_label, top_reason,
                now, now, json.dumps([alert_db_id]),
                json.dumps(scoring.components), scoring.explanation,
                classification.get("category", "unknown"),
                llm_output.get("summary", ""),
                json.dumps({
                    "immediate": llm_output.get("immediate_actions", []),
                    "short_term": llm_output.get("short_term_actions", []),
                    "advanced": llm_output.get("advanced_actions", []),
                }),
                llm_output.get("analyst_note", ""),
                llm_output.get("source", "rule_based_fallback"),
                enriched_ctx.get("misp_matched", False),
                json.dumps(misp_data),
                json.dumps(enriched_ctx.get("blacklist_hits", [])),
                False,
                src_ip or None, norm["event_type"] or None,
                json.dumps(enriched_ctx.get("ioc_shap_explanation", {})),
            )
        except Exception as exc:
            logger.warning("Incident create with new columns failed, retrying without: %s", exc)
            row = await pool.fetchrow(
                """
                INSERT INTO incidents
                  (incident_ref, title, status,
                   threat_score, ioc_reputation_score, asset_criticality,
                   is_lateral_movement, is_data_exfiltration,
                   has_successful_login, cve_match_found, banking_sector_relevance,
                   related_campaign_size, cluster_id, mitre_tactic,
                   urgency_score, urgency_label, top_reason,
                   first_event_at, last_event_at, wazuh_alert_ids,
                   source_ip, event_type)
                VALUES ($1,$2,'open',
                        $3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,
                        $14,$15,$16,$17,$18,$19::jsonb,
                        $20,$21)
                RETURNING id
                """,
                inc_ref, title,
                urgency_score, ioc_score, asset_c,
                flags["is_lateral"], flags["is_exfil"],
                flags["is_auth_success"], False, flags["is_banking_rel"],
                1, cluster_id, norm["mitre_tactic"],
                urgency_score, urgency_label, top_reason,
                now, now, json.dumps([alert_db_id]),
                src_ip or None, norm["event_type"] or None,
            )
            # best-effort: store shap data if column exists
            if enriched_ctx.get("ioc_shap_explanation"):
                try:
                    await pool.execute(
                        "UPDATE incidents SET ioc_shap_explanation=$1::jsonb WHERE id=$2",
                        json.dumps(enriched_ctx["ioc_shap_explanation"]), row["id"],
                    )
                except Exception:
                    pass

        incident_id = str(row["id"])
        logger.info("Created incident %s  urgency=%s (%.1f)  title=%s",
                    inc_ref, urgency_label, urgency_score, title)

        # ------------------------------------------------------------------
        # 9. Trigger Shuffle if score >= threshold
        # ------------------------------------------------------------------
        threshold = int(os.getenv("SOAR_SCORE_THRESHOLD", "75"))
        if scoring.trigger_soar and urgency_score >= threshold:
            incident_data = {
                "severity":     urgency_label,
                "threat_score": urgency_score,
                "source_ip":    src_ip,
                "event_type":   norm.get("event_type", ""),
            }
            triggered = await _trigger_shuffle(incident_id, incident_data)
            if triggered:
                try:
                    await pool.execute(
                        """UPDATE incidents
                           SET shuffle_triggered=TRUE,
                               shuffle_triggered_at=NOW()
                           WHERE id=$1""",
                        uuid.UUID(incident_id),
                    )
                except Exception:
                    pass

        # SSE broadcast — new incident
        try:
            from core.sse import sse_manager
            await sse_manager.broadcast("new_incident", {
                "id":           incident_id,
                "ref":          inc_ref,
                "title":        title,
                "severity":     urgency_label,
                "score":        round(urgency_score, 1),
                "threat_score": round(urgency_score, 1),
                "timestamp":    now.isoformat(),
                "src_ip":       src_ip,
                "mitre_tactic": norm.get("mitre_tactic") or "",
            })
        except Exception:
            pass

    return {
        "received":     True,
        "alert_id":     alert_db_id,
        "cluster_id":   cluster_id,
        "incident_id":  incident_id,
        "incident_ref": inc_ref,
    }
