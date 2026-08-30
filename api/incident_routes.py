"""
Incident API
=============
GET  /api/v1/incidents               — list open incidents, sorted by urgency
GET  /api/v1/incidents/{id}          — single incident (UUID or INC-XXXX ref)
GET  /api/v1/incidents/{id}/timeline — attack path timeline steps
GET  /api/v1/incidents/{id}/recommend — structured analyst recommendation
"""

from __future__ import annotations

import json
import logging
import re
import uuid as _uuid_mod
from datetime import datetime, timezone

import asyncpg
from fastapi import APIRouter, HTTPException, Query, Request

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_SRC_RE = re.compile(r"src:([^\s]+)")


def _extract_src_ip(title: str) -> str | None:
    """Extract 'src:X.X.X.X' from the auto-generated incident title."""
    m = _SRC_RE.search(title or "")
    return m.group(1) if m else None


def _row_to_dict(row: asyncpg.Record) -> dict:
    d = dict(row)
    for k, v in list(d.items()):
        if hasattr(v, "isoformat"):
            d[k] = v.isoformat()
    if "id" in d:
        d["id"] = str(d["id"])
    ids = d.get("wazuh_alert_ids")
    if isinstance(ids, str):
        try:
            d["wazuh_alert_ids"] = json.loads(ids)
        except Exception:
            pass

    # Parse JSONB fields stored as strings
    for jsonb_field in ("score_components", "misp_data", "blacklist_hits", "llm_actions", "ioc_shap_explanation"):
        val = d.get(jsonb_field)
        if isinstance(val, str):
            try:
                d[jsonb_field] = json.loads(val)
            except Exception:
                pass

    # Add frontend-compatible aliases
    d["severity"]    = d.get("urgency_label", "MEDIUM")
    d["description"] = d.get("title", "Unknown incident")
    d["score"]       = d.get("urgency_score", 0)
    d["timestamp"]   = d.get("first_event_at")
    d["first_seen"]  = d.get("first_event_at")
    d["last_seen"]   = d.get("last_event_at")
    d["source_ip"]   = _extract_src_ip(d.get("title", ""))
    d["src_ip"]      = d["source_ip"]

    # mitre_techniques as list
    tactic = d.get("mitre_tactic") or ""
    d["mitre_techniques"] = [tactic] if tactic else []

    return d


async def _fetch_incident(pool: asyncpg.Pool, incident_id: str) -> asyncpg.Record | None:
    if incident_id.upper().startswith("INC-"):
        return await pool.fetchrow(
            "SELECT * FROM incidents WHERE incident_ref = $1", incident_id.upper()
        )
    try:
        uid = _uuid_mod.UUID(incident_id)
    except ValueError:
        raise HTTPException(status_code=400,
                            detail="Invalid incident ID — use UUID or INC-XXXX")
    return await pool.fetchrow("SELECT * FROM incidents WHERE id = $1", uid)


# ---------------------------------------------------------------------------
# GET /api/v1/incidents
# ---------------------------------------------------------------------------

@router.get("")
async def list_incidents(
    request: Request,
    status: str = Query("open"),
    limit: int = Query(50, ge=1, le=200),
    sort: str = Query("desc"),
    time_range: str = Query("", description="Optional time filter, e.g. 7days"),
) -> dict:
    pool: asyncpg.Pool = request.app.state.db_pool
    if not pool:
        return {"count": 0, "incidents": []}

    order = "DESC" if sort.lower() == "desc" else "ASC"
    try:
        rows = await pool.fetch(
            f"""
            SELECT id, incident_ref, title, status,
                   urgency_score, urgency_label, top_reason,
                   threat_score, ioc_reputation_score, asset_criticality,
                   is_lateral_movement, is_data_exfiltration,
                   has_successful_login, banking_sector_relevance,
                   related_campaign_size, cluster_id, mitre_tactic,
                   first_event_at, last_event_at, created_at,
                   analyst_assigned, wazuh_alert_ids, source_ip
            FROM incidents
            WHERE status = $1
            ORDER BY urgency_score {order}
            LIMIT $2
            """,
            status, limit,
        )
    except Exception as exc:
        logger.error("list_incidents failed: %s", exc)
        return {"count": 0, "incidents": []}

    incidents = [_row_to_dict(r) for r in rows]

    # Batch GeoIP lookup (ip-api.com — free, 1 request for all IPs)
    # Populates country, src_lat, src_lon for the globe widget.
    unique_ips = list({
        inc["source_ip"] for inc in incidents
        if inc.get("source_ip") and not _is_private_ip(inc["source_ip"])
    })
    if unique_ips:
        geo_map: dict = {}
        try:
            import httpx as _httpx
            async with _httpx.AsyncClient(timeout=4.0) as _client:
                r = await _client.post(
                    "http://ip-api.com/batch",
                    json=[{"query": ip, "fields": "query,status,country,countryCode,city,lat,lon"}
                          for ip in unique_ips[:100]],
                )
                if r.status_code == 200:
                    for item in r.json():
                        if item.get("status") == "success":
                            geo_map[item["query"]] = {
                                "country":     item.get("country", ""),
                                "country_code": item.get("countryCode", ""),
                                "city":        item.get("city", ""),
                                "lat":         item.get("lat"),
                                "lon":         item.get("lon"),
                            }
        except Exception:
            pass  # Geo enrichment is best-effort; globe falls back to COUNTRY_COORDS

        for inc in incidents:
            geo = geo_map.get(inc.get("source_ip", ""), {})
            inc["country"]     = geo.get("country_code", "")
            inc["src_country"] = geo.get("country_code", "")
            inc["city"]        = geo.get("city", "")
            inc["src_lat"]     = geo.get("lat")
            inc["src_lon"]     = geo.get("lon")

    return {"count": len(incidents), "incidents": incidents}


def _is_private_ip(ip: str) -> bool:
    """Return True for RFC-1918 / loopback / link-local addresses."""
    try:
        parts = list(map(int, ip.split(".")))
        if len(parts) != 4:
            return True
        return (
            parts[0] == 10
            or (parts[0] == 172 and 16 <= parts[1] <= 31)
            or (parts[0] == 192 and parts[1] == 168)
            or parts[0] == 127
            or (parts[0] == 169 and parts[1] == 254)
        )
    except Exception:
        return True


# ---------------------------------------------------------------------------
# GET /api/v1/incidents/{id}
# ---------------------------------------------------------------------------

@router.get("/{incident_id}/timeline")
async def get_incident_timeline(incident_id: str, request: Request) -> dict:
    """
    Build a chronological attack-path timeline from the Wazuh alerts
    linked to this incident.
    """
    pool: asyncpg.Pool = request.app.state.db_pool
    if not pool:
        return {"steps": []}

    row = await _fetch_incident(pool, incident_id)
    if not row:
        raise HTTPException(status_code=404,
                            detail=f"Incident {incident_id!r} not found")

    ids_raw = row["wazuh_alert_ids"]
    if isinstance(ids_raw, str):
        try:
            ids_raw = json.loads(ids_raw)
        except Exception:
            ids_raw = []
    alert_ids = list(ids_raw or [])

    if not alert_ids:
        return {"steps": []}

    try:
        # Fetch up to 50 linked alerts ordered by timestamp
        alert_rows = await pool.fetch(
            """
            SELECT id, timestamp, rule_description, rule_level,
                   mitre_tactic, mitre_technique, event_type,
                   src_ip, dst_port, agent_name
            FROM wazuh_alerts
            WHERE id = ANY($1::uuid[])
            ORDER BY timestamp ASC
            LIMIT 50
            """,
            [_uuid_mod.UUID(aid) for aid in alert_ids if _is_valid_uuid(aid)],
        )
    except Exception as exc:
        logger.warning("Timeline query failed: %s", exc)
        return {"steps": []}

    steps = []
    for a in alert_rows:
        tactic = (a["mitre_tactic"] or "unknown").replace("-", " ").title()
        steps.append({
            "tactic": tactic,
            "description": a["rule_description"] or "Alert",
            "detail": (
                f"src: {a['src_ip']}  →  port {a['dst_port']}  on {a['agent_name']}"
                if a["src_ip"] else a["agent_name"] or ""
            ),
            "technique_id": a["mitre_technique"] or None,
            "timestamp": a["timestamp"].isoformat() if a["timestamp"] else None,
            "rule_level": a["rule_level"],
        })

    return {"incident_id": incident_id, "steps": steps, "count": len(steps)}


@router.get("/{incident_id}")
async def get_incident(incident_id: str, request: Request) -> dict:
    pool: asyncpg.Pool = request.app.state.db_pool
    if not pool:
        raise HTTPException(status_code=503, detail="Database unavailable")
    row = await _fetch_incident(pool, incident_id)
    if not row:
        raise HTTPException(status_code=404,
                            detail=f"Incident {incident_id!r} not found")
    d = _row_to_dict(row)

    src_ip = d.get("source_ip") or d.get("src_ip") or _extract_src_ip(d.get("title", ""))

    # Live enrichment: fetch fresh GeoIP + AbuseIPDB + OTX + GreyNoise when
    # the incident pre-dates the enrichment pipeline or was stored without it.
    # Build the `enrichment` dict that the frontend IncidentDetail tabs expect.
    live_enrichment: dict = {}
    if src_ip:
        try:
            import httpx as _httpx
            import os as _os

            ABUSEIPDB_KEY = _os.getenv("ABUSEIPDB_API_KEY", "")
            OTX_KEY       = _os.getenv("OTX_API_KEY", "")

            geo_d: dict = {}
            abuse_d: dict = {}
            otx_d: dict = {}
            gn_d: dict = {}

            async with _httpx.AsyncClient(timeout=8.0) as _client:
                # GeoIP
                try:
                    r = await _client.get(
                        f"http://ip-api.com/json/{src_ip}",
                        params={"fields": "status,country,countryCode,city,org,isp,as,lat,lon"},
                    )
                    if r.status_code == 200:
                        _d = r.json()
                        if _d.get("status") == "success":
                            geo_d = {
                                "country_name": _d.get("country", ""),
                                "country":      _d.get("country", ""),
                                "city":         _d.get("city", ""),
                                "asn":          _d.get("as", ""),
                                "org":          _d.get("org", ""),
                                "isp":          _d.get("isp", ""),
                            }
                except Exception:
                    pass

                # AbuseIPDB
                if ABUSEIPDB_KEY:
                    try:
                        r = await _client.get(
                            "https://api.abuseipdb.com/api/v2/check",
                            params={"ipAddress": src_ip, "maxAgeInDays": 90},
                            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                        )
                        if r.status_code == 200:
                            _d = r.json().get("data", {})
                            abuse_d = {
                                "score":         int(_d.get("abuseConfidenceScore", 0)),
                                "total_reports": _d.get("totalReports", 0),
                                "last_reported": _d.get("lastReportedAt", ""),
                                "isp":           _d.get("isp", ""),
                                "country_code":  _d.get("countryCode", ""),
                                "usage_type":    _d.get("usageType", ""),
                                "is_tor":        _d.get("isTor", False),
                            }
                    except Exception:
                        pass

                # OTX
                if OTX_KEY:
                    try:
                        r = await _client.get(
                            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{src_ip}/general",
                            headers={"X-OTX-API-KEY": OTX_KEY},
                        )
                        if r.status_code == 200:
                            _d = r.json()
                            pulse_count = _d.get("pulse_info", {}).get("count", 0)
                            otx_d = {
                                "pulse_count":  pulse_count,
                                "threat_score": min(100, pulse_count * 10),
                                "first_seen":   _d.get("first_seen", ""),
                                "last_seen":    _d.get("last_seen", ""),
                            }
                    except Exception:
                        pass

                # GreyNoise community (unauthenticated)
                try:
                    r = await _client.get(
                        f"https://api.greynoise.io/v3/community/{src_ip}",
                        headers={"Accept": "application/json"},
                    )
                    if r.status_code == 200:
                        _d = r.json()
                        gn_d = {
                            "classification": _d.get("classification", "unknown"),
                            "name":           _d.get("name", ""),
                            "noise":          _d.get("noise", False),
                            "riot":           _d.get("riot", False),
                            "last_seen":      _d.get("last_seen", ""),
                        }
                except Exception:
                    pass

            live_enrichment = {
                "geo":        geo_d,
                "geoip":      geo_d,
                "abuseipdb":  abuse_d,
                "otx":        otx_d,
                "alienvault": otx_d,
                "greynoise":  gn_d,
            }
        except Exception as exc:
            logger.debug("Live enrichment failed for %s: %s", src_ip, exc)

    if live_enrichment:
        d["enrichment"]      = live_enrichment
        d["ioc_enrichment"]  = live_enrichment

    # Re-enrich with SHAP using live enrichment data (falls back to stored enrichment)
    shap = d.get("ioc_shap_explanation")
    if not shap or shap == {}:
        try:
            from ml.unified_ioc_scorer import get_unified_scorer
            from ml.unified_ioc_features import UnifiedIOCFeatures

            if src_ip:
                enrichment  = live_enrichment or d.get("enrichment") or {}
                abuseipdb   = enrichment.get("abuseipdb", {}) if isinstance(enrichment, dict) else {}
                additional  = enrichment.get("additional_feeds", {}) if isinstance(enrichment, dict) else {}

                feat = UnifiedIOCFeatures(
                    ioc_type_ip          = 1.0,
                    abuseipdb_confidence = float(
                        abuseipdb.get("score",
                        abuseipdb.get("confidence",
                        abuseipdb.get("abuseConfidenceScore", 0)))
                    ),
                    abuseipdb_report_count = float(
                        abuseipdb.get("total_reports",
                        abuseipdb.get("totalReports", 0))
                    ),
                    is_tor_exit_node   = float(abuseipdb.get("is_tor", False)),
                    blocklist_de_found = float(
                        additional.get("blocklist_de", {}).get("found", False)
                        if isinstance(additional, dict) else False
                    ),
                    cinsscore_found    = float(
                        additional.get("cinsscore", {}).get("found", False)
                        if isinstance(additional, dict) else False
                    ),
                )
                feat.compute_interactions()
                scorer = get_unified_scorer()
                shap_result = scorer.score(src_ip, feat, "ip")
                d["ioc_shap_explanation"] = shap_result
        except Exception as exc:
            logger.warning("SHAP re-enrichment failed: %s", exc)
            d["ioc_shap_explanation"] = {}

    return d


# ---------------------------------------------------------------------------
# GET /api/v1/incidents/{id}/recommend
# ---------------------------------------------------------------------------

@router.get("/{incident_id}/recommend")
async def recommend(incident_id: str, request: Request) -> dict:
    pool: asyncpg.Pool = request.app.state.db_pool
    if not pool:
        raise HTTPException(status_code=503, detail="Database unavailable")
    row = await _fetch_incident(pool, incident_id)
    if not row:
        raise HTTPException(status_code=404,
                            detail=f"Incident {incident_id!r} not found")

    inc = dict(row)

    # Parse stored JSONB action list (supports old list format and new tiered dict)
    llm_actions_raw = inc.get("llm_actions")
    if isinstance(llm_actions_raw, str):
        try:
            llm_actions_raw = json.loads(llm_actions_raw)
        except Exception:
            llm_actions_raw = []
    if not llm_actions_raw:
        llm_actions_raw = []

    # Detect new tiered dict format vs old flat list
    if isinstance(llm_actions_raw, dict):
        immediate_actions  = llm_actions_raw.get("immediate", [])
        short_term_actions = llm_actions_raw.get("short_term", [])
        advanced_actions   = llm_actions_raw.get("advanced", [])
    else:
        immediate_actions  = llm_actions_raw if isinstance(llm_actions_raw, list) else []
        short_term_actions = []
        advanced_actions   = []

    # If stored LLM output exists, return it directly
    if inc.get("llm_summary"):
        return {
            "incident_ref":      inc["incident_ref"],
            "urgency_label":     inc["urgency_label"],
            "urgency_score":     float(inc["urgency_score"] or 0),
            # LLM-generated fields
            "summary":           inc["llm_summary"],
            "incident_summary":  inc["llm_summary"],
            "actions":           immediate_actions,
            "immediate_actions": immediate_actions,
            "short_term_actions": short_term_actions,
            "advanced_actions":  advanced_actions,
            "analyst_note":      inc.get("llm_analyst_note", ""),
            "source":            inc.get("llm_source", "rule_based_fallback"),
            "score_explanation": inc.get("score_explanation", ""),
            "shuffle_triggered": bool(inc.get("shuffle_triggered", False)),
            # MITRE
            "mitre_techniques":  [inc.get("mitre_tactic", "")] if inc.get("mitre_tactic") else [],
            "confidence":        min(0.99, float(inc.get("urgency_score") or 0) / 100 + 0.20),
            "model_version":     "llm-v1",
            "generated_at":      datetime.now(timezone.utc).isoformat(),
        }

    # Fallback: build structured recommendation from heuristics
    rec = _build_structured_recommendation(inc)
    return {
        "incident_ref":  inc["incident_ref"],
        "urgency_label": inc["urgency_label"],
        "urgency_score": float(inc["urgency_score"] or 0),
        "summary":                rec["summary"],
        "incident_summary":       rec["summary"],
        "actions":                rec["immediate_actions"],
        "immediate_actions":      rec["immediate_actions"],
        "short_term_actions":     rec["short_term_actions"],
        "strategic_recommendations": rec["strategic_recommendations"],
        "analyst_note":           "",
        "source":                 "rule_based_fallback",
        "score_explanation":      inc.get("score_explanation", ""),
        "shuffle_triggered":      bool(inc.get("shuffle_triggered", False)),
        "mitre_techniques":       rec["mitre_techniques"],
        "confidence":             rec["confidence"],
        "model_version":          "heuristic-v1",
        "generated_at":           datetime.now(timezone.utc).isoformat(),
        "recommendation":         _build_recommendation(inc),
    }


# ---------------------------------------------------------------------------
# Recommendation engines
# ---------------------------------------------------------------------------

def _build_structured_recommendation(inc: dict) -> dict:
    label    = (inc.get("urgency_label") or "MEDIUM").upper()
    ref      = inc.get("incident_ref", "N/A")
    title    = inc.get("title", "Unknown incident")
    reason   = inc.get("top_reason") or "Aggregated threat signals"
    tactic   = (inc.get("mitre_tactic") or "unknown").replace("-", " ").title()
    exfil    = bool(inc.get("is_data_exfiltration"))
    lateral  = bool(inc.get("is_lateral_movement"))
    login_ok = bool(inc.get("has_successful_login"))
    banking  = bool(inc.get("banking_sector_relevance"))
    urgency  = float(inc.get("urgency_score") or 0)
    size     = int(inc.get("related_campaign_size") or 1)
    tactic_raw = inc.get("mitre_tactic") or ""

    summary = (
        f"Incident {ref} ({label}) — {title}. "
        f"Primary signal: {reason}. "
        f"MITRE tactic: {tactic}. "
        f"{'Banking sector relevance confirmed. ' if banking else ''}"
        f"{size} correlated alert(s)."
    )

    immediate: list[str] = []
    short_term: list[str] = []
    strategic: list[str] = []

    if label == "CRITICAL":
        immediate.append("Isolate affected host from the network immediately.")
        if login_ok:
            immediate.append("Revoke all active sessions and force password resets for compromised accounts.")
        if exfil:
            immediate.append("Block outbound traffic to attacker IP at the perimeter firewall.")
            immediate.append("Engage legal/compliance — a data breach may have occurred (GDPR/PCI-DSS).")
        if lateral:
            immediate.append("Segment the affected subnet to contain lateral movement.")
        immediate.append("Escalate to Tier 2 SOC analyst and open a P1 incident ticket.")

        short_term.append("Capture a memory image of the affected host for forensic analysis.")
        short_term.append(f"Review all {size} correlated alerts for the full attack chain.")
        short_term.append("Collect and preserve firewall, netflow, and endpoint logs.")
        short_term.append("Scan the affected network segment for additional compromise indicators.")

        strategic.append("Conduct a post-incident review and update detection rules.")
        strategic.append("Review and tighten privileged access controls.")
        strategic.append("Implement network micro-segmentation to limit blast radius.")

    elif label == "HIGH":
        immediate.append("Assign a Tier 2 analyst — investigate within 1 hour.")
        immediate.append("Block source IP at perimeter firewall if attack is ongoing.")
        if login_ok:
            immediate.append("Verify whether successful authentication was legitimate.")

        short_term.append(f"Correlate the {size} alert(s) in this incident for patterns.")
        short_term.append("Collect endpoint and network logs for the affected asset.")
        short_term.append("Scan for related IOCs across the environment.")

        strategic.append("Review detection coverage for this MITRE tactic.")
        strategic.append("Update threat intelligence feeds with observed IOCs.")

    elif label == "MEDIUM":
        short_term.append(f"Review the {size} related alert(s) for attack patterns.")
        short_term.append("Confirm asset is patched and configuration is hardened.")
        short_term.append("Check threat landscape for known campaigns using this tactic.")

        strategic.append("Document findings and monitor for escalation.")
        strategic.append("Consider tuning the detection rule to reduce false-positive rate.")

    else:  # LOW
        short_term.append("Verify if this is expected behaviour for this asset.")
        short_term.append("Close as false positive if confirmed benign.")
        strategic.append("No immediate action required — review during business hours.")

    # Confidence derived from urgency score
    confidence = min(0.99, urgency / 100.0 + 0.20)

    mitre = [tactic_raw] if tactic_raw else []

    return {
        "summary": summary,
        "immediate_actions": immediate,
        "short_term_actions": short_term,
        "strategic_recommendations": strategic,
        "mitre_techniques": mitre,
        "confidence": round(confidence, 3),
    }


def _build_recommendation(inc: dict) -> str:
    label    = (inc.get("urgency_label") or "MEDIUM").upper()
    ref      = inc.get("incident_ref", "N/A")
    title    = inc.get("title", "Unknown incident")
    reason   = inc.get("top_reason") or "Aggregated threat signals"
    tactic   = (inc.get("mitre_tactic") or "unknown").replace("-", " ").title()
    size     = int(inc.get("related_campaign_size") or 1)
    exfil    = bool(inc.get("is_data_exfiltration"))
    lateral  = bool(inc.get("is_lateral_movement"))
    login_ok = bool(inc.get("has_successful_login"))
    banking  = bool(inc.get("banking_sector_relevance"))
    threat   = float(inc.get("threat_score") or 0)
    urgency  = float(inc.get("urgency_score") or 0)
    asset_c  = int(inc.get("asset_criticality") or 5)

    lines: list[str] = []
    lines.append("=" * 65)
    lines.append(f"INCIDENT: {ref}")
    lines.append(f"  {title}")
    lines.append(f"  Priority: {label}  |  Score: {urgency:.1f}/100  |  Threat: {threat:.1f}/100")
    lines.append(f"  MITRE Tactic: {tactic}  |  Alerts: {size}  |  Asset Criticality: {asset_c}/10")
    if banking:
        lines.append("  [!] Banking sector relevance confirmed")
    lines.append("=" * 65)
    lines.append("")

    if label == "CRITICAL":
        lines.append(">>> IMMEDIATE ACTION REQUIRED <<<")
        lines.append(f"Primary driver: {reason}")
        lines.append("")
        if login_ok:
            lines.append("[COMPROMISED HOST]")
            lines.append("  The attacker has successfully authenticated.")
            lines.append("  1. Isolate the affected host from the network NOW.")
            lines.append("  2. Revoke all active sessions and force password resets.")
            lines.append("  3. Capture a memory image before rebooting (for forensics).")
            lines.append("  4. Review all lateral connections from this host in the last 24h.")
            lines.append("")
        if exfil:
            lines.append("[DATA EXFILTRATION DETECTED]")
            lines.append("  Large outbound transfer detected — potential breach in progress.")
            lines.append("  1. Block outbound traffic to attacker IP at perimeter firewall.")
            lines.append("  2. Identify and classify data transferred (GDPR/PCI-DSS may apply).")
            lines.append("  3. Engage legal/compliance and incident response retainer.")
            lines.append("  4. Preserve firewall and NetFlow logs for forensic analysis.")
            lines.append("")
        if lateral:
            lines.append("[LATERAL MOVEMENT DETECTED]")
            lines.append("  Attacker is attempting to spread within the network.")
            lines.append("  1. Review all SMB (445) and RDP (3389) traffic from affected host.")
            lines.append("  2. Check for new local/domain admin accounts created in last 24h.")
            lines.append("  3. Segment affected subnet until investigation is complete.")
            lines.append("")
        if not login_ok and not exfil and not lateral:
            lines.append("  1. Block attacker IP at the perimeter firewall immediately.")
            lines.append("  2. Review all alerts from this source in the past 24h.")
            lines.append("  3. Escalate to Tier 2 SOC analyst immediately.")

    elif label == "HIGH":
        lines.append(">>> INVESTIGATE WITHIN 1 HOUR <<<")
        lines.append(f"Primary driver: {reason}")
        lines.append("")
        lines.append("  1. Verify alert is not a false positive (check asset context).")
        lines.append(f"  2. Correlate the {size} alert(s) in this incident for patterns.")
        if login_ok:
            lines.append("  3. Confirm whether successful authentication was legitimate.")
        lines.append("  4. Collect and preserve relevant logs (auth, netflow, endpoint).")
        lines.append("  5. Consider blocking source IP if attack is ongoing.")

    elif label == "MEDIUM":
        lines.append(">>> INVESTIGATE WITHIN 4 HOURS <<<")
        lines.append(f"Primary driver: {reason}")
        lines.append("")
        lines.append(f"  1. Review the {size} related alert(s) for attack patterns.")
        lines.append("  2. Confirm asset is patched and configuration is hardened.")
        lines.append("  3. Check threat landscape for known campaigns using this tactic.")
        lines.append("  4. Document findings and monitor for escalation.")

    else:
        lines.append(">>> REVIEW DURING BUSINESS HOURS <<<")
        lines.append(f"  {reason}")
        lines.append("")
        lines.append("  1. Verify if this is expected behaviour for this asset.")
        lines.append("  2. Close as false positive if confirmed benign.")
        lines.append("  3. No immediate action required.")

    lines.append("")
    lines.append("-" * 65)
    lines.append(f"Threat landscape: GET /api/v1/landscape/relevant")
    lines.append(f"Full incident:    GET /api/v1/incidents/{ref}")
    lines.append(f"Dashboard:        GET /api/v1/dashboard/stats")

    return "\n".join(lines)


def _is_valid_uuid(val: str) -> bool:
    try:
        _uuid_mod.UUID(val)
        return True
    except (ValueError, AttributeError):
        return False
