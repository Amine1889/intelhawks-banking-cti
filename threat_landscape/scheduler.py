"""
Master Scheduler — Threat Landscape + CTI Feed Orchestration
==============================================================
APScheduler drives all feed pulls and intelligence processing.

Intervals:
  Every 15 min  — NVD CVE stream → cti_vulnerabilities
  Every 30 min  — Security news RSS, vuln rescoring, LLM enrichment
  Every 1h      — Wazuh deep scan
  Every 2h      — IOC feeds + MISP proactive pull
  Every 6h      — GitHub PoC check, CISA RSS
  Every 24h     — EPSS scores, MITRE ATT&CK, asset sync
  Every 7 days  — ML model retraining
  On startup    — ALL feeds bootstrap
"""

from __future__ import annotations

import asyncio
import logging
import os
from datetime import datetime, timezone

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger

logger = logging.getLogger(__name__)

# Intervals (hours) — overridable via .env
CVE_FEED_INTERVAL_H   = int(os.getenv("CVE_FEED_INTERVAL_HOURS", "6"))
IOC_FEED_INTERVAL_H   = int(os.getenv("IOC_FEED_INTERVAL_HOURS", "2"))
MITRE_FEED_INTERVAL_H = int(os.getenv("MITRE_FEED_INTERVAL_HOURS", "24"))

# Feed status tracking
_feed_status: dict[str, dict] = {}


def _record_feed_run(feed_name: str, success: bool, item_count: int = 0) -> None:
    _feed_status[feed_name] = {
        "last_run":   datetime.now(timezone.utc).isoformat(),
        "success":    success,
        "item_count": item_count,
    }


def get_feed_status() -> dict[str, dict]:
    return dict(_feed_status)


# ---------------------------------------------------------------------------
# Helper: get shared DB pool
# ---------------------------------------------------------------------------

async def _get_db_pool():
    """Lazy-import DB pool from FastAPI app state, or create a fresh one."""
    try:
        import asyncpg
        db_dsn = os.getenv(
            "DATABASE_URL",
            "postgresql://tip_user:tip_pass@localhost:5432/tip_db",
        )
        return await asyncpg.create_pool(db_dsn, min_size=1, max_size=5)
    except Exception as exc:
        logger.error("_get_db_pool failed: %s", exc)
        return None


# ---------------------------------------------------------------------------
# CTI: 15-minute NVD pull → cti_vulnerabilities
# ---------------------------------------------------------------------------

async def job_pull_cti_cve_feeds() -> None:
    """Pull NVD CVEs (last 15 min) + CISA KEV → upsert to cti_vulnerabilities."""
    logger.info("[15min] CTI CVE feed pull")
    pool = await _get_db_pool()
    if not pool:
        _record_feed_run("cti_nvd", False)
        return
    try:
        from threat_landscape.feeds.cve_feed import pull_nvd_cves, pull_cisa_kev, ingest_cves_to_db

        async with pool.acquire() as conn:
            pass  # confirm pool works

        records = await pull_nvd_cves(hours_back=0.25)
        kev_map = await pull_cisa_kev()
        count   = await ingest_cves_to_db(pool, records, kev_map)
        _record_feed_run("cti_nvd", True, count)
        logger.info("[15min] CTI CVE feed: %d records ingested", count)
    except Exception as exc:
        logger.error("[15min] CTI CVE feed failed: %s", exc, exc_info=True)
        _record_feed_run("cti_nvd", False)
    finally:
        await pool.close()


# ---------------------------------------------------------------------------
# CTI: 30-minute security news RSS
# ---------------------------------------------------------------------------

async def job_pull_security_news() -> None:
    """Pull security news RSS, extract CVE mentions, mark trending."""
    logger.info("[30min] Security news pull")
    pool = await _get_db_pool()
    if not pool:
        _record_feed_run("security_news", False)
        return
    try:
        from threat_landscape.feeds.news_feed import pull_security_news, ingest_news_to_db
        items = await pull_security_news()
        stored, cves = await ingest_news_to_db(pool, items)
        _record_feed_run("security_news", True, stored)
        logger.info("[30min] News: %d items, %d CVEs mentioned", stored, len(cves))
    except Exception as exc:
        logger.error("[30min] News feed failed: %s", exc, exc_info=True)
        _record_feed_run("security_news", False)
    finally:
        await pool.close()


# ---------------------------------------------------------------------------
# CTI: 30-minute vulnerability rescoring
# ---------------------------------------------------------------------------

async def job_rescore_vulnerabilities() -> None:
    """Re-score all unacknowledged vulnerabilities with latest asset/feed data."""
    logger.info("[30min] Vulnerability rescoring")
    pool = await _get_db_pool()
    if not pool:
        return
    try:
        from intelligence.vuln_scoring_engine import rescore_all_vulnerabilities
        count = await rescore_all_vulnerabilities(pool)
        _record_feed_run("vuln_rescore", True, count)
        logger.info("[30min] Rescored %d vulnerabilities", count)
    except Exception as exc:
        logger.error("[30min] Vuln rescore failed: %s", exc, exc_info=True)
        _record_feed_run("vuln_rescore", False)
    finally:
        await pool.close()


# ---------------------------------------------------------------------------
# CTI: 30-minute LLM enrichment
# ---------------------------------------------------------------------------

async def job_llm_enrich_vulnerabilities() -> None:
    """Enrich new HIGH/CRITICAL vulns without LLM summary."""
    logger.info("[30min] LLM vuln enrichment")
    pool = await _get_db_pool()
    if not pool:
        return
    try:
        from llm.huggingface_client import generate_vuln_explanation
        import json as _json

        rows = await pool.fetch(
            """
            SELECT id, cve_id, title, description, cvss_v3_score, cvss_v3_severity,
                   attack_vector, attack_complexity, epss_score, epss_percentile,
                   is_cisa_kev, has_public_poc, affected_products, affected_assets,
                   threat_actors, mitre_techniques, patch_available, patch_url,
                   vuln_score, vuln_severity
            FROM cti_vulnerabilities
            WHERE vuln_severity IN ('CRITICAL', 'HIGH')
              AND llm_summary IS NULL
              AND status != 'acknowledged'
            ORDER BY vuln_score DESC
            LIMIT 20
            """
        )

        enriched = 0
        for row in rows:
            vuln = dict(row)
            for f in ("affected_products", "affected_assets", "threat_actors",
                      "mitre_techniques"):
                vuln[f] = vuln.get(f) or []
                if isinstance(vuln[f], str):
                    try:
                        vuln[f] = _json.loads(vuln[f])
                    except Exception:
                        vuln[f] = []

            try:
                explanation = await generate_vuln_explanation(vuln)
                await pool.execute(
                    """
                    UPDATE cti_vulnerabilities SET
                        llm_summary         = $1,
                        llm_attack_scenario = $2,
                        llm_mitigation      = $3::jsonb,
                        llm_long_term       = $4::jsonb,
                        llm_analyst_note    = $5,
                        llm_generated_at    = NOW(),
                        updated_at          = NOW()
                    WHERE id = $6
                    """,
                    explanation.get("summary"),
                    explanation.get("attack_scenario"),
                    _json.dumps(explanation.get("immediate_mitigation", [])),
                    _json.dumps(explanation.get("long_term_mitigation", [])),
                    explanation.get("analyst_note"),
                    row["id"],
                )
                enriched += 1
            except Exception as exc:
                logger.debug("LLM enrich failed for %s: %s", row.get("cve_id"), exc)

        _record_feed_run("llm_enrich", True, enriched)
        logger.info("[30min] LLM enrichment: %d vulns enriched", enriched)
    except Exception as exc:
        logger.error("[30min] LLM enrich failed: %s", exc, exc_info=True)
        _record_feed_run("llm_enrich", False)
    finally:
        await pool.close()


# ---------------------------------------------------------------------------
# CTI: 1-hour Wazuh deep scan
# ---------------------------------------------------------------------------

async def job_wazuh_deep_scan() -> None:
    """Pull Wazuh syscollector data for all agents."""
    logger.info("[1h] Wazuh deep scan")
    if not os.getenv("AUTO_SYNC_ASSETS_FROM_WAZUH", "true").lower() == "true":
        _record_feed_run("wazuh_deep_scan", True, 0)
        return
    try:
        from api.wazuh_asset_sync import sync_assets_from_wazuh
        count = await sync_assets_from_wazuh()
        _record_feed_run("wazuh_deep_scan", True, count)
        logger.info("[1h] Wazuh deep scan: %d assets synced", count)
    except ImportError:
        logger.warning("[1h] wazuh_asset_sync not found — skipping")
        _record_feed_run("wazuh_deep_scan", True, 0)
    except Exception as exc:
        logger.warning("[1h] Wazuh deep scan failed: %s", exc)
        _record_feed_run("wazuh_deep_scan", False)


# ---------------------------------------------------------------------------
# CTI: 2-hour MISP proactive pull
# ---------------------------------------------------------------------------

async def job_misp_proactive_pull() -> None:
    """Pull MISP events modified in last 2 hours, update cti_vulnerabilities.

    Uses direct httpx calls — no MISPClient class needed.
    Skips gracefully when MISP_URL / MISP_API_KEY are not configured.
    """
    logger.info("[2h] MISP proactive pull")

    misp_url        = os.getenv("MISP_URL", "")
    misp_key        = os.getenv("MISP_API_KEY", "")
    misp_verify_ssl = os.getenv("MISP_VERIFY_SSL", "false").lower() == "true"

    if not misp_url or not misp_key:
        logger.info("[2h] MISP not configured (MISP_URL/MISP_API_KEY not set) — skipping")
        _record_feed_run("misp_pull", True, 0)
        return

    pool = await _get_db_pool()
    if not pool:
        _record_feed_run("misp_pull", False)
        return

    try:
        import httpx
        import json as _json
        from datetime import timedelta

        since = datetime.now(timezone.utc) - timedelta(hours=2)

        async with httpx.AsyncClient(verify=misp_verify_ssl, timeout=30.0) as client:
            r = await client.post(
                f"{misp_url}/events/restSearch",
                headers={
                    "Authorization": misp_key,
                    "Accept":        "application/json",
                    "Content-Type":  "application/json",
                },
                json={
                    "returnFormat": "json",
                    "timestamp":    int(since.timestamp()),
                    "limit":        100,
                },
            )

        if r.status_code != 200:
            logger.warning("[2h] MISP returned HTTP %s — skipping", r.status_code)
            _record_feed_run("misp_pull", False, 0)
            return

        events  = r.json().get("response", [])
        updated = 0

        for event_wrapper in events:
            event      = event_wrapper.get("Event", event_wrapper)
            attributes = event.get("Attribute", [])
            tags       = [t.get("name", "") for t in event.get("Tag", [])]
            event_info = event.get("info", "")

            # Extract threat-actor tags
            actors = [
                t.split(":", 1)[1].strip()
                for t in tags
                if "threat-actor" in t.lower() or "actor:" in t.lower()
            ]

            # Find CVE-typed attributes
            cve_attrs = [a for a in attributes if a.get("type") == "vulnerability"]

            for attr in cve_attrs:
                cve_id = attr.get("value", "").upper()
                if not cve_id.startswith("CVE-"):
                    continue
                try:
                    await pool.execute(
                        """
                        UPDATE cti_vulnerabilities
                        SET misp_matched  = TRUE,
                            misp_events   = CASE
                                WHEN misp_events IS NULL OR misp_events = '[]'::jsonb
                                THEN $1::jsonb
                                ELSE (
                                    SELECT jsonb_agg(DISTINCT elem)
                                    FROM (
                                        SELECT jsonb_array_elements(
                                            COALESCE(misp_events,'[]'::jsonb) || $1::jsonb
                                        ) AS elem
                                    ) sub
                                    LIMIT 5
                                )
                            END,
                            threat_actors = CASE
                                WHEN $2::jsonb = '[]'::jsonb THEN threat_actors
                                WHEN threat_actors IS NULL OR threat_actors = '[]'::jsonb
                                THEN $2::jsonb
                                ELSE (
                                    SELECT jsonb_agg(DISTINCT elem)
                                    FROM (
                                        SELECT jsonb_array_elements_text(
                                            COALESCE(threat_actors,'[]'::jsonb) || $2::jsonb
                                        ) AS elem
                                    ) sub
                                )
                            END,
                            updated_at    = NOW()
                        WHERE cve_id = $3
                        """,
                        _json.dumps([event_info] if event_info else []),
                        _json.dumps(actors),
                        cve_id,
                    )
                    updated += 1
                except Exception:
                    pass

        _record_feed_run("misp_pull", True, updated)
        logger.info("[2h] MISP pull: %d CVEs updated", updated)
    except Exception as exc:
        logger.warning("[2h] MISP pull failed (non-fatal): %s", exc)
        _record_feed_run("misp_pull", True, 0)
    finally:
        if pool:
            await pool.close()


# ---------------------------------------------------------------------------
# CTI: MITRE ATT&CK → cti_vulnerabilities mapping
# ---------------------------------------------------------------------------

async def job_map_mitre_to_cves() -> None:
    """Map MITRE ATT&CK techniques to CVEs stored in cti_vulnerabilities.

    Uses attack-vector → tactic and CVE description keyword heuristics to
    assign real technique IDs from the cached MITRE bundle.
    Also derives banking threat actors whose TTPs overlap with the matched
    techniques and writes them to the threat_actors column.

    Only processes CVEs that have no techniques yet (idempotent).
    """
    logger.info("[6h] MITRE→CVE technique mapping")
    pool = await _get_db_pool()
    if not pool:
        _record_feed_run("mitre_cve_mapping", False)
        return

    try:
        import json as _json
        from threat_landscape.feeds.mitre_feed import (
            get_all_techniques,
            pull_mitre_attack_updates,
        )
        from threat_landscape.feeds.banking_feed import BANKING_THREAT_ACTORS

        # Ensure the MITRE bundle cache exists; download if missing
        techniques_db = await get_all_techniques()
        if not techniques_db:
            logger.info("[6h] MITRE cache empty — downloading bundle first")
            await pull_mitre_attack_updates()
            techniques_db = await get_all_techniques()

        if not techniques_db:
            logger.warning("[6h] MITRE ATT&CK bundle unavailable — skipping CVE mapping")
            _record_feed_run("mitre_cve_mapping", False)
            return

        # Build a lookup: technique_id (e.g. "T1190") → MitreTechnique
        tech_by_id: dict[str, object] = {}
        for t in techniques_db.values():
            tech_by_id[t.technique_id] = t
        known_ids: set[str] = set(tech_by_id.keys())

        # ----------------------------------------------------------------
        # Attack vector → primary technique IDs
        # ----------------------------------------------------------------
        AV_TECHNIQUES: dict[str, list[str]] = {
            "NETWORK":          ["T1190", "T1133"],   # Exploit Public-Facing App, External Remote Services
            "ADJACENT_NETWORK": ["T1200", "T1021"],   # Hardware Additions, Remote Services
            "ADJACENT":         ["T1200", "T1021"],
            "LOCAL":            ["T1068", "T1203"],   # Exploit for Priv Esc, Exploit for Client Execution
            "PHYSICAL":         ["T1200"],
        }

        # ----------------------------------------------------------------
        # CVE description keywords → technique IDs
        # ----------------------------------------------------------------
        KW_TECHNIQUES: dict[str, list[str]] = {
            "remote code execution":  ["T1190", "T1059"],
            "arbitrary code":         ["T1190", "T1059"],
            "sql injection":          ["T1190"],
            "command injection":      ["T1059"],
            "os command":             ["T1059"],
            "cross-site scripting":   ["T1059"],
            "buffer overflow":        ["T1203"],
            "heap overflow":          ["T1203"],
            "use-after-free":         ["T1203"],
            "use after free":         ["T1203"],
            "integer overflow":       ["T1203"],
            "format string":          ["T1203"],
            "memory corruption":      ["T1203"],
            "out-of-bounds":          ["T1203"],
            "out of bounds":          ["T1203"],
            "null pointer":           ["T1203"],
            "deserialization":        ["T1059"],
            "privilege escalation":   ["T1068"],
            "local privilege":        ["T1068"],
            "authentication bypass":  ["T1078"],
            "bypass authentication":  ["T1078"],
            "credential":             ["T1110"],
            "path traversal":         ["T1083"],
            "directory traversal":    ["T1083"],
            "file disclosure":        ["T1083"],
            "information disclosure": ["T1083"],
            "denial of service":      ["T1499"],
            "server-side request":    ["T1190"],
            "xml external":           ["T1190"],
            "xxe":                    ["T1190"],
            "open redirect":          ["T1190"],
        }

        def _match_cve(
            description: str,
            attack_vector: str,
        ) -> list[str]:
            matched: set[str] = set()

            # Attack-vector based techniques
            av = (attack_vector or "NETWORK").upper().replace(" ", "_")
            for tid in AV_TECHNIQUES.get(av, ["T1190"]):
                if tid in known_ids:
                    matched.add(tid)

            # Keyword-based techniques
            desc_lower = (description or "").lower()
            for kw, tids in KW_TECHNIQUES.items():
                if kw in desc_lower:
                    for tid in tids:
                        if tid in known_ids:
                            matched.add(tid)

            return list(matched)[:6]   # cap per CVE

        def _actors_for_techniques(technique_ids: list[str]) -> list[str]:
            """Return banking actor names whose known TTPs overlap the matched techniques."""
            tid_set = set(technique_ids)
            actors: list[str] = []
            for actor_name, profile in BANKING_THREAT_ACTORS.items():
                for ttp in profile.get("common_ttps", []):
                    # Match exact TID or parent (e.g. T1059 matches T1059.001)
                    base = ttp.split(".")[0]
                    if ttp in tid_set or base in tid_set:
                        actors.append(actor_name)
                        break
            return actors

        # Fetch CVEs that have no techniques mapped yet
        rows = await pool.fetch(
            """
            SELECT id, cve_id, description, attack_vector, cvss_v3_severity
            FROM cti_vulnerabilities
            WHERE (mitre_techniques IS NULL OR mitre_techniques = '[]'::jsonb)
            ORDER BY vuln_score DESC NULLS LAST
            LIMIT 1000
            """
        )

        mapped = 0
        for row in rows:
            technique_ids = _match_cve(row["description"], row["attack_vector"])
            if not technique_ids:
                continue

            actors = _actors_for_techniques(technique_ids)

            try:
                await pool.execute(
                    """
                    UPDATE cti_vulnerabilities
                    SET mitre_techniques = $1::jsonb,
                        threat_actors    = CASE
                            WHEN threat_actors IS NULL
                              OR threat_actors = '[]'::jsonb
                            THEN $2::jsonb
                            ELSE threat_actors
                        END,
                        updated_at = NOW()
                    WHERE id = $3
                    """,
                    _json.dumps(technique_ids),
                    _json.dumps(actors),
                    row["id"],
                )
                mapped += 1
            except Exception as exc:
                logger.debug("MITRE map failed for %s: %s", row["cve_id"], exc)

        _record_feed_run("mitre_cve_mapping", True, mapped)
        logger.info("[6h] MITRE→CVE mapping complete: %d CVEs mapped", mapped)

    except Exception as exc:
        logger.error("[6h] MITRE→CVE mapping failed: %s", exc, exc_info=True)
        _record_feed_run("mitre_cve_mapping", False)
    finally:
        await pool.close()


# ---------------------------------------------------------------------------
# CTI: 6-hour GitHub PoC check
# ---------------------------------------------------------------------------

async def job_check_poc() -> None:
    """Check GitHub for new PoC exploits for CRITICAL/HIGH CVEs."""
    logger.info("[6h] GitHub PoC check")
    pool = await _get_db_pool()
    if not pool:
        return
    try:
        from threat_landscape.feeds.poc_feed import update_poc_status_in_db
        count = await update_poc_status_in_db(pool)
        _record_feed_run("poc_check", True, count)
        logger.info("[6h] PoC check: %d CVEs updated", count)
    except Exception as exc:
        logger.error("[6h] PoC check failed: %s", exc, exc_info=True)
        _record_feed_run("poc_check", False)
    finally:
        await pool.close()


# ---------------------------------------------------------------------------
# CTI: 24-hour EPSS update
# ---------------------------------------------------------------------------

async def job_pull_epss() -> None:
    """Download and apply EPSS scores to cti_vulnerabilities."""
    logger.info("[24h] EPSS score update")
    pool = await _get_db_pool()
    if not pool:
        return
    try:
        from threat_landscape.feeds.epss_feed import pull_epss_scores, update_epss_scores_in_db
        scores  = await pull_epss_scores()
        updated = await update_epss_scores_in_db(pool, scores)
        _record_feed_run("epss_daily", True, updated)
        logger.info("[24h] EPSS: %d scores updated", updated)
    except Exception as exc:
        logger.error("[24h] EPSS update failed: %s", exc, exc_info=True)
        _record_feed_run("epss_daily", False)
    finally:
        await pool.close()


# ---------------------------------------------------------------------------
# CTI: 7-day ML model retrain
# ---------------------------------------------------------------------------

async def job_retrain_vuln_ml() -> None:
    """Retrain RandomForest vulnerability scoring model."""
    logger.info("[7d] Vuln ML model retrain")
    pool = await _get_db_pool()
    if not pool:
        return
    try:
        from intelligence.vuln_scoring_engine import retrain_vuln_model_from_db
        meta = await retrain_vuln_model_from_db(pool)
        _record_feed_run("vuln_ml_retrain", True, meta.get("n_samples", 0))
        logger.info("[7d] Vuln ML retrain complete: %s", meta)
    except Exception as exc:
        logger.error("[7d] Vuln ML retrain failed: %s", exc, exc_info=True)
        _record_feed_run("vuln_ml_retrain", False)
    finally:
        await pool.close()


# ---------------------------------------------------------------------------
# Legacy 2-hour jobs (unchanged)
# ---------------------------------------------------------------------------

async def job_pull_ioc_feeds() -> None:
    """Pull OTX, Feodo, URLhaus, Emerging Threats; match against Wazuh."""
    logger.info("[2h job] Pulling IOC feeds")
    try:
        from threat_landscape.feeds.ioc_feeds import pull_all_ioc_feeds
        from threat_landscape.feeds.banking_feed import check_otx_pulses_for_actors
        from threat_landscape.feeds.campaign_feed import build_campaigns_from_pulses
        from threat_landscape.feeds.ioc_feeds import pull_otx_pulses
        from threat_landscape.relevance.ioc_matcher import IOCMatcher
        from threat_landscape.enrichment.context_builder import build_ioc_match_panel_item
        from threat_landscape.alerts.landscape_alerter import LandscapeAlerter

        all_iocs = await pull_all_ioc_feeds()
        _record_feed_run("otx_ioc", True, len(all_iocs))

        from threat_landscape.feeds.ioc_feeds import OTX_API_KEY
        if OTX_API_KEY:
            otx_pulses  = await pull_otx_pulses()
            actor_alerts = await check_otx_pulses_for_actors(otx_pulses)
            campaigns    = build_campaigns_from_pulses(otx_pulses)
            _record_feed_run("otx_campaigns", True, len(campaigns))
        else:
            campaigns = []

        matcher = IOCMatcher()
        await matcher.upsert_ioc_database(all_iocs)
        env_matches, new_iocs = await matcher.match_iocs_batch(all_iocs)
        await matcher.store_match_alerts(env_matches)
        await matcher.store_match_alerts(new_iocs)
        _record_feed_run("ioc_matching", True, len(env_matches))

        alerter    = LandscapeAlerter()
        from threat_landscape.enrichment.context_builder import build_campaign_panel_item
        panel_items = [build_ioc_match_panel_item(a) for a in env_matches]
        panel_items += [build_ioc_match_panel_item(a) for a in new_iocs if a.severity == "HIGH"]
        panel_items += [build_campaign_panel_item(c) for c in campaigns if c.is_banking_relevant]
        if panel_items:
            await alerter.process_panel_items(panel_items)

        logger.info("[2h] IOC feeds complete: %d IOCs, %d env matches, %d campaigns",
                    len(all_iocs), len(env_matches), len(campaigns))
    except Exception as exc:
        logger.error("[2h] IOC feed job failed: %s", exc, exc_info=True)
        _record_feed_run("ioc_feeds", False)


# ---------------------------------------------------------------------------
# Legacy 6-hour jobs (unchanged — landscape pipeline)
# ---------------------------------------------------------------------------

async def job_pull_cve_feeds() -> None:
    """Legacy CVE feed for landscape_alerts (6h interval)."""
    logger.info("[6h job] Pulling CVE feeds (landscape)")
    try:
        from threat_landscape.feeds.cve_feed import pull_cves_with_kev_flag
        from threat_landscape.relevance.cve_matcher import CVEMatcher
        from threat_landscape.enrichment.context_builder import build_cve_panel_item
        from threat_landscape.alerts.landscape_alerter import LandscapeAlerter

        cves    = await pull_cves_with_kev_flag(hours_back=float(CVE_FEED_INTERVAL_H))
        _record_feed_run("nvd", True, len(cves))

        matcher = CVEMatcher()
        alerts  = await matcher.match_cves(cves)
        await matcher.store_alerts(alerts)
        _record_feed_run("cve_matching", True, len(alerts))

        if alerts:
            panel_items = [build_cve_panel_item(a) for a in alerts]
            alerter = LandscapeAlerter()
            await alerter.process_panel_items(panel_items)

        logger.info("[6h] Landscape CVE feeds: %d CVEs → %d alerts", len(cves), len(alerts))
    except Exception as exc:
        logger.error("[6h] Landscape CVE feed failed: %s", exc, exc_info=True)
        _record_feed_run("nvd", False)


async def job_pull_cisa_rss() -> None:
    """Pull CISA advisories RSS and flag banking-relevant items."""
    logger.info("[6h job] Pulling CISA RSS")
    try:
        from threat_landscape.feeds.ioc_feeds import pull_cisa_alerts_rss
        from threat_landscape.feeds.banking_feed import generate_actor_alerts_from_text
        from threat_landscape.alerts.landscape_alerter import LandscapeAlerter
        from threat_landscape.enrichment.context_builder import PanelItem

        advisories = await pull_cisa_alerts_rss()
        _record_feed_run("cisa_rss", True, len(advisories))

        panel_items: list[PanelItem] = []
        for adv in advisories:
            combined_text = adv["title"] + " " + adv["description"]
            actor_alerts_raw = generate_actor_alerts_from_text(
                combined_text, "CISA_RSS", adv["link"], adv["title"]
            )
            for aa in actor_alerts_raw:
                panel_items.append(PanelItem(
                    type="ACTOR", priority=aa.threat_level, icon="actor",
                    title=f"Threat actor active: {aa.actor_name}",
                    detail=f"Mentioned in CISA advisory: {adv['title'][:100]}",
                    relevance_score=0.80, source="CISA_RSS",
                    detected_at=datetime.now(timezone.utc),
                    banking_actors=[aa.actor_name],
                    ttps=aa.common_ttps[:5],
                    raw_id=f"actor:{aa.actor_name}",
                ))

        if panel_items:
            alerter = LandscapeAlerter()
            await alerter.process_panel_items(panel_items)
    except Exception as exc:
        logger.error("[6h] CISA RSS job failed: %s", exc, exc_info=True)
        _record_feed_run("cisa_rss", False)


# ---------------------------------------------------------------------------
# Legacy 24-hour jobs
# ---------------------------------------------------------------------------

async def job_pull_mitre_updates() -> None:
    """Pull MITRE ATT&CK updates and match new/modified techniques."""
    logger.info("[24h job] Pulling MITRE ATT&CK updates")
    try:
        from threat_landscape.feeds.mitre_feed import pull_mitre_attack_updates
        from threat_landscape.relevance.technique_matcher import TechniqueMatcher
        from threat_landscape.enrichment.context_builder import build_technique_panel_item
        from threat_landscape.alerts.landscape_alerter import LandscapeAlerter

        delta = await pull_mitre_attack_updates()
        _record_feed_run("mitre_attack", True)

        if not delta.has_changes():
            logger.info("[24h] MITRE ATT&CK: no changes detected")
            return

        matcher = TechniqueMatcher()
        alerts: list = []
        if delta.new_techniques:
            alerts += await matcher.match_techniques_batch(delta.new_techniques, is_new=True)
        if delta.modified_techniques:
            alerts += await matcher.match_techniques_batch(delta.modified_techniques, is_new=False)

        if alerts:
            await matcher.store_alerts(alerts)
            panel_items = [build_technique_panel_item(a) for a in alerts]
            alerter = LandscapeAlerter()
            await alerter.process_panel_items(panel_items)

        _record_feed_run("technique_matching", True, len(alerts))
    except Exception as exc:
        logger.error("[24h] MITRE job failed: %s", exc, exc_info=True)
        _record_feed_run("mitre_attack", False)


async def job_retrain_ml_models() -> None:
    """Retrain ML Model 1 (AlertClusterer) on rolling 30-day Wazuh data."""
    logger.info("[24h job] Retraining ML models")
    try:
        from ml.correlation_clustering import AlertClusterer
        import asyncpg

        db_dsn = os.getenv("DATABASE_URL", "postgresql://tip_user:tip_pass@localhost:5432/tip_db")
        pool   = await asyncpg.create_pool(db_dsn, min_size=1, max_size=3)
        rows   = await pool.fetch(
            """
            SELECT src_ip, src_ip_asn AS src_ip_asn, dst_port, rule_group AS event_type,
                   timestamp, alert_frequency, country_code, mitre_tactic
            FROM wazuh_alerts
            WHERE timestamp >= NOW() - INTERVAL '30 days'
            LIMIT 50000
            """
        )
        await pool.close()

        if len(rows) < 50:
            logger.warning("[24h] Too few alerts for ML retrain (%d rows)", len(rows))
            return

        alerts = [dict(row) for row in rows]
        try:
            clusterer = AlertClusterer.load()
            result = clusterer.fit(alerts)
        except (FileNotFoundError, Exception):
            clusterer = AlertClusterer()
            result = clusterer.fit(alerts)

        clusterer.save()
        _record_feed_run("ml_retrain", True, result.n_alerts_trained)
        logger.info("[24h] ML retrain: %d alerts → %d clusters",
                    result.n_alerts_trained, result.n_clusters)
    except Exception as exc:
        logger.error("[24h] ML retrain job failed: %s", exc, exc_info=True)
        _record_feed_run("ml_retrain", False)


async def job_sync_asset_inventory() -> None:
    """Refresh asset inventory from Wazuh syscollector API."""
    logger.info("[24h job] Syncing asset inventory from Wazuh")
    if not os.getenv("AUTO_SYNC_ASSETS_FROM_WAZUH", "true").lower() == "true":
        _record_feed_run("asset_sync", True, 0)
        return
    try:
        from api.wazuh_asset_sync import sync_assets_from_wazuh
        count = await sync_assets_from_wazuh()
        logger.info("[24h] Asset sync: %d assets", count)
        _record_feed_run("asset_sync", True, count)
    except ImportError:
        logger.warning("[24h] wazuh_asset_sync module not found")
        _record_feed_run("asset_sync", True, 0)
    except Exception as exc:
        logger.warning("[24h] Asset sync failed: %s", exc)
        _record_feed_run("asset_sync", True, 0)


# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------

async def bootstrap() -> None:
    """Run all feeds immediately on startup."""
    logger.info("Bootstrap: running all feeds on startup")

    # CTI pipeline first
    await asyncio.gather(
        job_pull_cti_cve_feeds(),
        job_pull_security_news(),
        return_exceptions=True,
    )

    # Legacy + asset scan
    await asyncio.gather(
        job_pull_ioc_feeds(),
        job_pull_cve_feeds(),
        job_wazuh_deep_scan(),
        return_exceptions=True,
    )

    await asyncio.gather(
        job_pull_mitre_updates(),
        job_pull_cisa_rss(),
        job_sync_asset_inventory(),
        job_pull_epss(),
        return_exceptions=True,
    )

    # Map MITRE techniques to CVEs (runs after both MITRE pull and CVE ingestion)
    await job_map_mitre_to_cves()

    # Score all vulns after feeds
    await job_rescore_vulnerabilities()

    # ML retrain (needs data)
    await asyncio.gather(
        job_retrain_ml_models(),
        job_retrain_vuln_ml(),
        return_exceptions=True,
    )

    logger.info("Bootstrap complete")


# ---------------------------------------------------------------------------
# Scheduler factory
# ---------------------------------------------------------------------------

def create_scheduler() -> AsyncIOScheduler:
    """Create and configure the APScheduler instance."""
    scheduler = AsyncIOScheduler(timezone="UTC")

    # CTI: 15-minute NVD stream
    scheduler.add_job(
        job_pull_cti_cve_feeds,
        trigger=IntervalTrigger(minutes=15),
        id="nvd_realtime",
        name="CTI NVD Real-time CVE Pull",
        misfire_grace_time=60,
    )

    # CTI: 30-minute jobs
    scheduler.add_job(
        job_pull_security_news,
        trigger=IntervalTrigger(minutes=30),
        id="news_feed",
        name="Security News RSS",
        misfire_grace_time=120,
    )
    scheduler.add_job(
        job_rescore_vulnerabilities,
        trigger=IntervalTrigger(minutes=30),
        id="vuln_rescore",
        name="Vulnerability Rescoring",
        misfire_grace_time=120,
    )
    scheduler.add_job(
        job_llm_enrich_vulnerabilities,
        trigger=IntervalTrigger(minutes=30),
        id="vuln_llm_enrich",
        name="LLM Vulnerability Enrichment",
        misfire_grace_time=300,
    )

    # CTI: 1-hour Wazuh deep scan
    scheduler.add_job(
        job_wazuh_deep_scan,
        trigger=IntervalTrigger(hours=1),
        id="asset_deep_scan",
        name="Wazuh Asset Deep Scan",
        misfire_grace_time=600,
    )

    # 2-hour jobs
    scheduler.add_job(
        job_pull_ioc_feeds,
        trigger=IntervalTrigger(hours=IOC_FEED_INTERVAL_H),
        id="ioc_feeds",
        name="IOC Feed Pull + Matching",
        misfire_grace_time=300,
    )
    scheduler.add_job(
        job_misp_proactive_pull,
        trigger=IntervalTrigger(hours=2),
        id="misp_pull",
        name="MISP Proactive Pull",
        misfire_grace_time=300,
    )

    # 6-hour jobs
    scheduler.add_job(
        job_pull_cve_feeds,
        trigger=IntervalTrigger(hours=CVE_FEED_INTERVAL_H),
        id="cve_feeds",
        name="Landscape CVE Feed",
        misfire_grace_time=600,
    )
    scheduler.add_job(
        job_pull_cisa_rss,
        trigger=IntervalTrigger(hours=CVE_FEED_INTERVAL_H),
        id="cisa_rss",
        name="CISA Advisories RSS",
        misfire_grace_time=300,
    )
    scheduler.add_job(
        job_check_poc,
        trigger=IntervalTrigger(hours=6),
        id="poc_check",
        name="GitHub PoC Check",
        misfire_grace_time=600,
    )

    # 24-hour jobs
    scheduler.add_job(
        job_pull_epss,
        trigger=IntervalTrigger(hours=24),
        id="epss_daily",
        name="EPSS Score Update",
        misfire_grace_time=3600,
    )
    scheduler.add_job(
        job_pull_mitre_updates,
        trigger=IntervalTrigger(hours=MITRE_FEED_INTERVAL_H),
        id="mitre_updates",
        name="MITRE ATT&CK Updates",
        misfire_grace_time=1800,
    )
    scheduler.add_job(
        job_retrain_ml_models,
        trigger=IntervalTrigger(hours=24),
        id="ml_retrain",
        name="ML Model Retrain (AlertClusterer)",
        misfire_grace_time=3600,
    )
    scheduler.add_job(
        job_sync_asset_inventory,
        trigger=IntervalTrigger(
            hours=int(os.getenv("ASSET_SYNC_INTERVAL_HOURS", "24"))
        ),
        id="asset_sync",
        name="Wazuh Asset Inventory Sync",
        misfire_grace_time=1800,
    )

    # 7-day ML retrain
    scheduler.add_job(
        job_retrain_vuln_ml,
        trigger=IntervalTrigger(days=7),
        id="ml_retrain_vuln",
        name="Vuln RF Model Retrain",
        misfire_grace_time=7200,
    )

    # 6-hour MITRE→CVE mapping (maps new CVEs ingested since last run)
    scheduler.add_job(
        job_map_mitre_to_cves,
        trigger=IntervalTrigger(hours=6),
        id="mitre_cve_mapping",
        name="MITRE ATT&CK → CVE Technique Mapping",
        misfire_grace_time=1800,
    )

    return scheduler
