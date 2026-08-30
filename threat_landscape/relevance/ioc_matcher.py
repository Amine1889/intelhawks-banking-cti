"""
IOC Matcher — Match New IOCs Against YOUR Wazuh Environment
=============================================================
For every new IOC ingested from feeds:
  1. Query Wazuh alerts (last 30 days) for this IOC value
  2. If found: CRITICAL ALERT — bad actor already in your network
  3. Store all IOCs in ioc_database table
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import asyncpg

from threat_landscape.feeds.ioc_feeds import IOCRecord, IOCType

logger = logging.getLogger(__name__)

DB_DSN = os.getenv("DATABASE_URL", "postgresql://tip_user:tip_pass@localhost:5432/tip_db")

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class IocMatchAlert:
    ioc_value: str
    ioc_type: str
    matched_in_environment: bool
    wazuh_alerts_referencing: list[str]   # alert IDs
    first_seen_in_env: datetime | None
    last_seen_in_env: datetime | None
    malware_family: str
    threat_actor: str
    source_feed: str
    confidence: float
    tags: list[str]
    severity: str                          # CRITICAL / HIGH / MEDIUM
    detected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict:
        return {
            "ioc_value": self.ioc_value,
            "ioc_type": self.ioc_type,
            "matched_in_environment": self.matched_in_environment,
            "wazuh_alerts_referencing": self.wazuh_alerts_referencing,
            "first_seen_in_env": self.first_seen_in_env.isoformat() if self.first_seen_in_env else None,
            "malware_family": self.malware_family,
            "threat_actor": self.threat_actor,
            "source_feed": self.source_feed,
            "confidence": self.confidence,
            "tags": self.tags,
            "severity": self.severity,
            "detected_at": self.detected_at.isoformat(),
        }


# ---------------------------------------------------------------------------
# IOC Matcher
# ---------------------------------------------------------------------------

class IOCMatcher:
    """
    Matches IOC records against Wazuh alerts stored in PostgreSQL
    and the ioc_database table.
    """

    def __init__(self) -> None:
        self._pool: asyncpg.Pool | None = None

    async def _get_pool(self) -> asyncpg.Pool:
        if self._pool is None:
            self._pool = await asyncpg.create_pool(DB_DSN, min_size=1, max_size=10)
        return self._pool

    # ------------------------------------------------------------------
    # Wazuh alert queries
    # ------------------------------------------------------------------

    async def _find_ip_in_wazuh(self, ip: str) -> list[dict]:
        """Search Wazuh alerts for an IP as source or destination."""
        pool = await self._get_pool()
        try:
            rows = await pool.fetch(
                """
                SELECT id, timestamp, rule_id, rule_description, src_ip, dst_ip
                FROM wazuh_alerts
                WHERE timestamp >= NOW() - INTERVAL '30 days'
                  AND (src_ip = $1 OR dst_ip = $1)
                ORDER BY timestamp DESC
                LIMIT 20
                """,
                ip,
            )
            return [dict(row) for row in rows]
        except Exception as exc:
            logger.debug("Wazuh IP query failed: %s", exc)
            return []

    async def _find_domain_in_wazuh(self, domain: str) -> list[dict]:
        """Search Wazuh alerts for domain mentions in DNS/HTTP fields."""
        pool = await self._get_pool()
        try:
            rows = await pool.fetch(
                """
                SELECT id, timestamp, rule_description
                FROM wazuh_alerts
                WHERE timestamp >= NOW() - INTERVAL '30 days'
                  AND (
                    raw_data::text ILIKE $1
                    OR rule_description ILIKE $1
                  )
                ORDER BY timestamp DESC
                LIMIT 10
                """,
                f"%{domain}%",
            )
            return [dict(row) for row in rows]
        except Exception as exc:
            logger.debug("Wazuh domain query failed: %s", exc)
            return []

    async def _find_hash_in_wazuh(self, hash_val: str) -> list[dict]:
        """Search for file hash in Wazuh FIM / malware detection alerts."""
        pool = await self._get_pool()
        try:
            rows = await pool.fetch(
                """
                SELECT id, timestamp, rule_description
                FROM wazuh_alerts
                WHERE timestamp >= NOW() - INTERVAL '30 days'
                  AND raw_data::text ILIKE $1
                ORDER BY timestamp DESC
                LIMIT 10
                """,
                f"%{hash_val}%",
            )
            return [dict(row) for row in rows]
        except Exception as exc:
            logger.debug("Wazuh hash query failed: %s", exc)
            return []

    # ------------------------------------------------------------------
    # Main matching logic
    # ------------------------------------------------------------------

    async def match_ioc(self, ioc: IOCRecord) -> IocMatchAlert:
        """Match a single IOC against the Wazuh alert history."""
        wazuh_hits: list[dict] = []

        if ioc.ioc_type == IOCType.IP:
            wazuh_hits = await self._find_ip_in_wazuh(ioc.ioc_value)
        elif ioc.ioc_type == IOCType.DOMAIN:
            wazuh_hits = await self._find_domain_in_wazuh(ioc.ioc_value)
        elif ioc.ioc_type in (IOCType.HASH_MD5, IOCType.HASH_SHA256):
            wazuh_hits = await self._find_hash_in_wazuh(ioc.ioc_value)
        # URL matching delegated to domain part
        elif ioc.ioc_type == IOCType.URL:
            from urllib.parse import urlparse
            parsed = urlparse(ioc.ioc_value)
            if parsed.hostname:
                wazuh_hits = await self._find_domain_in_wazuh(parsed.hostname)

        matched = bool(wazuh_hits)
        first_seen = None
        if wazuh_hits:
            timestamps = [h.get("timestamp") for h in wazuh_hits if h.get("timestamp")]
            if timestamps:
                first_seen = min(timestamps) if hasattr(timestamps[0], "year") else None

        alert_ids = [str(h.get("id", "")) for h in wazuh_hits if h.get("id")]

        # MISP cross-reference
        try:
            from enrichment.misp_client import search_misp_ioc
            misp_result = await search_misp_ioc(ioc.ioc_value)
            if misp_result.get("matched"):
                ioc.misp_matched    = True
                ioc.relevance_score = min(
                    getattr(ioc, "relevance_score", 0.5) + 0.15, 1.0
                )
        except Exception:
            pass

        severity = "MEDIUM"
        if matched:
            severity = "CRITICAL"
        elif ioc.confidence >= 0.90:
            severity = "HIGH"

        # Feodo/OTX high-confidence always at least HIGH
        if ioc.source_feed in ("Feodo_Tracker",) and not matched:
            severity = "HIGH"

        return IocMatchAlert(
            ioc_value=ioc.ioc_value,
            ioc_type=ioc.ioc_type.value,
            matched_in_environment=matched,
            wazuh_alerts_referencing=alert_ids,
            first_seen_in_env=first_seen,
            last_seen_in_env=datetime.now(timezone.utc) if matched else None,
            malware_family=ioc.malware_family,
            threat_actor=ioc.threat_actor,
            source_feed=ioc.source_feed,
            confidence=ioc.confidence,
            tags=ioc.tags,
            severity=severity,
        )

    async def _wazuh_has_data(self) -> bool:
        """Return True if wazuh_alerts table has any rows."""
        pool = await self._get_pool()
        try:
            row = await pool.fetchrow("SELECT 1 FROM wazuh_alerts LIMIT 1")
            return row is not None
        except Exception:
            return False

    async def match_iocs_batch(
        self, iocs: list[IOCRecord]
    ) -> tuple[list[IocMatchAlert], list[IocMatchAlert]]:
        """
        Match a batch of IOCs against Wazuh alert history.
        Returns (environment_matches, new_iocs_no_match).
        Skips Wazuh queries if the alerts table is empty.
        """
        if not iocs:
            return [], []

        env_matches: list[IocMatchAlert] = []
        new_iocs: list[IocMatchAlert] = []

        # Only match IP/domain IOCs against Wazuh (URLs/hashes too slow at scale)
        matchable_types = {IOCType.IP, IOCType.DOMAIN}
        # Cap at 500 to prevent multi-minute runs on large feeds
        candidates = [i for i in iocs if i.ioc_type in matchable_types][:500]

        has_wazuh = await self._wazuh_has_data() if candidates else False
        if not has_wazuh:
            logger.info("IOC matching: wazuh_alerts empty — storing IOCs without env matching")
            return [], []

        for ioc in candidates:
            alert = await self.match_ioc(ioc)
            if alert.matched_in_environment:
                env_matches.append(alert)
            else:
                new_iocs.append(alert)

        logger.info(
            "IOC matching: %d IOCs → %d env matches (CRITICAL), %d new",
            len(iocs), len(env_matches), len(new_iocs),
        )
        return env_matches, new_iocs

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    async def upsert_ioc_database(self, iocs: list[IOCRecord]) -> None:
        """Store/update IOCs in the ioc_database table."""
        if not iocs:
            return
        pool = await self._get_pool()
        import json
        now = datetime.now(timezone.utc)

        for ioc in iocs:
            try:
                await pool.execute(
                    """
                    INSERT INTO ioc_database
                        (ioc_value, ioc_type, reputation_score, malware_family,
                         threat_actor, source_feeds, first_seen, last_seen,
                         is_active, tags, matched_in_environment)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
                    ON CONFLICT (ioc_value, ioc_type) DO UPDATE
                        SET last_seen = EXCLUDED.last_seen,
                            reputation_score = GREATEST(ioc_database.reputation_score, EXCLUDED.reputation_score),
                            source_feeds = ioc_database.source_feeds || EXCLUDED.source_feeds,
                            is_active = true
                    """,
                    ioc.ioc_value,
                    ioc.ioc_type.value,
                    ioc.confidence * 100,
                    ioc.malware_family,
                    ioc.threat_actor,
                    json.dumps([ioc.source_feed]),
                    ioc.first_seen,
                    now,
                    True,
                    json.dumps(ioc.tags),
                    False,   # updated by match_ioc
                )
            except Exception as exc:
                logger.debug("IOC upsert failed for %s: %s", ioc.ioc_value, exc)

    async def store_match_alerts(self, alerts: list[IocMatchAlert]) -> None:
        """Store environment-matched IOC alerts in threat_landscape_items."""
        if not alerts:
            return
        pool = await self._get_pool()
        import json
        for alert in alerts:
            try:
                await pool.execute(
                    """
                    INSERT INTO threat_landscape_items
                        (item_type, item_id, title, description, severity,
                         source_feed, ingested_at, relevance_score,
                         is_relevant, is_matched_in_env,
                         banking_sector_tags, raw_data)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
                    ON CONFLICT (item_type, item_id) DO UPDATE
                        SET severity = EXCLUDED.severity,
                            ingested_at = EXCLUDED.ingested_at,
                            is_matched_in_env = EXCLUDED.is_matched_in_env
                    """,
                    "IOC_MATCH" if alert.matched_in_environment else "IOC",
                    f"{alert.ioc_type}:{alert.ioc_value}",
                    f"{'[ENV MATCH] ' if alert.matched_in_environment else ''}{alert.ioc_value} — {alert.malware_family or alert.source_feed}",
                    f"IOC {alert.ioc_type} from {alert.source_feed}. Malware: {alert.malware_family}",
                    alert.severity,
                    alert.source_feed,
                    datetime.now(timezone.utc),
                    95.0 if alert.matched_in_environment else alert.confidence * 60,
                    alert.matched_in_environment or alert.confidence >= 0.8,
                    alert.matched_in_environment,
                    json.dumps({"malware_family": alert.malware_family, "tags": alert.tags}),
                    json.dumps(alert.to_dict()),
                )
                if alert.matched_in_environment:
                    await pool.execute(
                        """
                        UPDATE ioc_database
                        SET matched_in_environment = true,
                            matching_wazuh_alerts = $1
                        WHERE ioc_value = $2 AND ioc_type = $3
                        """,
                        json.dumps(alert.wazuh_alerts_referencing),
                        alert.ioc_value,
                        alert.ioc_type,
                    )
            except Exception as exc:
                logger.error("Failed to store IOC match alert: %s", exc)
