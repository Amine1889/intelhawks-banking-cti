"""
Technique Matcher — New MITRE Techniques vs YOUR Incident History
=================================================================
When MITRE releases or updates a technique:
  1. Check if any Wazuh alerts in the last 30 days match it behaviorally
  2. Check if banking threat actors use it
  3. Suggest detection rules
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import asyncpg

from threat_landscape.feeds.mitre_feed import MitreTechnique
from threat_landscape.feeds.banking_feed import BANKING_THREAT_ACTORS

logger = logging.getLogger(__name__)

DB_DSN = os.getenv("DATABASE_URL", "postgresql://tip_user:tip_pass@localhost:5432/tip_db")

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class TechniqueThreatAlert:
    technique_id: str
    technique_name: str
    tactic: str
    is_new: bool
    severity_score: int              # 1-10
    banking_sector_actors: list[str]  # actor names that use this technique
    similar_incidents: list[str]      # Wazuh alert/incident IDs from your env
    detection_suggestion: str
    platforms: list[str]
    relevance_score: float            # 0-1
    detected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict:
        return {
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic": self.tactic,
            "is_new": self.is_new,
            "severity_score": self.severity_score,
            "banking_sector_actors": self.banking_sector_actors,
            "similar_incidents": self.similar_incidents,
            "detection_suggestion": self.detection_suggestion,
            "platforms": self.platforms,
            "relevance_score": round(self.relevance_score, 3),
            "detected_at": self.detected_at.isoformat(),
        }


# ---------------------------------------------------------------------------
# Actor→technique mapping
# ---------------------------------------------------------------------------

def _get_banking_actors_for_technique(technique_id: str) -> list[str]:
    """Return banking threat actor names that are known to use this technique ID."""
    actors: list[str] = []
    for actor_name, profile in BANKING_THREAT_ACTORS.items():
        if technique_id in profile.get("common_ttps", []):
            actors.append(actor_name)
    return actors


# ---------------------------------------------------------------------------
# Keyword extraction for behavioral similarity
# ---------------------------------------------------------------------------

_STOP_WORDS = {
    "the", "a", "an", "is", "are", "was", "were", "be", "been",
    "to", "of", "and", "in", "on", "or", "that", "this", "it",
    "by", "for", "with", "as", "at", "from", "into", "through",
    "may", "can", "will", "use", "used", "using", "also", "which",
}

def _extract_keywords(text: str, top_n: int = 15) -> list[str]:
    """Extract meaningful keywords from technique description."""
    words = re.findall(r"[a-z][a-z_\-]+", text.lower())
    filtered = [w for w in words if w not in _STOP_WORDS and len(w) > 4]

    # Count frequency
    freq: dict[str, int] = {}
    for w in filtered:
        freq[w] = freq.get(w, 0) + 1

    return sorted(freq, key=lambda w: -freq[w])[:top_n]


def _generate_detection_suggestion(technique: MitreTechnique) -> str:
    """Generate a Wazuh-compatible detection suggestion from technique metadata."""
    suggestions: list[str] = []

    if technique.detection_notes:
        suggestions.append(technique.detection_notes[:300])

    # Platform-specific hints
    if "Windows" in technique.platforms:
        suggestions.append(
            "Monitor: Windows Security Event 4688 (process creation), "
            "4624/4625 (login success/failure), Sysmon Event 1"
        )
    if "Linux" in technique.platforms:
        suggestions.append(
            "Monitor: /var/log/auth.log, auditd syscall records, "
            "Wazuh rule group 'syscheck' for file integrity"
        )
    if "Network" in technique.data_sources:
        suggestions.append(
            "Monitor: Wazuh network traffic anomalies, "
            "unusual outbound connections, DNS queries to new domains"
        )

    return " | ".join(suggestions) if suggestions else "Refer to MITRE ATT&CK detection guidance"


# ---------------------------------------------------------------------------
# Core matcher
# ---------------------------------------------------------------------------

class TechniqueMatcher:
    """
    Checks new/modified MITRE techniques against Wazuh alert history
    to find behavioral similarity.
    """

    def __init__(self) -> None:
        self._pool: asyncpg.Pool | None = None

    async def _get_pool(self) -> asyncpg.Pool:
        if self._pool is None:
            self._pool = await asyncpg.create_pool(DB_DSN, min_size=1, max_size=5)
        return self._pool

    async def _wazuh_has_data(self) -> bool:
        """Return True if wazuh_alerts has any rows."""
        pool = await self._get_pool()
        try:
            row = await pool.fetchrow("SELECT 1 FROM wazuh_alerts LIMIT 1")
            return row is not None
        except Exception:
            return False

    async def _query_similar_wazuh_alerts(
        self,
        keywords: list[str],
        limit: int = 10,
    ) -> list[str]:
        """
        Query wazuh_alerts for rule descriptions matching technique keywords.
        Uses parameterised ILIKE to avoid SQL injection from keyword values.
        """
        if not keywords:
            return []

        pool = await self._get_pool()
        try:
            # Sanitise keywords: strip % and ' to keep LIKE safe
            safe_kws = [kw.replace("%", "").replace("'", "")[:40] for kw in keywords[:8]]
            safe_kws = [k for k in safe_kws if k]
            if not safe_kws:
                return []

            # Build parameterised query
            param_placeholders = " OR ".join(
                f"LOWER(rule_description) LIKE ${i+1}"
                for i in range(len(safe_kws))
            )
            query = f"""
                SELECT id FROM wazuh_alerts
                WHERE timestamp >= NOW() - INTERVAL '30 days'
                  AND ({param_placeholders})
                ORDER BY timestamp DESC
                LIMIT {limit}
            """
            params = [f"%{kw}%" for kw in safe_kws]
            rows = await pool.fetch(query, *params)
            return [str(row["id"]) for row in rows]
        except Exception as exc:
            logger.debug("Wazuh alert query failed (expected if no data): %s", exc)
            return []

    async def match_technique(
        self,
        technique: MitreTechnique,
        is_new: bool,
    ) -> TechniqueThreatAlert | None:
        """
        Generate a TechniqueThreatAlert if the technique is relevant
        to the banking sector or is similar to incidents in your environment.
        """
        banking_actors = _get_banking_actors_for_technique(technique.technique_id)
        keywords = _extract_keywords(technique.description + " " + technique.detection_notes)
        similar_incidents = await self._query_similar_wazuh_alerts(keywords)

        # Relevance: banking actors use it OR seen in your env
        has_banking_actor = bool(banking_actors)
        has_env_match = bool(similar_incidents)
        is_high_severity = technique.severity_score >= 7

        if not (has_banking_actor or has_env_match or is_high_severity):
            return None   # not relevant enough to surface

        # Compute relevance score (0-1)
        relevance = 0.0
        if has_banking_actor:
            relevance += 0.40
        if has_env_match:
            relevance += 0.35
        if is_new:
            relevance += 0.10
        relevance += (technique.severity_score / 10.0) * 0.15

        return TechniqueThreatAlert(
            technique_id=technique.technique_id,
            technique_name=technique.name,
            tactic=technique.tactic_display,
            is_new=is_new,
            severity_score=technique.severity_score,
            banking_sector_actors=banking_actors,
            similar_incidents=similar_incidents,
            detection_suggestion=_generate_detection_suggestion(technique),
            platforms=technique.platforms,
            relevance_score=min(1.0, relevance),
        )

    async def match_techniques_batch(
        self,
        techniques: list[MitreTechnique],
        is_new: bool,
    ) -> list[TechniqueThreatAlert]:
        """Match a batch of techniques. Returns only relevant alerts."""
        if not techniques:
            return []

        has_wazuh = await self._wazuh_has_data()
        if not has_wazuh:
            logger.info("Technique matching: wazuh_alerts empty — matching against actor database only")

        alerts: list[TechniqueThreatAlert] = []
        for tech in techniques[:200]:   # cap at 200 to avoid multi-minute runs on first MITRE pull
            alert = await self.match_technique(tech, is_new)
            if alert:
                alerts.append(alert)

        alerts.sort(key=lambda a: -a.relevance_score)
        logger.info(
            "Technique matching: %d techniques → %d relevant alerts",
            len(techniques), len(alerts),
        )
        return alerts

    async def store_alerts(self, alerts: list[TechniqueThreatAlert]) -> None:
        """Persist technique alerts into threat_landscape_items."""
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
                         banking_sector_tags, mitre_techniques, raw_data)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
                    ON CONFLICT (item_type, item_id) DO UPDATE
                        SET relevance_score = EXCLUDED.relevance_score,
                            is_matched_in_env = EXCLUDED.is_matched_in_env,
                            ingested_at = EXCLUDED.ingested_at
                    """,
                    "TECHNIQUE", alert.technique_id,
                    f"{alert.technique_id} — {alert.technique_name}",
                    alert.detection_suggestion[:500],
                    "HIGH" if alert.severity_score >= 8 else "MEDIUM",
                    "MITRE_ATT&CK",
                    datetime.now(timezone.utc),
                    alert.relevance_score * 100,
                    True,
                    alert.has_env_match if hasattr(alert, "has_env_match") else bool(alert.similar_incidents),
                    json.dumps({"banking_actors": alert.banking_sector_actors}),
                    json.dumps([alert.technique_id]),
                    json.dumps(alert.to_dict()),
                )
            except Exception as exc:
                logger.error("Failed to store technique alert %s: %s", alert.technique_id, exc)
