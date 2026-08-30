"""
Landscape Alerter — Generate "Relevant Threat" Notifications
==============================================================
Converts matched/scored threat items into actionable alerts
and delivers them (to DB and optionally to webhook/email).
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import asyncpg
import httpx

from threat_landscape.enrichment.context_builder import PanelItem, sort_panel_items

logger = logging.getLogger(__name__)

DB_DSN = os.getenv("DATABASE_URL", "postgresql://tip_user:tip_pass@localhost:5432/tip_db")
ALERT_WEBHOOK_URL = os.getenv("ALERT_WEBHOOK_URL", "")   # optional Slack/Teams webhook

# ---------------------------------------------------------------------------
# Alert delivery
# ---------------------------------------------------------------------------

@dataclass
class LandscapeAlert:
    alert_id: str
    panel_item: PanelItem
    delivered_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    delivered_via: list[str] = field(default_factory=list)


class LandscapeAlerter:
    """
    Stores panel items in the DB and optionally pushes webhook notifications
    for CRITICAL items.
    """

    def __init__(self) -> None:
        self._pool: asyncpg.Pool | None = None

    async def _get_pool(self) -> asyncpg.Pool:
        if self._pool is None:
            self._pool = await asyncpg.create_pool(DB_DSN, min_size=1, max_size=5)
        return self._pool

    async def process_panel_items(self, items: list[PanelItem]) -> list[LandscapeAlert]:
        """
        Process a list of PanelItems:
          1. Sort by urgency
          2. Store in DB
          3. Fire webhooks for CRITICAL items
        """
        sorted_items = sort_panel_items(items)
        alerts: list[LandscapeAlert] = []

        for item in sorted_items:
            alert = LandscapeAlert(
                alert_id=f"{item.type}:{item.raw_id}:{int(item.detected_at.timestamp())}",
                panel_item=item,
            )
            await self._store_alert(item)
            alert.delivered_via.append("database")

            if item.priority == "CRITICAL" and ALERT_WEBHOOK_URL:
                delivered = await self._send_webhook(item)
                if delivered:
                    alert.delivered_via.append("webhook")

            alerts.append(alert)

        critical_count = sum(1 for a in alerts if a.panel_item.priority == "CRITICAL")
        logger.info(
            "Landscape alerter: %d items processed (%d CRITICAL)",
            len(alerts), critical_count,
        )
        return alerts

    async def _store_alert(self, item: PanelItem) -> None:
        """Upsert the panel item into the landscape_alerts table."""
        pool = await self._get_pool()
        import json
        try:
            await pool.execute(
                """
                INSERT INTO landscape_alerts
                    (item_type, item_id, priority, title, detail,
                     relevance_score, source, detected_at, raw_data)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                ON CONFLICT (item_type, item_id) DO UPDATE
                    SET priority = EXCLUDED.priority,
                        relevance_score = EXCLUDED.relevance_score,
                        detected_at = EXCLUDED.detected_at,
                        raw_data = EXCLUDED.raw_data
                """,
                item.type, item.raw_id, item.priority,
                item.title, item.detail,
                item.relevance_score, item.source,
                item.detected_at,
                json.dumps(item.to_dict()),
            )
        except Exception as exc:
            logger.error("Failed to store landscape alert: %s", exc)

    async def _send_webhook(self, item: PanelItem) -> bool:
        """Send a Slack-compatible webhook message for CRITICAL alerts."""
        if not ALERT_WEBHOOK_URL:
            return False

        priority_emoji = {"CRITICAL": "🚨", "HIGH": "⚠️", "MEDIUM": "ℹ️"}.get(item.priority, "")
        payload = {
            "text": f"{priority_emoji} *[{item.priority}]* {item.title}",
            "attachments": [
                {
                    "color": "#FF0000" if item.priority == "CRITICAL" else "#FF9900",
                    "fields": [
                        {"title": "Detail", "value": item.detail, "short": False},
                        {"title": "Source", "value": item.source, "short": True},
                        {"title": "Relevance", "value": str(round(item.relevance_score, 2)), "short": True},
                    ],
                }
            ],
        }

        if item.action:
            payload["attachments"][0]["fields"].append(
                {"title": "Recommended Action", "value": item.action, "short": False}
            )

        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(ALERT_WEBHOOK_URL, json=payload)
                resp.raise_for_status()
                return True
        except Exception as exc:
            logger.error("Webhook delivery failed: %s", exc)
            return False
