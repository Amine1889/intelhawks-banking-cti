"""
api/wazuh_asset_sync.py — Wazuh Asset Inventory Sync
=====================================================
Pulls agent list + syscollector data (packages, ports) from Wazuh API
and upserts into the tip_assets PostgreSQL table.

Called by the scheduler every 24 h via job_sync_asset_inventory().
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone

import asyncpg
import httpx

logger = logging.getLogger(__name__)

WAZUH_HOST = os.getenv("WAZUH_HOST", "")
WAZUH_PORT = os.getenv("WAZUH_PORT", "55000")
WAZUH_USER = os.getenv("WAZUH_USER", "wazuh-wui")
WAZUH_PASS = os.getenv("WAZUH_PASS", "")
WAZUH_VERIFY_SSL = os.getenv("WAZUH_VERIFY_SSL", "false").lower() == "true"
DB_DSN = os.getenv("DATABASE_URL", "postgresql://tip_user:tip_pass@localhost:5432/tip_db")

TIMEOUT = httpx.Timeout(15.0, connect=5.0)


async def _wazuh_token(client: httpx.AsyncClient) -> str | None:
    """Authenticate to Wazuh and return a JWT token."""
    url = f"https://{WAZUH_HOST}:{WAZUH_PORT}/security/user/authenticate"
    try:
        resp = await client.post(url, auth=(WAZUH_USER, WAZUH_PASS))
        if resp.status_code != 200:
            logger.error("Wazuh auth failed: HTTP %d", resp.status_code)
            return None
        return resp.json().get("data", {}).get("token")
    except Exception as exc:
        logger.error("Wazuh auth error: %s", exc)
        return None


async def sync_assets_from_wazuh() -> int:
    """
    Sync Wazuh agent inventory into tip_assets.
    Returns number of assets upserted (0 if Wazuh unreachable).
    """
    if not WAZUH_HOST:
        logger.warning("WAZUH_HOST not set — skipping asset sync")
        return 0

    async with httpx.AsyncClient(verify=WAZUH_VERIFY_SSL, timeout=TIMEOUT) as client:
        token = await _wazuh_token(client)
        if not token:
            logger.warning("Wazuh asset sync skipped — authentication failed")
            return 0

        headers = {"Authorization": f"Bearer {token}"}

        # 1. Get list of active agents
        try:
            resp = await client.get(
                f"https://{WAZUH_HOST}:{WAZUH_PORT}/agents",
                headers=headers,
                params={"status": "active", "limit": 500},
            )
            resp.raise_for_status()
            agents = resp.json().get("data", {}).get("affected_items", [])
        except Exception as exc:
            logger.warning("Wazuh agents list failed: %s", exc)
            return 0

        if not agents:
            logger.info("Wazuh asset sync: no active agents found")
            return 0

        pool = await asyncpg.create_pool(DB_DSN, min_size=1, max_size=5)
        upserted = 0
        now = datetime.now(timezone.utc)

        try:
            for agent in agents:
                agent_id = agent.get("id", "")
                agent_name = agent.get("name", "")
                agent_ip = agent.get("ip", "") or agent.get("registerIP", "")
                agent_os = agent.get("os", {})
                os_name = agent_os.get("name", "") or agent_os.get("platform", "")
                os_version = agent_os.get("version", "")

                if not agent_ip or agent_ip in ("any", ""):
                    logger.debug("Agent %s has no IP — skipping", agent_id)
                    continue

                # 2. Get packages
                packages: list[dict] = []
                try:
                    resp = await client.get(
                        f"https://{WAZUH_HOST}:{WAZUH_PORT}/syscollector/{agent_id}/packages",
                        headers=headers,
                        params={"limit": 100},
                    )
                    if resp.status_code == 200:
                        items = resp.json().get("data", {}).get("affected_items", [])
                        packages = [
                            {"name": p.get("name", ""), "version": p.get("version", "")}
                            for p in items
                            if p.get("name")
                        ]
                except Exception:
                    pass   # syscollector may not be available on all agents

                # 3. Get open ports
                services: list[dict] = []
                try:
                    resp = await client.get(
                        f"https://{WAZUH_HOST}:{WAZUH_PORT}/syscollector/{agent_id}/ports",
                        headers=headers,
                        params={"limit": 100, "state": "listening"},
                    )
                    if resp.status_code == 200:
                        items = resp.json().get("data", {}).get("affected_items", [])
                        services = [
                            {
                                "port": p.get("local", {}).get("port", 0),
                                "service": p.get("process", ""),
                                "protocol": p.get("protocol", "tcp"),
                            }
                            for p in items
                            if p.get("local", {}).get("port")
                        ]
                except Exception:
                    pass

                # 4. Upsert into tip_assets
                try:
                    await pool.execute(
                        """
                        INSERT INTO tip_assets
                            (ip, hostname, os, os_version, services, packages,
                             criticality, asset_type, last_seen, wazuh_agent_id, updated_at)
                        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                        ON CONFLICT (ip) DO UPDATE SET
                            hostname       = EXCLUDED.hostname,
                            os             = EXCLUDED.os,
                            os_version     = EXCLUDED.os_version,
                            services       = EXCLUDED.services,
                            packages       = EXCLUDED.packages,
                            last_seen      = EXCLUDED.last_seen,
                            wazuh_agent_id = EXCLUDED.wazuh_agent_id,
                            updated_at     = EXCLUDED.updated_at
                        """,
                        agent_ip,
                        agent_name,
                        os_name,
                        os_version,
                        json.dumps(services),
                        json.dumps(packages),
                        5,                # default criticality
                        "server" if packages else "workstation",
                        now,
                        agent_id,
                        now,
                    )
                    upserted += 1
                except Exception as exc:
                    logger.debug("Asset upsert failed for %s: %s", agent_ip, exc)

        finally:
            await pool.close()

        logger.info("Wazuh asset sync complete: %d assets upserted", upserted)
        return upserted
