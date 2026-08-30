"""
intelligence/asset_inventory.py — Unified Asset Inventory
===========================================================
Merges two sources:
  1. config/infrastructure.yaml  — manually maintained, wins for criticality/tags/type
  2. tip_assets table             — live Wazuh syscollector data, wins for packages/versions

Rules:
  - YAML only   → asset with "wazuh_synced": False
  - Wazuh only  → asset with "manual_entry": False
  - Both        → merged record (Wazuh packages/versions + YAML criticality/tags)

Exposed:
  get_all_assets(db_pool)           → list of merged asset dicts
  get_asset_software_fingerprint()  → flat list of {asset_id, name, version, source}
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

INFRA_YAML_PATH = Path(os.getenv("INFRA_YAML_PATH", "config/infrastructure.yaml"))

_CRITICALITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _load_yaml_assets() -> list[dict]:
    """Load assets from config/infrastructure.yaml. Returns [] on error."""
    try:
        with open(INFRA_YAML_PATH, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return data.get("assets", []) if data else []
    except FileNotFoundError:
        logger.warning("infrastructure.yaml not found at %s", INFRA_YAML_PATH)
        return []
    except Exception as exc:
        logger.error("Failed to load infrastructure.yaml: %s", exc)
        return []


def save_yaml_assets(assets: list[dict]) -> None:
    """Save asset list back to infrastructure.yaml."""
    INFRA_YAML_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(INFRA_YAML_PATH, "w", encoding="utf-8") as f:
        yaml.dump({"assets": assets}, f, default_flow_style=False, allow_unicode=True)


async def get_all_assets(db_pool=None) -> list[dict]:
    """
    Return merged asset inventory from YAML + Wazuh tip_assets.
    """
    yaml_assets = _load_yaml_assets()
    yaml_by_hostname: dict[str, dict] = {}
    yaml_by_ip: dict[str, dict] = {}
    for a in yaml_assets:
        if a.get("hostname"):
            yaml_by_hostname[a["hostname"].lower()] = a
        if a.get("ip"):
            yaml_by_ip[a["ip"]] = a

    wazuh_assets: list[dict] = []
    if db_pool:
        try:
            rows = await db_pool.fetch(
                """
                SELECT id, ip, hostname, os, os_version, services,
                       packages, packages_deep, os_info, open_ports,
                       hotfixes, last_deep_scan, wazuh_agent_id,
                       criticality, criticality_label, asset_type,
                       asset_tags, last_seen, manual_entry
                FROM tip_assets
                """
            )
            wazuh_assets = [dict(r) for r in rows]
        except Exception as exc:
            logger.warning("Could not fetch Wazuh assets: %s", exc)

    merged: list[dict] = []
    seen_ids: set[str] = set()

    # Process Wazuh assets — try to match with YAML
    for wa in wazuh_assets:
        hostname = (wa.get("hostname") or "").lower()
        ip = wa.get("ip") or ""
        yaml_match = yaml_by_hostname.get(hostname) or yaml_by_ip.get(ip)

        asset: dict[str, Any] = {
            # Wazuh live data
            "id": str(wa.get("id", "")),
            "ip": ip,
            "hostname": wa.get("hostname") or hostname,
            "os": wa.get("os") or "",
            "os_version": wa.get("os_version") or "",
            "packages": wa.get("packages_deep") or wa.get("packages") or [],
            "os_info": wa.get("os_info") or {},
            "open_ports": wa.get("open_ports") or [],
            "hotfixes": wa.get("hotfixes") or [],
            "last_deep_scan": str(wa.get("last_deep_scan") or ""),
            "wazuh_agent_id": wa.get("wazuh_agent_id") or "",
            "last_seen": str(wa.get("last_seen") or ""),
            "wazuh_synced": True,
            "manual_entry": bool(yaml_match),
            # Defaults (may be overridden by YAML)
            "criticality": "MEDIUM",
            "type": wa.get("asset_type") or "server",
            "tags": [],
            "services": wa.get("services") or [],
        }

        if yaml_match:
            # YAML wins for criticality / tags / type
            asset["criticality"] = yaml_match.get("criticality", "MEDIUM")
            asset["tags"] = yaml_match.get("tags", [])
            asset["type"] = yaml_match.get("type", asset["type"])
            asset["yaml_id"] = yaml_match.get("id", "")
            if yaml_match.get("services"):
                # Merge: YAML services as base, Wazuh packages as live data
                asset["yaml_services"] = yaml_match["services"]
        else:
            # Wazuh-only: derive criticality from numeric field
            crit_num = wa.get("criticality") or 5
            if crit_num >= 9:
                asset["criticality"] = "CRITICAL"
            elif crit_num >= 7:
                asset["criticality"] = "HIGH"
            elif crit_num >= 4:
                asset["criticality"] = "MEDIUM"
            else:
                asset["criticality"] = "LOW"
            # Use DB label if available
            if wa.get("criticality_label"):
                asset["criticality"] = wa["criticality_label"]
            asset["tags"] = wa.get("asset_tags") or []

        key = hostname or ip
        if key:
            seen_ids.add(key)
        merged.append(asset)

    # Add YAML-only assets (not found in Wazuh)
    for ya in yaml_assets:
        hostname = (ya.get("hostname") or "").lower()
        ip = ya.get("ip") or ""
        key = hostname or ip
        if key in seen_ids:
            continue
        asset = {
            "id": ya.get("id", f"yaml-{key}"),
            "ip": ip,
            "hostname": ya.get("hostname") or "",
            "os": ya.get("os") or "",
            "os_version": "",
            "packages": [],
            "os_info": {},
            "open_ports": [],
            "hotfixes": [],
            "last_deep_scan": "",
            "wazuh_agent_id": "",
            "wazuh_synced": False,
            "manual_entry": True,
            "criticality": ya.get("criticality", "MEDIUM"),
            "type": ya.get("type", "server"),
            "tags": ya.get("tags", []),
            "services": [
                {"name": s["name"], "version": s.get("version", "")}
                for s in (ya.get("services") or [])
            ],
            "yaml_id": ya.get("id", ""),
        }
        merged.append(asset)

    return merged


def get_asset_software_fingerprint(assets: list[dict]) -> list[dict]:
    """
    Return flat list of {asset_id, name, version, source} for CPE matching.
    Combines packages, services, and OS info.
    """
    fingerprint: list[dict] = []
    for asset in assets:
        asset_id = asset.get("hostname") or asset.get("ip") or asset.get("id", "unknown")

        # Packages (from Wazuh deep scan)
        for pkg in (asset.get("packages") or []):
            if isinstance(pkg, dict):
                name = pkg.get("name") or pkg.get("package", "")
                version = pkg.get("version") or ""
                if name:
                    fingerprint.append({"asset_id": asset_id, "name": name.lower(),
                                        "version": version, "source": "package"})

        # Services (from YAML or Wazuh)
        for svc in (asset.get("services") or []):
            if isinstance(svc, dict):
                name = svc.get("name") or svc.get("service", "")
                version = svc.get("version") or ""
                if name:
                    fingerprint.append({"asset_id": asset_id, "name": name.lower(),
                                        "version": version, "source": "service"})

        # YAML services
        for svc in (asset.get("yaml_services") or []):
            if isinstance(svc, dict):
                name = svc.get("name") or ""
                version = svc.get("version") or ""
                if name:
                    fingerprint.append({"asset_id": asset_id, "name": name.lower(),
                                        "version": version, "source": "yaml_service"})

        # OS
        os_str = (asset.get("os") or "").lower()
        if os_str:
            fingerprint.append({"asset_id": asset_id, "name": os_str,
                                 "version": asset.get("os_version", ""), "source": "os"})

    return fingerprint
