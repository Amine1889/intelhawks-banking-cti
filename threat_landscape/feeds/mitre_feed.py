"""
Feed 2 — MITRE ATT&CK Updates
================================
Pulls the MITRE ATT&CK STIX bundle every 24 hours.
Detects new/modified techniques, groups, and software.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

logger = logging.getLogger(__name__)

ATTACK_BUNDLE_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)
CACHE_PATH = "threat_landscape/.cache/attack_bundle.json"
CACHE_HASH_PATH = "threat_landscape/.cache/attack_bundle.sha256"

# MITRE tactic short-name → human name
TACTIC_MAP: dict[str, str] = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Resource Development",
    "initial-access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation",
    "defense-evasion": "Defense Evasion",
    "credential-access": "Credential Access",
    "discovery": "Discovery",
    "lateral-movement": "Lateral Movement",
    "collection": "Collection",
    "command-and-control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}

# Severity weight per tactic (1=low → 10=high)
TACTIC_SEVERITY: dict[str, int] = {
    "reconnaissance": 2,
    "resource-development": 2,
    "initial-access": 5,
    "execution": 8,
    "persistence": 6,
    "privilege-escalation": 9,
    "defense-evasion": 7,
    "credential-access": 8,
    "discovery": 4,
    "lateral-movement": 9,
    "collection": 7,
    "command-and-control": 8,
    "exfiltration": 10,
    "impact": 10,
}


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class MitreTechnique:
    technique_id: str          # e.g. T1566.001
    name: str
    description: str
    tactic: str                # kill-chain phase short-name
    tactic_display: str
    severity_score: int        # 1-10
    detection_notes: str
    platforms: list[str]
    data_sources: list[str]
    is_subtechnique: bool
    created: datetime
    modified: datetime
    stix_id: str = ""

    def to_dict(self) -> dict:
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "tactic": self.tactic,
            "tactic_display": self.tactic_display,
            "severity_score": self.severity_score,
            "platforms": self.platforms,
            "is_subtechnique": self.is_subtechnique,
            "created": self.created.isoformat(),
            "modified": self.modified.isoformat(),
        }


@dataclass
class MitreDelta:
    """What changed since the last bundle pull."""
    new_techniques: list[MitreTechnique] = field(default_factory=list)
    modified_techniques: list[MitreTechnique] = field(default_factory=list)
    new_groups: list[dict] = field(default_factory=list)
    new_software: list[dict] = field(default_factory=list)
    checked_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    bundle_changed: bool = False

    def has_changes(self) -> bool:
        return bool(
            self.new_techniques
            or self.modified_techniques
            or self.new_groups
            or self.new_software
        )


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

def _parse_technique(obj: dict) -> MitreTechnique | None:
    """Parse a STIX attack-pattern object into a MitreTechnique."""
    try:
        ext = obj.get("external_references", [])
        technique_id = next(
            (r["external_id"] for r in ext if r.get("source_name") == "mitre-attack"),
            "",
        )
        if not technique_id:
            return None

        # Tactic from kill_chain_phases
        phases = obj.get("kill_chain_phases", [])
        tactic = phases[0]["phase_name"] if phases else "unknown"

        description = obj.get("description", "")
        detection = obj.get("x_mitre_detection", "")
        platforms = obj.get("x_mitre_platforms", [])
        data_sources = obj.get("x_mitre_data_sources", [])
        is_sub = obj.get("x_mitre_is_subtechnique", False)

        created = datetime.fromisoformat(
            obj.get("created", "1970-01-01T00:00:00.000Z").replace("Z", "+00:00")
        )
        modified = datetime.fromisoformat(
            obj.get("modified", "1970-01-01T00:00:00.000Z").replace("Z", "+00:00")
        )

        return MitreTechnique(
            technique_id=technique_id,
            name=obj.get("name", ""),
            description=description[:500],
            tactic=tactic,
            tactic_display=TACTIC_MAP.get(tactic, tactic.replace("-", " ").title()),
            severity_score=TACTIC_SEVERITY.get(tactic, 5),
            detection_notes=detection[:300],
            platforms=platforms,
            data_sources=data_sources,
            is_subtechnique=is_sub,
            created=created,
            modified=modified,
            stix_id=obj.get("id", ""),
        )
    except Exception as exc:
        logger.debug("Failed to parse technique: %s", exc)
        return None


def _bundle_to_techniques(bundle: dict) -> dict[str, MitreTechnique]:
    """Return {stix_id: MitreTechnique} for all attack-patterns in the bundle."""
    techniques: dict[str, MitreTechnique] = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") == "attack-pattern" and not obj.get("revoked"):
            t = _parse_technique(obj)
            if t:
                techniques[t.stix_id] = t
    return techniques


def _bundle_to_groups(bundle: dict) -> list[dict]:
    groups = []
    for obj in bundle.get("objects", []):
        if obj.get("type") == "intrusion-set" and not obj.get("revoked"):
            ext = obj.get("external_references", [])
            group_id = next(
                (r["external_id"] for r in ext if r.get("source_name") == "mitre-attack"),
                "",
            )
            groups.append({
                "stix_id": obj.get("id"),
                "group_id": group_id,
                "name": obj.get("name"),
                "aliases": obj.get("aliases", []),
                "description": obj.get("description", "")[:300],
                "modified": obj.get("modified"),
            })
    return groups


# ---------------------------------------------------------------------------
# Feed function
# ---------------------------------------------------------------------------

async def pull_mitre_attack_updates(
    client: httpx.AsyncClient | None = None,
) -> MitreDelta:
    """
    Download MITRE ATT&CK bundle, compare with cached version,
    return a MitreDelta with what changed.
    """
    os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)

    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(timeout=60.0)

    delta = MitreDelta()

    try:
        resp = await client.get(ATTACK_BUNDLE_URL)
        resp.raise_for_status()
        raw = resp.content

        new_hash = hashlib.sha256(raw).hexdigest()
        old_hash = ""
        if os.path.exists(CACHE_HASH_PATH):
            old_hash = Path(CACHE_HASH_PATH).read_text().strip()

        if new_hash == old_hash:
            logger.info("MITRE ATT&CK bundle unchanged (sha256 match)")
            delta.bundle_changed = False
            return delta

        delta.bundle_changed = True
        new_bundle = json.loads(raw)

        # Load previous bundle if available
        old_bundle: dict = {}
        if os.path.exists(CACHE_PATH):
            with open(CACHE_PATH, encoding="utf-8") as f:
                old_bundle = json.load(f)

        new_techniques = _bundle_to_techniques(new_bundle)
        old_techniques = _bundle_to_techniques(old_bundle) if old_bundle else {}
        new_groups = _bundle_to_groups(new_bundle)
        old_group_ids = {g["stix_id"] for g in _bundle_to_groups(old_bundle)} if old_bundle else set()

        # Detect new / modified techniques
        for stix_id, tech in new_techniques.items():
            if stix_id not in old_techniques:
                delta.new_techniques.append(tech)
            elif old_techniques[stix_id].modified != tech.modified:
                delta.modified_techniques.append(tech)

        # Detect new threat groups
        delta.new_groups = [g for g in new_groups if g["stix_id"] not in old_group_ids]

        # Save updated cache
        with open(CACHE_PATH, "wb") as f:
            f.write(raw)
        Path(CACHE_HASH_PATH).write_text(new_hash)

        logger.info(
            "MITRE ATT&CK updated: %d new techniques, %d modified, %d new groups",
            len(delta.new_techniques),
            len(delta.modified_techniques),
            len(delta.new_groups),
        )

    except httpx.HTTPError as exc:
        logger.error("MITRE ATT&CK fetch error: %s", exc)
    finally:
        if own_client:
            await client.aclose()

    delta.checked_at = datetime.now(timezone.utc)
    return delta


async def get_all_techniques() -> dict[str, MitreTechnique]:
    """Load all techniques from the cached bundle (no network call)."""
    if not os.path.exists(CACHE_PATH):
        logger.warning("MITRE cache not found — run pull_mitre_attack_updates() first")
        return {}
    with open(CACHE_PATH, encoding="utf-8") as f:
        bundle = json.load(f)
    return _bundle_to_techniques(bundle)
