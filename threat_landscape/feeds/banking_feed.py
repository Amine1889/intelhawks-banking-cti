"""
Feed 4 — Banking Sector Threat Intelligence
============================================
Banking-specific threat intel: FS-ISAC, SWIFT, known banking threat actors.
Surfaces when actors known to target banks are active.
"""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx

logger = logging.getLogger(__name__)

FSISAC_NEWS_URL = "https://www.fsisac.com/newsroom"          # RSS/HTML scrape
SWIFT_NEWS_URL = "https://www.swift.com/news-events/news"   # filter security

# ---------------------------------------------------------------------------
# Static banking threat actor database
# ---------------------------------------------------------------------------

BANKING_THREAT_ACTORS: dict[str, dict] = {
    "Lazarus Group": {
        "aliases": ["APT38", "BlueNoroff", "Stardust Chollima", "HIDDEN COBRA"],
        "nation_state": "KP",
        "targets": ["SWIFT", "crypto exchanges", "banks", "financial institutions"],
        "common_ttps": ["T1566.001", "T1059", "T1071", "T1105", "T1055", "T1190"],
        "regions": ["global"],
        "known_for": "SWIFT system heists, cryptocurrency theft",
        "threat_level": "CRITICAL",
    },
    "FIN7": {
        "aliases": ["Carbanak", "Navigator Group", "ELBRUS"],
        "nation_state": "unknown",
        "targets": ["POS systems", "banking", "retail", "hospitality"],
        "common_ttps": ["T1566", "T1204", "T1055", "T1003", "T1486"],
        "regions": ["US", "EU", "MENA"],
        "known_for": "Carbanak malware, POS intrusions, banking fraud",
        "threat_level": "CRITICAL",
    },
    "FIN8": {
        "aliases": ["Syssphinx"],
        "nation_state": "unknown",
        "targets": ["POS systems", "ATM", "banking", "retail"],
        "common_ttps": ["T1566", "T1059.001", "T1112", "T1027"],
        "regions": ["US", "EU"],
        "known_for": "ATM cash-out attacks, POS malware",
        "threat_level": "HIGH",
    },
    "Silence Group": {
        "aliases": ["Whisper Spider", "TA903"],
        "nation_state": "unknown",
        "targets": ["banks", "financial institutions"],
        "common_ttps": ["T1566", "T1204", "T1059", "T1021", "T1496"],
        "regions": ["Eastern Europe", "Asia", "MENA"],
        "known_for": "ATM jackpotting, fraudulent SWIFT transfers",
        "threat_level": "HIGH",
    },
    "TA505": {
        "aliases": ["Evil Corp adjacent", "Hive0065"],
        "nation_state": "unknown",
        "targets": ["financial sector", "retail", "healthcare"],
        "common_ttps": ["T1566", "T1204.002", "T1059.005", "T1071.001"],
        "regions": ["global"],
        "known_for": "Dridex banker trojan, TrickBot distribution",
        "threat_level": "HIGH",
    },
    "TEMP.Veles": {
        "aliases": ["XENOTIME", "Triton group"],
        "nation_state": "RU",
        "targets": ["energy", "industrial", "financial infrastructure"],
        "common_ttps": ["T1566", "T1190", "T1059"],
        "regions": ["global"],
        "known_for": "TRITON/TRISIS malware, critical infrastructure",
        "threat_level": "HIGH",
    },
    "Cobalt Group": {
        "aliases": ["Gold Kingswood", "TEMP.Metastrike"],
        "nation_state": "unknown",
        "targets": ["banks", "ATM networks", "financial institutions"],
        "common_ttps": ["T1566", "T1204", "T1059", "T1021"],
        "regions": ["Eastern Europe", "MENA", "Asia"],
        "known_for": "ATM malware, Cobalt Strike abuse",
        "threat_level": "HIGH",
    },
    "Evil Corp": {
        "aliases": ["Indrik Spider", "DRIDEX"],
        "nation_state": "RU",
        "targets": ["banks", "financial institutions"],
        "common_ttps": ["T1566", "T1204", "T1059.001", "T1486"],
        "regions": ["global"],
        "known_for": "Dridex banking trojan, WastedLocker ransomware",
        "threat_level": "CRITICAL",
    },
}


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class ActorAlert:
    actor_name: str
    aliases: list[str]
    threat_level: str
    trigger_reason: str    # why this alert was triggered
    source: str
    common_ttps: list[str]
    targets: list[str]
    known_for: str
    detected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    source_url: str = ""
    related_pulse_id: str = ""

    def to_dict(self) -> dict:
        return {
            "actor_name": self.actor_name,
            "aliases": self.aliases,
            "threat_level": self.threat_level,
            "trigger_reason": self.trigger_reason,
            "source": self.source,
            "common_ttps": self.common_ttps,
            "targets": self.targets,
            "known_for": self.known_for,
            "detected_at": self.detected_at.isoformat(),
        }


@dataclass
class BankingAdvisory:
    title: str
    description: str
    source: str
    published_at: datetime
    url: str
    mentioned_actors: list[str] = field(default_factory=list)
    mentioned_ttps: list[str] = field(default_factory=list)
    severity: str = "MEDIUM"

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "description": self.description[:300],
            "source": self.source,
            "published_at": self.published_at.isoformat(),
            "url": self.url,
            "mentioned_actors": self.mentioned_actors,
            "severity": self.severity,
        }


# ---------------------------------------------------------------------------
# Actor mention detection
# ---------------------------------------------------------------------------

def detect_actor_mentions(text: str) -> list[str]:
    """
    Scan text for mentions of known banking threat actors.
    Returns list of actor names found.
    """
    text_lower = text.lower()
    found: list[str] = []
    for actor_name, profile in BANKING_THREAT_ACTORS.items():
        all_names = [actor_name] + profile.get("aliases", [])
        if any(name.lower() in text_lower for name in all_names):
            found.append(actor_name)
    return found


def generate_actor_alerts_from_text(
    text: str,
    source: str,
    source_url: str = "",
    trigger_reason: str = "",
) -> list[ActorAlert]:
    """
    Given arbitrary threat intelligence text, generate ActorAlerts
    for every banking threat actor mentioned.
    """
    actor_names = detect_actor_mentions(text)
    alerts: list[ActorAlert] = []
    for name in actor_names:
        profile = BANKING_THREAT_ACTORS[name]
        alerts.append(ActorAlert(
            actor_name=name,
            aliases=profile.get("aliases", []),
            threat_level=profile.get("threat_level", "HIGH"),
            trigger_reason=trigger_reason or f"Mentioned in {source}",
            source=source,
            common_ttps=profile.get("common_ttps", []),
            targets=profile.get("targets", []),
            known_for=profile.get("known_for", ""),
            source_url=source_url,
        ))
    return alerts


# ---------------------------------------------------------------------------
# Feed pullers
# ---------------------------------------------------------------------------

async def pull_fsisac_public(
    client: httpx.AsyncClient | None = None,
) -> list[BankingAdvisory]:
    """
    Pull public FS-ISAC newsroom content.
    Parses headlines for threat keywords and actor mentions.
    """
    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(timeout=30.0, follow_redirects=True)

    advisories: list[BankingAdvisory] = []
    now = datetime.now(timezone.utc)

    try:
        resp = await client.get(FSISAC_NEWS_URL)
        resp.raise_for_status()
        # Basic HTML scrape — extract <title> and <p> text blocks
        text = resp.text
        lines = [l.strip() for l in text.splitlines() if l.strip()]
        threat_keywords = {"threat", "malware", "attack", "ransomware", "breach", "fraud", "apt"}

        for i, line in enumerate(lines):
            if any(kw in line.lower() for kw in threat_keywords) and len(line) > 40:
                actors = detect_actor_mentions(line)
                advisories.append(BankingAdvisory(
                    title=line[:120],
                    description=line[:300],
                    source="FS-ISAC",
                    published_at=now,
                    url=FSISAC_NEWS_URL,
                    mentioned_actors=actors,
                    severity="HIGH" if actors else "MEDIUM",
                ))
                if len(advisories) >= 10:
                    break
    except httpx.HTTPError as exc:
        logger.error("FS-ISAC fetch error: %s", exc)
    finally:
        if own_client:
            await client.aclose()

    logger.info("FS-ISAC: %d advisories", len(advisories))
    return advisories


async def check_otx_pulses_for_actors(pulses: list) -> list[ActorAlert]:
    """
    Scan OTX pulses (from ioc_feeds.pull_otx_pulses) for banking actor mentions.
    Called after OTX pull to cross-reference actors.
    """
    alerts: list[ActorAlert] = []
    for pulse in pulses:
        combined_text = pulse.name + " " + pulse.description + " " + " ".join(pulse.tags)
        new_alerts = generate_actor_alerts_from_text(
            text=combined_text,
            source="AlienVault_OTX",
            trigger_reason=f"OTX Pulse: {pulse.name}",
            source_url=f"https://otx.alienvault.com/pulse/{pulse.pulse_id}",
        )
        # Also check direct threat_actors field from pulse
        for actor_name in pulse.threat_actors:
            if actor_name in BANKING_THREAT_ACTORS and actor_name not in [a.actor_name for a in new_alerts]:
                profile = BANKING_THREAT_ACTORS[actor_name]
                new_alerts.append(ActorAlert(
                    actor_name=actor_name,
                    aliases=profile.get("aliases", []),
                    threat_level=profile.get("threat_level", "HIGH"),
                    trigger_reason=f"OTX Pulse explicitly attributes to {actor_name}",
                    source="AlienVault_OTX",
                    common_ttps=profile.get("common_ttps", []),
                    targets=profile.get("targets", []),
                    known_for=profile.get("known_for", ""),
                    source_url=f"https://otx.alienvault.com/pulse/{pulse.pulse_id}",
                    related_pulse_id=pulse.pulse_id,
                ))
        alerts.extend(new_alerts)

    # Deduplicate by actor
    seen_actors: set[str] = set()
    deduped: list[ActorAlert] = []
    for a in alerts:
        if a.actor_name not in seen_actors:
            seen_actors.add(a.actor_name)
            deduped.append(a)

    logger.info("Banking actor alerts from OTX: %d", len(deduped))
    return deduped


def get_all_banking_actors() -> dict[str, dict]:
    """Return the full banking threat actor database."""
    return BANKING_THREAT_ACTORS


def get_actor_profile(name: str) -> dict | None:
    """Look up an actor by name or alias."""
    # Direct match
    if name in BANKING_THREAT_ACTORS:
        return {**BANKING_THREAT_ACTORS[name], "name": name}
    # Alias match
    for actor_name, profile in BANKING_THREAT_ACTORS.items():
        if name in profile.get("aliases", []):
            return {**profile, "name": actor_name}
    return None
