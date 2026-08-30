"""
Feed 3 — IOC / Threat Feed Aggregator
=======================================
Pulls IOCs from multiple free sources every 2 hours.

Sources:
  - AlienVault OTX Pulses (banking-tagged)
  - Emerging Threats IP blocklist
  - Abuse.ch Feodo Tracker (banking C2: Emotet, TrickBot, QakBot)
  - Abuse.ch URLhaus (malware URLs)
  - CISA Advisories RSS
  - MalwareBazaar (banker/ransomware tags)
"""

from __future__ import annotations

import logging
import os
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

import httpx

logger = logging.getLogger(__name__)

OTX_API_KEY      = os.getenv("OTX_API_KEY", "")
ABUSECH_API_KEY  = os.getenv("ABUSECH_API_KEY", "")   # optional — register at abuse.ch
OTX_PULSES_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"
EMERGING_THREATS_IPS_URL = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
EMERGING_THREATS_FW_URL = "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt"
FEODO_TRACKER_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"
CISA_RSS_URL = "https://www.cisa.gov/cybersecurity-advisories/all.xml"
MALWARE_BAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"

# OTX tags relevant to banking SOC
BANKING_OTX_TAGS = {
    "banking", "finance", "swift", "financial", "credential-theft",
    "ransomware", "apt", "banker", "trojan", "fintech",
}

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

class IOCType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH_MD5 = "hash_md5"
    HASH_SHA256 = "hash_sha256"
    EMAIL = "email"


@dataclass
class IOCRecord:
    ioc_value: str
    ioc_type: IOCType
    source_feed: str
    first_seen: datetime
    last_seen: datetime
    malware_family: str = ""
    threat_actor: str = ""
    confidence: float = 0.0         # 0.0-1.0
    tags: list[str] = field(default_factory=list)
    description: str = ""
    pulse_id: str = ""              # OTX pulse id if applicable
    raw: dict = field(default_factory=dict, repr=False)

    def to_dict(self) -> dict:
        return {
            "ioc_value": self.ioc_value,
            "ioc_type": self.ioc_type.value,
            "source_feed": self.source_feed,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "malware_family": self.malware_family,
            "threat_actor": self.threat_actor,
            "confidence": self.confidence,
            "tags": self.tags,
            "description": self.description,
        }


@dataclass
class OTXPulse:
    pulse_id: str
    name: str
    author: str
    description: str
    tags: list[str]
    malware_families: list[str]
    threat_actors: list[str]
    created: datetime
    modified: datetime
    ioc_count: int
    iocs: list[IOCRecord] = field(default_factory=list)

    def is_banking_relevant(self) -> bool:
        tag_set = {t.lower() for t in self.tags}
        return bool(tag_set & BANKING_OTX_TAGS)


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_otx_pulse(pulse: dict) -> OTXPulse:
    created = datetime.fromisoformat(
        pulse.get("created", "1970-01-01T00:00:00+00:00").replace("Z", "+00:00")
    )
    modified = datetime.fromisoformat(
        pulse.get("modified", "1970-01-01T00:00:00+00:00").replace("Z", "+00:00")
    )

    ioc_records: list[IOCRecord] = []
    for ind in pulse.get("indicators", []):
        ioc_type = _map_otx_type(ind.get("type", ""))
        if ioc_type is None:
            continue
        ioc_records.append(IOCRecord(
            ioc_value=str(ind.get("indicator", "")),
            ioc_type=ioc_type,
            source_feed="AlienVault_OTX",
            first_seen=created,
            last_seen=modified,
            malware_family=", ".join(pulse.get("malware_families", [])),
            threat_actor=", ".join(pulse.get("adversary", []) if isinstance(pulse.get("adversary"), list) else []),
            confidence=0.75,
            tags=pulse.get("tags", []),
            description=pulse.get("description", "")[:200],
            pulse_id=pulse.get("id", ""),
            raw=ind,
        ))

    return OTXPulse(
        pulse_id=pulse.get("id", ""),
        name=pulse.get("name", ""),
        author=pulse.get("author_name", ""),
        description=pulse.get("description", "")[:300],
        tags=pulse.get("tags", []),
        malware_families=pulse.get("malware_families", []),
        threat_actors=pulse.get("adversary", []) if isinstance(pulse.get("adversary"), list) else [],
        created=created,
        modified=modified,
        ioc_count=len(ioc_records),
        iocs=ioc_records,
    )


def _map_otx_type(otx_type: str) -> IOCType | None:
    mapping = {
        "IPv4": IOCType.IP,
        "IPv6": IOCType.IP,
        "domain": IOCType.DOMAIN,
        "hostname": IOCType.DOMAIN,
        "URL": IOCType.URL,
        "FileHash-MD5": IOCType.HASH_MD5,
        "FileHash-SHA256": IOCType.HASH_SHA256,
        "email": IOCType.EMAIL,
    }
    return mapping.get(otx_type)


# ---------------------------------------------------------------------------
# Feed pullers
# ---------------------------------------------------------------------------

async def pull_otx_pulses(
    client: httpx.AsyncClient | None = None,
    banking_only: bool = True,
) -> list[OTXPulse]:
    """Pull OTX subscribed pulses modified in the last 24 h; filter to banking-relevant ones."""
    if not OTX_API_KEY:
        logger.warning("OTX_API_KEY not set — skipping OTX pull")
        return []

    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=5.0))

    pulses: list[OTXPulse] = []
    headers = {"X-OTX-API-KEY": OTX_API_KEY}

    from datetime import timedelta
    modified_since = (datetime.now(timezone.utc) - timedelta(hours=24)).strftime(
        "%Y-%m-%dT%H:%M:%S"
    )

    try:
        resp = await client.get(
            OTX_PULSES_URL,
            headers=headers,
            params={"modified_since": modified_since, "limit": 50},
        )
        if resp.status_code == 401:
            logger.error("OTX returned 401 — check OTX_API_KEY in .env")
            return []
        resp.raise_for_status()
        data = resp.json()
        for p in data.get("results", []):
            try:
                pulse = _parse_otx_pulse(p)
                if not banking_only or pulse.is_banking_relevant():
                    pulses.append(pulse)
            except Exception as pe:
                logger.debug("Failed to parse OTX pulse: %s", pe)
    except Exception as exc:
        logger.error("OTX pulse fetch error: %s", exc)
    finally:
        if own_client:
            await client.aclose()

    logger.info("OTX: pulled %d banking-relevant pulses", len(pulses))
    return pulses


async def pull_emerging_threats(
    client: httpx.AsyncClient | None = None,
) -> list[IOCRecord]:
    """Pull Emerging Threats compromised IP lists (plain text)."""
    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=5.0))

    records: list[IOCRecord] = []
    now = _now()

    try:
        for url, source_name in [
            (EMERGING_THREATS_IPS_URL, "Emerging_Threats_Compromised"),
            (EMERGING_THREATS_FW_URL, "Emerging_Threats_Firewall"),
        ]:
            resp = await client.get(url)
            resp.raise_for_status()
            for line in resp.text.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    records.append(IOCRecord(
                        ioc_value=line,
                        ioc_type=IOCType.IP,
                        source_feed=source_name,
                        first_seen=now,
                        last_seen=now,
                        confidence=0.80,
                        tags=["compromised", "blocklist"],
                    ))
    except httpx.HTTPError as exc:
        logger.error("Emerging Threats fetch error: %s", exc)
    finally:
        if own_client:
            await client.aclose()

    logger.info("Emerging Threats: %d IPs", len(records))
    return records


async def pull_feodo_tracker(
    client: httpx.AsyncClient | None = None,
) -> list[IOCRecord]:
    """
    Pull Feodo Tracker C2 IP blocklist (banking trojans: Emotet, TrickBot, QakBot).
    JSON format includes malware family metadata. Only includes Online entries.
    """
    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(timeout=20.0)

    records: list[IOCRecord] = []
    now = _now()

    try:
        resp = await client.get(FEODO_TRACKER_URL)
        resp.raise_for_status()
        entries = resp.json()
        if not isinstance(entries, list):
            entries = entries.get("data", []) if isinstance(entries, dict) else []

        for entry in entries:
            ip = entry.get("ip_address") or entry.get("ip", "")
            if not ip:
                continue
            # Only include active C2 servers
            if entry.get("status", "Online") != "Online":
                continue

            first_seen_str = entry.get("first_seen", "")
            try:
                first_seen = datetime.fromisoformat(first_seen_str.replace(" ", "T") + "+00:00")
            except (ValueError, AttributeError):
                first_seen = now

            records.append(IOCRecord(
                ioc_value=ip,
                ioc_type=IOCType.IP,
                source_feed="Feodo_Tracker",
                first_seen=first_seen,
                last_seen=now,
                malware_family=entry.get("malware", ""),
                confidence=0.95,
                tags=["c2", "banking-trojan", entry.get("malware", "").lower()],
                description=f"Feodo Tracker C2 — {entry.get('malware', 'unknown')} port {entry.get('port', '?')}",
                raw=entry,
            ))
    except Exception as exc:
        logger.warning("Feodo Tracker fetch error: %s", exc)
        return []
    finally:
        if own_client:
            await client.aclose()

    logger.info("Feodo Tracker: %d active C2 IPs", len(records))
    return records


async def pull_urlhaus(
    client: httpx.AsyncClient | None = None,
) -> list[IOCRecord]:
    """Pull recent malware URLs from URLhaus (GET bulk CSV)."""
    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(timeout=20.0)

    records: list[IOCRecord] = []
    now = _now()

    try:
        resp = await client.get(URLHAUS_URL)
        resp.raise_for_status()

        from urllib.parse import urlparse
        ips_and_domains: set[str] = set()
        for line in resp.text.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            parts = line.split(",")
            if len(parts) >= 3:
                url = parts[2].strip().strip('"')
                try:
                    host = urlparse(url).hostname or ""
                    if host:
                        ips_and_domains.add(host)
                except Exception:
                    pass

        for host in ips_and_domains:
            records.append(IOCRecord(
                ioc_value=host,
                ioc_type=IOCType.DOMAIN,
                source_feed="URLhaus",
                first_seen=now,
                last_seen=now,
                malware_family="",
                confidence=0.85,
                tags=["malware-url"],
                description="URLhaus malware distribution host",
                raw={},
            ))
    except Exception as exc:
        logger.warning("URLhaus fetch error: %s", exc)
        return []
    finally:
        if own_client:
            await client.aclose()

    logger.info("URLhaus: %d malware hosts from CSV", len(records))
    return records


async def pull_cisa_alerts_rss(
    client: httpx.AsyncClient | None = None,
) -> list[dict]:
    """
    Pull CISA cybersecurity advisories RSS and return items mentioning
    banking or financial sector keywords.
    """
    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(timeout=30.0)

    banking_keywords = {
        "bank", "finance", "financial", "swift", "payment", "atm",
        "ransomware", "apt", "credential",
    }
    alerts: list[dict] = []

    try:
        resp = await client.get(CISA_RSS_URL)
        resp.raise_for_status()
        root = ET.fromstring(resp.content)

        for item in root.iter("item"):
            title = (item.findtext("title") or "").lower()
            desc = (item.findtext("description") or "").lower()
            combined = title + " " + desc

            if any(kw in combined for kw in banking_keywords):
                pub_date = item.findtext("pubDate") or ""
                alerts.append({
                    "title": item.findtext("title") or "",
                    "description": item.findtext("description") or "",
                    "link": item.findtext("link") or "",
                    "pub_date": pub_date,
                    "source": "CISA_RSS",
                })
    except Exception as exc:
        logger.error("CISA RSS fetch error: %s", exc)
    finally:
        if own_client:
            await client.aclose()

    logger.info("CISA RSS: %d banking-relevant advisories", len(alerts))
    return alerts


async def pull_malware_bazaar(
    client: httpx.AsyncClient | None = None,
    tags: list[str] | None = None,
) -> list[IOCRecord]:
    """Pull recent MalwareBazaar samples for banker/ransomware/apt tags."""
    tags = tags or ["banker", "ransomware", "apt", "trojan"]
    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=5.0))

    records: list[IOCRecord] = []
    now = _now()

    bazaar_headers = {}
    if ABUSECH_API_KEY:
        bazaar_headers["Auth-Key"] = ABUSECH_API_KEY

    try:
        for tag in tags:
            resp = await client.post(
                MALWARE_BAZAAR_URL,
                data={"query": "get_taginfo", "tag": tag, "limit": 50},
                headers=bazaar_headers,
            )
            if resp.status_code == 401:
                logger.warning("MalwareBazaar returned 401 — set ABUSECH_API_KEY in .env to authenticate")
                break
            resp.raise_for_status()
            data = resp.json()

            for sample in data.get("data", []):
                sha256 = sample.get("sha256_hash", "")
                if not sha256:
                    continue

                first_seen_str = sample.get("first_seen", "")
                try:
                    first_seen = datetime.fromisoformat(first_seen_str.replace(" ", "T") + "+00:00")
                except (ValueError, AttributeError):
                    first_seen = now

                records.append(IOCRecord(
                    ioc_value=sha256,
                    ioc_type=IOCType.HASH_SHA256,
                    source_feed="MalwareBazaar",
                    first_seen=first_seen,
                    last_seen=now,
                    malware_family=sample.get("signature", ""),
                    confidence=0.90,
                    tags=[tag] + (sample.get("tags") or []),
                    description=f"MalwareBazaar — {sample.get('file_name', 'unknown')} ({sample.get('file_type', '')})",
                    raw=sample,
                ))
    except Exception as exc:
        logger.error("MalwareBazaar fetch error: %s", exc)
    finally:
        if own_client:
            await client.aclose()

    logger.info("MalwareBazaar: %d samples across %d tags", len(records), len(tags))
    return records


async def pull_all_ioc_feeds() -> list[IOCRecord]:
    """
    Convenience function called by the scheduler every 2 hours.
    Pulls all IOC sources and returns a deduplicated combined list.
    Each feed uses its own httpx client to isolate timeout/encoding state.
    """
    pulses = await pull_otx_pulses()
    feodo = await pull_feodo_tracker()
    urlhaus = await pull_urlhaus()
    emerging = await pull_emerging_threats()
    bazaar = await pull_malware_bazaar()

    # Flatten OTX pulse IOCs
    otx_iocs: list[IOCRecord] = []
    for pulse in pulses:
        otx_iocs.extend(pulse.iocs)

    all_iocs = otx_iocs + feodo + urlhaus + emerging + bazaar

    # Deduplicate by value
    seen: set[str] = set()
    deduped: list[IOCRecord] = []
    for ioc in all_iocs:
        key = f"{ioc.ioc_type.value}:{ioc.ioc_value}"
        if key not in seen:
            seen.add(key)
            deduped.append(ioc)

    logger.info("IOC feeds combined: %d unique IOCs", len(deduped))
    return deduped
