import httpx, os, logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

MISP_URL        = os.getenv("MISP_URL", "")
MISP_KEY        = os.getenv("MISP_API_KEY", "")
MISP_VERIFY_SSL = os.getenv("MISP_VERIFY_SSL","false").lower() == "true"

async def search_misp_ioc(
    ioc_value: str,
    ioc_type:  str = "ip-src"
) -> dict:
    """
    Search MISP for an IOC.
    Returns matched events, threat actors, campaigns.
    Falls back gracefully if MISP is unreachable.
    ioc_type: ip-src, ip-dst, domain, md5, sha256, url
    """
    if not MISP_URL or not MISP_KEY:
        return {"matched": False, "source": "misp",
                "error": "not_configured"}
    try:
        async with httpx.AsyncClient(
            verify=MISP_VERIFY_SSL, timeout=10.0
        ) as client:
            r = await client.post(
                f"{MISP_URL}/attributes/restSearch",
                headers={
                    "Authorization": MISP_KEY,
                    "Accept":        "application/json",
                    "Content-Type":  "application/json",
                },
                json={
                    "returnFormat":     "json",
                    "value":            ioc_value,
                    "type":             ioc_type,
                    "limit":            10,
                    "includeEventTags": True,
                },
            )
        if r.status_code != 200:
            logger.warning("MISP returned %s for %s",
                           r.status_code, ioc_value)
            return {"matched": False, "source": "misp"}

        attributes = (
            r.json().get("response", {}).get("Attribute", [])
        )
        if not attributes:
            return {"matched": False, "source": "misp",
                    "ioc": ioc_value}

        events        = []
        threat_actors = []
        campaigns     = []
        tags_seen     = set()

        for attr in attributes:
            event_info = attr.get("Event", {}).get("info", "")
            if event_info and event_info not in events:
                events.append(event_info)
            for tag in attr.get("Tag", []):
                name = tag.get("name", "")
                if name in tags_seen:
                    continue
                tags_seen.add(name)
                nl = name.lower()
                if "threat-actor" in nl or "actor:" in nl:
                    threat_actors.append(name)
                elif "campaign" in nl or "operation" in nl:
                    campaigns.append(name)

        return {
            "matched":       True,
            "source":        "misp",
            "ioc":           ioc_value,
            "event_count":   len(attributes),
            "events":        events[:5],
            "threat_actors": threat_actors[:5],
            "campaigns":     campaigns[:5],
            "tags":          list(tags_seen)[:10],
        }
    except Exception as e:
        logger.error("MISP search failed for %s: %s", ioc_value, e)
        return {"matched": False, "source": "misp",
                "error": str(e)}
