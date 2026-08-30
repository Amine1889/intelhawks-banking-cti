import httpx, logging, os, time
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


async def check_blocklist_de(ip: str) -> dict:
    """
    blocklist.de — IPs that performed attacks.
    Free, no API key. Cached locally 6 hours.
    """
    cache_file    = "/tmp/blocklist_de.txt"
    cache_age_max = 3600 * 6
    try:
        needs_refresh = (
            not os.path.exists(cache_file)
            or (time.time() - os.path.getmtime(cache_file))
            > cache_age_max
        )
        if needs_refresh:
            async with httpx.AsyncClient(timeout=20.0) as client:
                r = await client.get(
                    "https://lists.blocklist.de/lists/all.txt"
                )
            if r.status_code == 200:
                with open(cache_file, "w") as f:
                    f.write(r.text)
                ips = {
                    l.strip() for l in r.text.splitlines()
                    if l.strip() and not l.startswith("#")
                }
        else:
            with open(cache_file) as f:
                ips = {
                    l.strip() for l in f.readlines()
                    if l.strip() and not l.startswith("#")
                }
        return {
            "source":    "blocklist_de",
            "found":     ip in ips,
            "list_size": len(ips),
        }
    except Exception as e:
        logger.error("blocklist.de failed: %s", e)
        return {"source": "blocklist_de", "found": False,
                "error": str(e)}


async def check_cinsscore(ip: str) -> dict:
    """
    CINS Score — collective intelligence bad IP list.
    Free, no API key. Cached locally 6 hours.
    """
    cache_file    = "/tmp/cinsscore.txt"
    cache_age_max = 3600 * 6
    try:
        needs_refresh = (
            not os.path.exists(cache_file)
            or (time.time() - os.path.getmtime(cache_file))
            > cache_age_max
        )
        if needs_refresh:
            async with httpx.AsyncClient(timeout=20.0) as client:
                r = await client.get(
                    "http://cinsscore.com/list/ci-badguys.txt"
                )
            if r.status_code == 200:
                with open(cache_file, "w") as f:
                    f.write(r.text)
                ips = {
                    l.strip() for l in r.text.splitlines()
                    if l.strip() and not l.startswith("#")
                }
        else:
            with open(cache_file) as f:
                ips = {
                    l.strip() for l in f.readlines()
                    if l.strip() and not l.startswith("#")
                }
        return {
            "source":    "cinsscore",
            "found":     ip in ips,
            "list_size": len(ips),
        }
    except Exception as e:
        logger.error("CINS failed: %s", e)
        return {"source": "cinsscore", "found": False,
                "error": str(e)}


async def check_sdhield(ip: str) -> dict:
    """
    StopForumSpam — spam and abuse IP database.
    Free JSON API, no key needed.
    """
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(
                "https://api.stopforumspam.org/api",
                params={"ip": ip, "json": 1},
            )
        if r.status_code != 200:
            return {"source": "sdhield", "found": False}
        ip_data  = r.json().get("ip", {})
        appeared = ip_data.get("appears", 0)
        freq     = ip_data.get("frequency", 0)
        return {
            "source":     "sdhield",
            "found":      appeared == 1,
            "frequency":  freq,
            "confidence": min(freq * 10, 100) if appeared else 0,
        }
    except Exception as e:
        logger.error("Sdhield failed: %s", e)
        return {"source": "sdhield", "found": False,
                "error": str(e)}


async def check_ransomware_tracker(domain_or_ip: str) -> dict:
    """
    Ransomware Tracker (abuse.ch) — ransomware C2 and
    distribution sites. Free, no key needed.
    """
    try:
        async with httpx.AsyncClient(timeout=15.0, verify=False) as client:
            r = await client.post(
                "https://ransomwaretracker.abuse.ch/api.php",
                data={"host": domain_or_ip},
            )
        if r.status_code != 200:
            return {"source": "ransomware_tracker", "found": False}
        results = r.json().get("results", [])
        if not results:
            return {"source": "ransomware_tracker", "found": False}
        return {
            "source":  "ransomware_tracker",
            "found":   True,
            "malware": results[0].get("malware", ""),
            "status":  results[0].get("status", ""),
            "type":    results[0].get("type", ""),
        }
    except Exception as e:
        logger.error("Ransomware tracker failed: %s", e)
        return {"source": "ransomware_tracker", "found": False,
                "error": str(e)}


async def fetch_urlhaus_check(url_or_domain: str) -> dict:
    """
    URLhaus — malware distribution URLs.
    Free, no API key. POST endpoint.
    """
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            r = await client.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data={"url": url_or_domain},
            )
        if r.status_code != 200:
            return {"source": "urlhaus", "found": False}
        data = r.json()
        if data.get("query_status") == "is_malware":
            return {
                "source":       "urlhaus",
                "found":        True,
                "threat":       data.get("threat", "malware"),
                "tags":         data.get("tags", []),
                "date_added":   data.get("date_added", ""),
                "urls_on_host": data.get("urls_on_host", 0),
            }
        return {"source": "urlhaus", "found": False}
    except Exception as e:
        logger.error("URLhaus failed: %s", e)
        return {"source": "urlhaus", "found": False,
                "error": str(e)}


async def enrich_ioc_all_feeds(
    ip:        str,
    check_url: str = "",
) -> dict:
    """
    Run all additional feed checks concurrently.
    Returns aggregated enrichment from all sources.
    """
    import asyncio
    tasks = [
        check_blocklist_de(ip),
        check_cinsscore(ip),
        check_sdhield(ip),
        check_ransomware_tracker(ip),
    ]
    if check_url:
        tasks.append(fetch_urlhaus_check(check_url))

    results        = await asyncio.gather(*tasks,
                                          return_exceptions=True)
    enrichment     = {}
    blacklist_hits = []

    for result in results:
        if isinstance(result, Exception):
            continue
        source = result.get("source", "unknown")
        enrichment[source] = result
        if result.get("found"):
            blacklist_hits.append(source)

    return {
        "feeds":           enrichment,
        "blacklist_hits":  blacklist_hits,
        "blacklisted":     len(blacklist_hits) > 0,
        "blacklist_count": len(blacklist_hits),
    }
