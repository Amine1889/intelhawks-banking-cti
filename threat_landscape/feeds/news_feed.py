"""
threat_landscape/feeds/news_feed.py — Security News RSS Feed
=============================================================
Pulls from major cybersecurity news sources every 30 minutes.
Extracts CVE mentions, stores items, and marks trending CVEs.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import httpx

logger = logging.getLogger(__name__)

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

RSS_SOURCES = [
    ("The Hacker News",    "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer",   "https://www.bleepingcomputer.com/feed/"),
    ("SecurityWeek",       "https://feeds.feedburner.com/securityweek"),
    ("Dark Reading",       "https://www.darkreading.com/rss.xml"),
]


def _parse_rss_date(date_str: str | None) -> datetime | None:
    """Parse RFC 2822 or ISO 8601 date strings."""
    if not date_str:
        return None
    try:
        return parsedate_to_datetime(date_str)
    except Exception:
        pass
    try:
        return datetime.fromisoformat(date_str.replace("Z", "+00:00"))
    except Exception:
        return None


def _parse_feed_text(xml_text: str, source_name: str) -> list[dict]:
    """
    Very lightweight RSS parser (no feedparser dependency assumed at parse time).
    Falls back to feedparser if available.
    """
    items: list[dict] = []

    # Try feedparser first
    try:
        import feedparser
        parsed = feedparser.parse(xml_text)
        for entry in parsed.entries:
            title   = getattr(entry, "title", "")
            link    = getattr(entry, "link", "")
            summary = getattr(entry, "summary", "") or getattr(entry, "description", "")
            pub_str = getattr(entry, "published", None) or getattr(entry, "updated", None)
            pub_dt  = _parse_rss_date(pub_str)

            text    = (title + " " + summary).upper()
            cves    = list({m.upper() for m in CVE_PATTERN.findall(text)})

            if link:
                items.append({
                    "title":       title[:500],
                    "url":         link[:2048],
                    "source":      source_name,
                    "published_at": pub_dt,
                    "cve_mentions": cves,
                    "summary":     summary[:500],
                })
        return items
    except ImportError:
        pass

    # Minimal regex fallback
    import re as _re
    item_blocks = _re.findall(r"<item>(.*?)</item>", xml_text, _re.DOTALL)
    for block in item_blocks:
        title_m = _re.search(r"<title>(.*?)</title>", block, _re.DOTALL)
        link_m  = _re.search(r"<link>(.*?)</link>",   block, _re.DOTALL)
        pub_m   = _re.search(r"<pubDate>(.*?)</pubDate>", block, _re.DOTALL)
        desc_m  = _re.search(r"<description>(.*?)</description>", block, _re.DOTALL)

        title   = _re.sub(r"<[^>]+>", "", title_m.group(1) if title_m else "").strip()
        link    = (link_m.group(1) if link_m else "").strip()
        pub_str = (pub_m.group(1) if pub_m else "").strip()
        desc    = _re.sub(r"<[^>]+>", "", desc_m.group(1) if desc_m else "").strip()

        text    = (title + " " + desc).upper()
        cves    = list({m.upper() for m in CVE_PATTERN.findall(text)})
        pub_dt  = _parse_rss_date(pub_str)

        if link:
            items.append({
                "title":       title[:500],
                "url":         link[:2048],
                "source":      source_name,
                "published_at": pub_dt,
                "cve_mentions": cves,
                "summary":     desc[:500],
            })
    return items


async def pull_security_news(
    client: httpx.AsyncClient | None = None,
) -> list[dict]:
    """Pull all configured RSS feeds and return parsed items."""
    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(timeout=30.0, follow_redirects=True,
                                   headers={"User-Agent": "TIP-SecurityFeed/1.0"})
    all_items: list[dict] = []
    try:
        for source_name, url in RSS_SOURCES:
            try:
                resp = await client.get(url)
                if resp.status_code == 200:
                    items = _parse_feed_text(resp.text, source_name)
                    all_items.extend(items)
                    logger.debug("News: %s → %d items", source_name, len(items))
                else:
                    logger.warning("News feed %s returned %d", source_name, resp.status_code)
            except Exception as exc:
                logger.warning("News feed %s failed: %s", source_name, exc)
    finally:
        if own_client:
            await client.aclose()

    logger.info("News: pulled %d total items from %d sources", len(all_items), len(RSS_SOURCES))
    return all_items


async def ingest_news_to_db(db_pool, items: list[dict]) -> tuple[int, set[str]]:
    """
    Upsert news items into cti_news_items.
    Update news_mentions and trending_in_news on cti_vulnerabilities.
    Returns (new_items_count, set_of_mentioned_cve_ids).
    """
    stored   = 0
    all_cves: set[str] = set()

    for item in items:
        try:
            await db_pool.execute(
                """
                INSERT INTO cti_news_items (title, url, source, published_at, cve_mentions)
                VALUES ($1, $2, $3, $4, $5::jsonb)
                ON CONFLICT (url) DO NOTHING
                """,
                item.get("title", "")[:500],
                item.get("url", "")[:2048],
                item.get("source", ""),
                item.get("published_at"),
                json.dumps(item.get("cve_mentions", [])),
            )
            stored += 1
            for cve in item.get("cve_mentions", []):
                all_cves.add(cve.upper())
        except Exception as exc:
            logger.debug("News DB insert failed: %s", exc)

    # Mark trending CVEs
    for cve_id in all_cves:
        try:
            await db_pool.execute(
                """
                UPDATE cti_vulnerabilities
                SET trending_in_news = TRUE,
                    news_mentions    = COALESCE(news_mentions, 0) + 1,
                    updated_at       = NOW()
                WHERE cve_id = $1
                """,
                cve_id,
            )
        except Exception as exc:
            logger.debug("News: could not mark trending for %s: %s", cve_id, exc)

    logger.info("News: stored %d items, flagged %d CVEs as trending", stored, len(all_cves))
    return stored, all_cves
