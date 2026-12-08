# SPDX-License-Identifier: AGPL-3.0-or-later

"""Arch Linux RSS news client.

Many Arch-family upgrades break because of a manual intervention announced on
the news page.  Surfacing the latest entries inside the MCP server lets the
model warn the user ``before`` running ``pacman -Syu`` instead of afterwards.
"""

from __future__ import annotations

import email.utils
import logging
import xml.etree.ElementTree as ET
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager

import httpx

from ..core.limits import clamp
from ._cache import TTLCache, shared_cache
from ._common import DEFAULT_TIMEOUT, html_to_text, truncate
from ._http import shared_client

logger = logging.getLogger(__name__)

ARCH_NEWS_FEED = "https://archlinux.org/news/feed/"
RSS_NAMESPACES = {
    "content": "http://purl.org/rss/1.0/modules/content/",
    "dc": "http://purl.org/dc/elements/1.1/",
}


def parse_feed(xml_text: str, *, limit: int, source: str) -> list[dict[str, object]]:
    """Parse a minimal RSS 2.0 feed into news items."""

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    items: list[dict[str, object]] = []
    for item in root.iter("item"):
        if len(items) >= limit:
            break
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        pub_raw = (item.findtext("pubDate") or "").strip()
        description = (item.findtext("description") or "").strip()
        encoded = item.findtext("content:encoded", default="", namespaces=RSS_NAMESPACES)
        creator = item.findtext("dc:creator", default="", namespaces=RSS_NAMESPACES)
        published: str | None = None
        if pub_raw:
            try:
                published = email.utils.parsedate_to_datetime(pub_raw).isoformat()
            except (TypeError, ValueError):
                published = pub_raw
        if not title or not link:
            continue
        items.append(
            {
                "title": title,
                "url": link,
                "published": published,
                "author": creator or None,
                "summary": truncate(html_to_text(description or encoded), limit=600),
                "source": source,
            }
        )
    return items


class NewsClient:
    """Async client for distribution news feeds (currently Arch Linux)."""

    def __init__(
        self,
        *,
        feed_url: str = ARCH_NEWS_FEED,
        timeout: float = DEFAULT_TIMEOUT,
        client: httpx.AsyncClient | None = None,
        cache: TTLCache | None = None,
    ) -> None:
        self.feed_url = feed_url
        self.timeout = timeout
        self._client = client
        self.cache = cache if cache is not None else shared_cache

    @asynccontextmanager
    async def _http(self) -> AsyncIterator[httpx.AsyncClient]:
        if self._client is not None:
            yield self._client
            return
        # Yield the process-wide pooled client without closing it.
        yield shared_client()

    async def latest(self, limit: int = 5) -> dict[str, object]:
        """Return the newest news entries from the feed."""

        limit = clamp(limit, 5, high=20)
        return await self.cache.get_or_set(
            ("news", "latest", self.feed_url, limit),
            lambda: self._latest_uncached(limit),
        )

    async def _latest_uncached(self, limit: int) -> dict[str, object]:
        try:
            async with self._http() as client:
                response = await client.get(
                    self.feed_url,
                    headers={"Accept": "application/rss+xml, application/xml, text/xml"},
                )
                response.raise_for_status()
                body = response.text
        except httpx.HTTPStatusError as exc:
            return {
                "ok": False,
                "error": "http_error",
                "status_code": exc.response.status_code,
                "message": f"News feed request failed with HTTP {exc.response.status_code}.",
            }
        except (httpx.HTTPError, ValueError) as exc:
            return {"ok": False, "error": "news_failed", "message": str(exc)}

        items = parse_feed(body, limit=limit, source="arch-news")
        if not items:
            return {
                "ok": False,
                "error": "empty_feed",
                "message": "The news feed could not be parsed.",
            }
        return {
            "ok": True,
            "source": "arch-news",
            "feed": self.feed_url,
            "count": len(items),
            "items": items,
            "note": (
                "Read these before a full system upgrade: interventions announced here "
                "commonly break naive `pacman -Syu` runs."
            ),
        }


def summarize_items(items: Iterable[dict[str, object]]) -> list[str]:
    """Render items as compact ``title — date`` bullet strings."""

    lines: list[str] = []
    for item in items:
        title = str(item.get("title") or "").strip()
        published = str(item.get("published") or "")[:10]
        url = str(item.get("url") or "").strip()
        lines.append(f"- {title} ({published}) {url}".rstrip())
    return lines
