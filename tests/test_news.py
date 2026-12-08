# SPDX-License-Identifier: AGPL-3.0-or-later

from __future__ import annotations

import httpx

from parch_ops_server.clients.news import NewsClient, parse_feed

SAMPLE_FEED = """\
<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"
     xmlns:content="http://purl.org/rss/1.0/modules/content/"
     xmlns:dc="http://purl.org/dc/elements/1.1/">
<channel><title>Arch News</title>
<item>
  <title>util-linux 2.41 requires intervention</title>
  <link>https://archlinux.org/news/util-linux/</link>
  <pubDate>Tue, 01 Jul 2025 10:00:00 +0000</pubDate>
  <description><![CDATA[<p>Manual relocation required, see <b>details</b>.</p>]]></description>
  <dc:creator>Release Manager</dc:creator>
</item>
<item>
  <title>Broken feed entry</title>
</item>
</channel></rss>
"""


def test_parse_feed_extracts_items() -> None:
    items = parse_feed(SAMPLE_FEED, limit=10, source="arch-news")
    assert len(items) == 1
    item = items[0]
    assert item["title"] == "util-linux 2.41 requires intervention"
    assert item["url"] == "https://archlinux.org/news/util-linux/"
    assert str(item["published"]).startswith("2025-07-01")
    assert "<b>" not in str(item["summary"])


def test_parse_feed_garbage_returns_empty() -> None:
    assert parse_feed("<not-rss>", limit=5, source="arch-news") == []


async def test_news_client_latest_caches() -> None:
    from parch_ops_server.clients._cache import TTLCache

    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, text=SAMPLE_FEED)

    client = NewsClient(
        feed_url="https://news.test/feed.xml",
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        cache=TTLCache(ttl=60),
    )
    first = await client.latest(limit=3)
    second = await client.latest(limit=3)
    assert first["ok"] is True and second["ok"] is True
    assert calls == 1
    assert second["count"] == 1
