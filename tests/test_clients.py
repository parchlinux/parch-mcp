# SPDX-License-Identifier: AGPL-3.0-or-later

from __future__ import annotations

import httpx
import respx

from parch_ops_server.clients._cache import TTLCache
from parch_ops_server.clients._common import html_to_markdown, html_to_text
from parch_ops_server.clients.forum import ForumClient, normalize_topic_id
from parch_ops_server.clients.wiki import WikiClient, normalize_slug, wiki_path_hash


def test_html_helpers() -> None:
    html = "<h1>Title</h1><p>Hello <strong>world</strong></p><script>bad()</script>"
    markdown = html_to_markdown(html)
    assert "# Title" in markdown
    assert "**world**" in markdown
    assert "bad()" not in markdown
    assert html_to_text("<p>Hello <b>world</b></p>") == "Hello world"


def test_normalize_slug() -> None:
    assert normalize_slug("https://wiki.parchlinux.com/en/systemd-boot?x=1") == "systemd-boot"
    assert normalize_slug("/en/installation/") == "installation"
    assert normalize_slug("  ") == ""


def test_wiki_path_hash_matches_wikijs() -> None:
    assert wiki_path_hash("use-from-nvidia-in-parch") == "1d72b7abbb72ba"
    assert wiki_path_hash("parch-kernel-manager") == "6204d210db56"


async def test_wiki_rest_search_and_page() -> None:
    search_payload = {
        "results": [
            {
                "id": "page-uuid",
                "path": "systemd-boot",
                "locale": "en",
                "title": "systemd-boot",
                "description": "Boot loader",
                "highlight": "Configure <b>systemd-boot</b>",
                "tags": ["boot"],
                "relevancy": 0.9,
                "updatedAt": "2026-01-01T00:00:00Z",
            }
        ],
        "totalHits": 1,
    }
    page_payload = {
        "id": "page-uuid",
        "path": "systemd-boot",
        "locale": "en",
        "title": "systemd-boot",
        "description": "Boot loader",
        "content": "# systemd-boot\n\nUse `bootctl install`.",
        "tags": ["boot"],
        "updatedAt": "2026-01-01T00:00:00Z",
    }
    client = WikiClient(
        base_url="https://wiki.test",
        rest_api_bases=["https://wiki.test/_api"],
        graphql_urls=[],
        arch_api_url="https://arch.test/api.php",
    )
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://wiki.test/_api/bootstrap").mock(
            return_value=httpx.Response(200, json={"site": {"id": "site-id"}})
        )
        mock.get("https://wiki.test/_api/sites/site-id/pages/search").mock(
            return_value=httpx.Response(200, json=search_payload)
        )
        mock.get("https://wiki.test/_api/sites/site-id/pages/page-uuid").mock(
            return_value=httpx.Response(200, json=page_payload)
        )

        search = await client.search("systemd-boot")
        page = await client.get_page("systemd-boot")

    assert search["ok"] is True
    assert search["api"] == "rest"
    assert search["results"][0]["url"] == "https://wiki.test/en/systemd-boot"
    assert page["ok"] is True
    assert page["source"] == "parch-wiki"
    page_content = page["content"]
    assert isinstance(page_content, str)
    assert "bootctl install" in page_content


async def test_wiki_falls_back_to_arch_wiki() -> None:
    arch_payload = {
        "query": {
            "search": [
                {
                    "title": "Systemd-boot",
                    "snippet": "systemd-boot is a <b>boot manager</b>",
                    "wordcount": 100,
                    "timestamp": "2026-01-01T00:00:00Z",
                }
            ]
        }
    }
    client = WikiClient(
        base_url="https://wiki.test",
        rest_api_bases=[],
        graphql_urls=[],
        arch_api_url="https://arch.test/api.php",
    )
    with respx.mock(assert_all_called=True) as mock:
        mock.get(url__regex=r"https://wiki\.test/search.*").mock(
            return_value=httpx.Response(200, text="<html><body>no results</body></html>")
        )
        mock.get(url__regex=r"https://arch\.test/api\.php.*").mock(
            return_value=httpx.Response(200, json=arch_payload)
        )
        result = await client.search("systemd-boot")

    assert result["ok"] is True
    assert result["source"] == "arch-wiki"
    assert result["fallback"] is True
    assert result["results"][0]["title"] == "Systemd-boot"
    assert result["results"][0]["source"] == "arch-wiki"


def test_normalize_topic_id() -> None:
    assert normalize_topic_id(123) == "123"
    assert normalize_topic_id("https://forum.parchlinux.com/t/some-slug/456") == "456"
    assert normalize_topic_id("456") == "456"


async def test_forum_search_and_topic() -> None:
    search_payload = {
        "topics": [
            {
                "id": 42,
                "title": "Wi-Fi not detected",
                "slug": "wifi-not-detected",
                "category_id": 7,
                "posts_count": 3,
                "reply_count": 2,
                "views": 100,
                "like_count": 5,
                "created_at": "2026-01-01T00:00:00Z",
                "last_posted_at": "2026-01-02T00:00:00Z",
            }
        ],
        "posts": [{"topic_id": 42, "blurb": "The <b>network</b> card is not detected."}],
    }
    topic_payload = {
        "id": 42,
        "title": "Wi-Fi not detected",
        "slug": "wifi-not-detected",
        "category_id": 7,
        "posts_count": 2,
        "has_accepted_answer": True,
        "tags": ["wifi"],
        "post_stream": {
            "posts": [
                {
                    "id": 1,
                    "post_number": 1,
                    "username": "alice",
                    "cooked": "<p>My Wi-Fi is missing.</p>",
                    "accepted_answer": False,
                },
                {
                    "id": 2,
                    "post_number": 2,
                    "username": "bob",
                    "cooked": "<p>Install <code>linux-firmware</code>.</p>",
                    "accepted_answer": True,
                },
            ]
        },
    }
    client = ForumClient(base_url="https://forum.test")
    with respx.mock(assert_all_called=True) as mock:
        mock.get(url__regex=r"https://forum\.test/search\.json.*").mock(
            return_value=httpx.Response(200, json=search_payload)
        )
        mock.get(url__regex=r"https://forum\.test/t/42\.json.*").mock(
            return_value=httpx.Response(200, json=topic_payload)
        )
        search = await client.search("wifi")
        topic = await client.get_topic(42)

    assert search["ok"] is True
    assert search["results"][0]["id"] == 42
    assert "network" in search["results"][0]["excerpt"]
    assert topic["ok"] is True
    assert topic["solved"] is True
    assert topic["solved_by"] == "bob"
    assert topic["posts_returned"] == 2
    assert "`linux-firmware`" in topic["posts"][1]["content"]


async def test_ttl_cache_reuses_and_copies() -> None:
    from parch_ops_server.clients._cache import TTLCache

    calls = 0

    async def factory() -> dict[str, object]:
        nonlocal calls
        calls += 1
        return {"n": calls}

    cache = TTLCache(ttl=60)
    first = await cache.get_or_set("key", factory)
    second = await cache.get_or_set("key", factory)
    assert calls == 1
    assert first == {"n": 1} == second
    first["n"] = 999  # mutating a returned value must not poison the cache
    again = await cache.get_or_set("key", factory)
    assert again == {"n": 1}

    disabled = TTLCache(ttl=0)
    assert await disabled.get_or_set("key", factory) == {"n": 2}


async def test_retrying_transport_retries_503() -> None:
    from parch_ops_server.clients._http import RetryingTransport

    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(503)
        return httpx.Response(200, json={"ok": True})

    transport = RetryingTransport(httpx.MockTransport(handler), retries=2)
    async with httpx.AsyncClient(transport=transport) as client:
        response = await client.get("https://example.test/")
    assert attempts == 2
    assert response.status_code == 200


async def test_shared_client_is_reused_across_clients() -> None:
    from parch_ops_server.clients._cache import TTLCache
    from parch_ops_server.clients._http import aclose_shared_client

    forum_one = ForumClient(cache=TTLCache(ttl=0))
    forum_two = ForumClient(cache=TTLCache(ttl=0))
    try:
        async with forum_one._http() as first, forum_two._http() as second:
            assert first is second
    finally:
        await aclose_shared_client()


async def test_forum_search_uses_cache(monkeypatch) -> None:
    import asyncio

    from parch_ops_server.clients._cache import TTLCache

    payload = {"topics": [{"id": 7, "title": "Boot issue", "slug": "boot-issue"}], "posts": []}
    call_count = 0

    def counting_handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(200, json=payload)

    transport = httpx.MockTransport(counting_handler)
    client = httpx.AsyncClient(transport=transport)
    forum = ForumClient(base_url="https://forum.test", client=client, cache=TTLCache(ttl=60))
    try:
        first = await forum.search("boot")
        await asyncio.sleep(0)
        second = await forum.search("boot")
        assert first == second
        assert first["ok"] is True
        assert call_count == 1
    finally:
        await client.aclose()


async def test_wiki_get_page_locale_fa() -> None:
    import json as _json

    page_payload = {
        "data": {
            "pages": {
                "singleByPath": {
                    "id": "fa-page-id",
                    "path": "systemd-boot",
                    "locale": "fa",
                    "title": "systemd-boot",
                    "description": "",
                    "content": "# systemd-boot فارسی",
                    "render": "",
                    "tags": [],
                }
            }
        }
    }
    client = WikiClient(
        base_url="https://wiki.test",
        rest_api_bases=[],
        graphql_urls=["https://wiki.test/graphql"],
        arch_api_url="https://arch.test/api.php",
        cache=TTLCache(ttl=0),
    )
    captured: dict[str, object] = {}

    def record(request: httpx.Request) -> httpx.Response:
        payload = _json.loads(request.read().decode("utf-8"))
        captured["variables"] = payload.get("variables")
        return httpx.Response(200, json=page_payload)

    transport = httpx.MockTransport(record)
    async with httpx.AsyncClient(transport=transport) as injected:
        client._client = injected
        page = await client.get_page("systemd-boot", locale="fa")

    assert page["ok"] is True
    assert page["locale"] == "fa"
    variables = captured["variables"]
    assert isinstance(variables, dict)
    assert variables["locale"] == "fa"
    assert variables["path"] == "systemd-boot"
