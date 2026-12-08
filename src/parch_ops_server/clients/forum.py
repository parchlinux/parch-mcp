# SPDX-License-Identifier: AGPL-3.0-or-later

"""Parch Discourse forum client.

Uses the public Discourse JSON endpoints for search and topic retrieval and
converts post HTML (``cooked``) into Markdown for the model.
"""

from __future__ import annotations

import logging
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from ..core.limits import clamp
from ._cache import TTLCache, shared_cache
from ._common import (
    DEFAULT_TIMEOUT,
    html_to_markdown,
    html_to_text,
    truncate,
)
from ._http import shared_client

logger = logging.getLogger(__name__)

PARCH_FORUM_BASE = "https://forum.parchlinux.com"

_TOPIC_ID_RE = re.compile(r"/t/(?:[^/]+/)?(?P<id>\d+)")


def normalize_topic_id(value: str | int) -> str:
    """Accept a numeric id or topic URL and return the numeric id."""

    text = str(value).strip()
    if text.isdigit():
        return text
    match = _TOPIC_ID_RE.search(text)
    if match:
        return match.group("id")
    parts = [part for part in urlsplit(text).path.split("/") if part]
    for part in reversed(parts):
        if part.isdigit():
            return part
    return text


class ForumClient:
    """Async client for the Parch Linux Discourse forum."""

    def __init__(
        self,
        *,
        base_url: str = PARCH_FORUM_BASE,
        timeout: float = DEFAULT_TIMEOUT,
        client: httpx.AsyncClient | None = None,
        cache: TTLCache | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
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

    async def search(self, query: str, *, limit: int = 10) -> dict[str, object]:
        """Search forum topics and posts via ``/search.json``."""

        limit = clamp(limit, 10, high=30)
        return await self.cache.get_or_set(
            ("forum", "search", self.base_url, query.strip(), limit),
            lambda: self._search_uncached(query, limit=limit),
        )

    async def _search_uncached(self, query: str, *, limit: int = 10) -> dict[str, object]:
        """Search forum topics and posts via ``/search.json``."""

        query = query.strip()
        if not query:
            return {"ok": False, "error": "empty_query", "message": "A search query is required."}
        limit = clamp(limit, 10, high=30)
        try:
            async with self._http() as client:
                response = await client.get(f"{self.base_url}/search.json", params={"q": query})
                response.raise_for_status()
                payload = response.json()
        except httpx.HTTPStatusError as exc:
            return {
                "ok": False,
                "error": "http_error",
                "status_code": exc.response.status_code,
                "message": f"Forum search failed with HTTP {exc.response.status_code}.",
            }
        except (httpx.HTTPError, ValueError) as exc:
            return {"ok": False, "error": "search_failed", "message": str(exc)}

        topics = payload.get("topics") if isinstance(payload, dict) else None
        posts = payload.get("posts") if isinstance(payload, dict) else None
        if not isinstance(topics, list):
            topics = []
        blurb_by_topic: dict[int, dict[str, Any]] = {}
        if isinstance(posts, list):
            for post in posts:
                if isinstance(post, dict) and isinstance(post.get("topic_id"), int):
                    blurb_by_topic.setdefault(post["topic_id"], post)

        results = []
        for topic in topics[:limit]:
            if not isinstance(topic, dict):
                continue
            topic_id = topic.get("id")
            if topic_id is None:
                continue
            best = blurb_by_topic.get(topic_id)
            excerpt = ""
            if best:
                blurb = str(best.get("blurb") or best.get("excerpt") or best.get("cooked") or "")
                excerpt = html_to_text(blurb, limit=400)
            if not excerpt:
                excerpt = html_to_text(str(topic.get("excerpt") or ""), limit=400)
            slug = topic.get("slug") or "topic"
            results.append(
                {
                    "id": topic_id,
                    "title": topic.get("title") or topic.get("fancy_title") or f"Topic {topic_id}",
                    "slug": slug,
                    "url": f"{self.base_url}/t/{slug}/{topic_id}",
                    "category_id": topic.get("category_id"),
                    "posts_count": topic.get("posts_count"),
                    "reply_count": topic.get("reply_count"),
                    "views": topic.get("views"),
                    "like_count": topic.get("like_count"),
                    "created_at": topic.get("created_at"),
                    "last_posted_at": topic.get("last_posted_at") or topic.get("bumped_at"),
                    "excerpt": excerpt,
                    "solved": bool(topic.get("has_accepted_answer") or topic.get("accepted_answer")),
                    "source": "parch-forum",
                }
            )

        return {
            "ok": True,
            "source": "parch-forum",
            "query": query,
            "count": len(results),
            "summary": (
                f"{len(results)} forum topic(s) matching {query!r}."
                if results
                else f"No forum topics matched {query!r}."
            ),
            "results": results,
        }

    async def get_topic(self, topic_id: str | int, *, max_posts: int = 30) -> dict[str, object]:
        """Fetch a full topic thread and convert posts to Markdown."""

        return await self.cache.get_or_set(
            ("forum", "topic", self.base_url, normalize_topic_id(topic_id), max_posts),
            lambda: self._get_topic_uncached(topic_id, max_posts=max_posts),
        )

    async def _get_topic_uncached(self, topic_id: str | int, *, max_posts: int = 30) -> dict[str, object]:
        """Fetch a full topic thread and convert posts to Markdown."""

        normalized = normalize_topic_id(topic_id)
        if not normalized:
            return {"ok": False, "error": "invalid_topic", "message": "A topic id is required."}
        max_posts = clamp(max_posts, 30, high=100)
        try:
            async with self._http() as client:
                response = await client.get(f"{self.base_url}/t/{quote(str(normalized), safe='')}.json")
                if response.status_code == 404:
                    return {
                        "ok": False,
                        "error": "not_found",
                        "topic_id": normalized,
                        "message": f"Forum topic {normalized} was not found.",
                    }
                response.raise_for_status()
                payload = response.json()
        except httpx.HTTPStatusError as exc:
            return {
                "ok": False,
                "error": "http_error",
                "status_code": exc.response.status_code,
                "topic_id": normalized,
                "message": f"Fetching topic failed with HTTP {exc.response.status_code}.",
            }
        except (httpx.HTTPError, ValueError) as exc:
            return {"ok": False, "error": "topic_failed", "topic_id": normalized, "message": str(exc)}

        if not isinstance(payload, dict):
            return {"ok": False, "error": "invalid_response", "topic_id": normalized}

        stream = payload.get("post_stream")
        raw_posts = stream.get("posts") if isinstance(stream, dict) else None
        if not isinstance(raw_posts, list):
            raw_posts = []

        posts = []
        solved_by: str | None = None
        for post in raw_posts[:max_posts]:
            if not isinstance(post, dict):
                continue
            accepted = bool(post.get("accepted_answer"))
            if accepted:
                solved_by = post.get("username")
            cooked = str(post.get("cooked") or "")
            posts.append(
                {
                    "id": post.get("id"),
                    "post_number": post.get("post_number"),
                    "username": post.get("username"),
                    "name": post.get("name") or post.get("display_username") or post.get("username"),
                    "created_at": post.get("created_at"),
                    "updated_at": post.get("updated_at"),
                    "reply_to_post_number": post.get("reply_to_post_number"),
                    "accepted_answer": accepted,
                    "staff": bool(post.get("staff")),
                    "moderator": bool(post.get("moderator")),
                    "admin": bool(post.get("admin")),
                    "content": truncate(html_to_markdown(cooked), 40_000),
                }
            )

        topic_id_value = payload.get("id", normalized)
        slug = payload.get("slug") or "topic"
        solved = bool(payload.get("has_accepted_answer") or payload.get("accepted_answer") or solved_by)
        return {
            "ok": True,
            "source": "parch-forum",
            "id": topic_id_value,
            "title": payload.get("title") or payload.get("fancy_title") or f"Topic {topic_id_value}",
            "slug": slug,
            "url": f"{self.base_url}/t/{slug}/{topic_id_value}",
            "category_id": payload.get("category_id"),
            "posts_count": payload.get("posts_count"),
            "reply_count": payload.get("reply_count"),
            "views": payload.get("views"),
            "like_count": payload.get("like_count"),
            "created_at": payload.get("created_at"),
            "last_posted_at": payload.get("last_posted_at"),
            "solved": solved,
            "solved_by": solved_by,
            "tags": payload.get("tags") or [],
            "posts_returned": len(posts),
            "truncated": len(raw_posts) > len(posts),
            "posts": posts,
        }

    async def get_categories(self) -> dict[str, object]:
        """Return the forum category list for navigation context."""

        try:
            async with self._http() as client:
                response = await client.get(f"{self.base_url}/categories.json")
                response.raise_for_status()
                payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            return {"ok": False, "error": "categories_failed", "message": str(exc)}
        category_list = payload.get("category_list") if isinstance(payload, dict) else None
        categories = category_list.get("categories") if isinstance(category_list, dict) else None
        if not isinstance(categories, list):
            categories = payload.get("categories") if isinstance(payload, dict) else None
        if not isinstance(categories, list):
            return {"ok": True, "count": 0, "categories": []}
        simplified = [
            {
                "id": item.get("id"),
                "name": item.get("name"),
                "slug": item.get("slug"),
                "color": item.get("color"),
                "topic_count": item.get("topic_count"),
                "description": html_to_text(str(item.get("description") or ""), limit=200),
            }
            for item in categories
            if isinstance(item, dict)
        ]
        return {"ok": True, "count": len(simplified), "categories": simplified}
