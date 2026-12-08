# SPDX-License-Identifier: AGPL-3.0-or-later

"""Parch Wiki (Wiki.js) client with Arch Wiki fallback.

Search and page retrieval prefer the Parch Wiki GraphQL API.  When GraphQL is
unavailable the client falls back to Wiki.js HTML, and generic upstream topics
are resolved through the Arch Wiki MediaWiki API and clearly tagged
``source: "arch-wiki"``.
"""

from __future__ import annotations

import logging
import unicodedata
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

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

PARCH_WIKI_BASE = "https://wiki.parchlinux.com"
PARCH_REST_BASES = (
    "https://wikinext.parchlinux.com/_api",
    "https://wiki.parchlinux.com/_api",
)
PARCH_GRAPHQL_URLS = (
    "https://wikinext.parchlinux.com/graphql",
    "https://wiki.parchlinux.com/graphql",
)
ARCH_WIKI_BASE = "https://wiki.archlinux.org"
ARCH_API = f"{ARCH_WIKI_BASE}/api.php"

SEARCH_QUERY = """
query ParchWikiSearch($query: String!) {
  pages {
    search(query: $query) {
      total
      results {
        id
        title
        path
        description
        locale
      }
    }
  }
}
""".strip()

PAGE_QUERY = """
query ParchWikiPage($path: String!, $locale: String!) {
  pages {
    singleByPath(path: $path, locale: $locale) {
      id
      title
      path
      description
      content
      render
      locale
    }
  }
}
""".strip()


def normalize_slug(slug: str) -> str:
    """Reduce a URL, locale prefix, or path to a Wiki.js slug."""

    value = slug.strip()
    if not value:
        return ""
    if value.startswith(("http://", "https://")):
        value = urlsplit(value).path
    value = value.split("#", 1)[0].split("?", 1)[0].strip("/")
    value = value.removeprefix("en/")
    if value == "en":
        value = ""
    return value


def _wiki_url(base: str, path: str) -> str:
    if not path:
        return base.rstrip("/")
    if path.startswith(("http://", "https://")):
        return path
    return f"{base.rstrip('/')}/{path.lstrip('/')}"


def _dig(data: Any, *keys: str) -> Any:
    current = data
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def wiki_path_hash(path: str, seed: int = 0) -> str:
    """Reproduce Wiki.js's cyrb53 path hash used by its REST page lookup."""

    def imul(a: int, b: int) -> int:
        return ((a & 0xFFFFFFFF) * (b & 0xFFFFFFFF)) & 0xFFFFFFFF

    normalized = unicodedata.normalize("NFC", path.strip("/").lower()) or "home"
    h1 = (0xDEADBEEF ^ seed) & 0xFFFFFFFF
    h2 = (0x41C6CE57 ^ seed) & 0xFFFFFFFF
    for char in normalized:
        code = ord(char)
        h1 = imul(h1 ^ code, 2654435761)
        h2 = imul(h2 ^ code, 1597334677)
    h1 = imul(h1 ^ (h1 >> 16), 2246822507)
    h1 ^= imul(h2 ^ (h2 >> 13), 3266489909)
    h2 = imul(h2 ^ (h2 >> 16), 2246822507)
    h2 ^= imul(h1 ^ (h1 >> 13), 3266489909)
    return format(4294967296 * (2097151 & h2) + (h1 & 0xFFFFFFFF), "x")


class WikiClient:
    """Async client for the Parch Wiki and Arch Wiki APIs."""

    def __init__(
        self,
        *,
        base_url: str = PARCH_WIKI_BASE,
        rest_api_bases: tuple[str, ...] | list[str] = PARCH_REST_BASES,
        graphql_urls: tuple[str, ...] | list[str] = PARCH_GRAPHQL_URLS,
        arch_api_url: str = ARCH_API,
        timeout: float = DEFAULT_TIMEOUT,
        client: httpx.AsyncClient | None = None,
        cache: TTLCache | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.rest_api_bases = list(rest_api_bases)
        self.graphql_urls = list(graphql_urls)
        self.arch_api_url = arch_api_url
        self.timeout = timeout
        self._client = client
        self.cache = cache if cache is not None else shared_cache
        self._site_ids: dict[str, str] = {}

    @asynccontextmanager
    async def _http(self) -> AsyncIterator[httpx.AsyncClient]:
        if self._client is not None:
            yield self._client
            return
        # Yield the process-wide pooled client without closing it.
        yield shared_client()

    async def _graphql(
        self, client: httpx.AsyncClient, url: str, query: str, variables: dict[str, Any]
    ) -> dict[str, Any]:
        response = await client.post(url, json={"query": query, "variables": variables})
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            raise ValueError("GraphQL returned a non-object payload")
        if payload.get("errors"):
            messages = "; ".join(
                str(item.get("message", item)) if isinstance(item, dict) else str(item)
                for item in payload["errors"]
            )
            raise ValueError(f"GraphQL error: {messages}")
        return payload

    async def _rest_site_id(self, client: httpx.AsyncClient, api_base: str) -> str:
        cached = self._site_ids.get(api_base)
        if cached:
            return cached
        response = await client.get(f"{api_base}/bootstrap")
        response.raise_for_status()
        payload = response.json()
        site_id = _dig(payload, "site", "id")
        if not isinstance(site_id, str) or not site_id:
            raise ValueError("Wiki.js bootstrap response did not contain a site id")
        self._site_ids[api_base] = site_id
        return site_id

    async def _rest_search_base(
        self, client: httpx.AsyncClient, api_base: str, query: str, *, limit: int
    ) -> list[dict[str, object]]:
        site_id = await self._rest_site_id(client, api_base)
        response = await client.get(
            f"{api_base}/sites/{site_id}/pages/search",
            params={"query": query, "limit": limit},
        )
        response.raise_for_status()
        payload = response.json()
        results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(results, list):
            return []
        parsed = []
        for item in results[:limit]:
            if not isinstance(item, dict):
                continue
            path = str(item.get("path") or "")
            locale = str(item.get("locale") or "en")
            parsed.append(
                {
                    "id": item.get("id"),
                    "title": item.get("title") or path,
                    "path": path,
                    "slug": normalize_slug(path),
                    "url": self._locale_url(locale, path),
                    "description": item.get("description") or "",
                    "highlight": html_to_text(str(item.get("highlight") or ""), limit=400),
                    "tags": item.get("tags") or [],
                    "locale": locale,
                    "relevancy": item.get("relevancy"),
                    "updated_at": item.get("updatedAt"),
                    "source": "parch-wiki",
                }
            )
        return parsed

    async def _rest_search(
        self, client: httpx.AsyncClient, query: str, *, limit: int
    ) -> list[dict[str, object]]:
        last_error: Exception | None = None
        for api_base in self.rest_api_bases:
            try:
                parsed = await self._rest_search_base(client, api_base, query, limit=limit)
            except (httpx.HTTPError, ValueError) as exc:
                last_error = exc
                continue
            if parsed:
                return parsed
        if last_error is not None:
            raise last_error
        return []

    def _locale_url(self, locale: str, path: str) -> str:
        prefix = locale.split("-", 1)[0] or "en"
        return f"{self.base_url}/{prefix}/{path.lstrip('/')}"

    async def _rest_page(
        self, client: httpx.AsyncClient, path: str, *, locale: str = "en"
    ) -> dict[str, object] | None:
        """Look up a page through the Wiki.js REST API and return Markdown."""

        normalized = path.strip("/")
        candidates = [normalized, normalized.replace("-", " ")]
        tokens = [token for token in normalized.replace("_", "-").split("-") if len(token) > 2]
        if tokens:
            candidates.append(" ".join(tokens))
            candidates.append(max(tokens, key=len))

        last_error: Exception | None = None
        for api_base in self.rest_api_bases:
            try:
                site_id = await self._rest_site_id(client, api_base)
            except (httpx.HTTPError, ValueError) as exc:
                last_error = exc
                continue
            page_id: str | None = None
            for candidate in dict.fromkeys(candidates):
                try:
                    results = await self._rest_search_base(client, api_base, candidate, limit=20)
                except (httpx.HTTPError, ValueError) as exc:
                    last_error = exc
                    continue
                for result in results:
                    result_path = str(result.get("path") or "").strip("/").lower()
                    if result_path == normalized.lower():
                        page_id = str(result.get("id") or "")
                        break
                if page_id:
                    break
            if not page_id:
                continue

            try:
                response = await client.get(
                    f"{api_base}/sites/{site_id}/pages/{page_id}",
                    params={"withContent": "true"},
                )
                response.raise_for_status()
                page = response.json()
            except (httpx.HTTPError, ValueError) as exc:
                last_error = exc
                continue
            if isinstance(page, dict) and page.get("id"):
                if locale != "en" and str(page.get("locale") or "en") != locale:
                    # A non-English request must not silently serve another locale.
                    continue
                return self._format_rest_page(page, path)

        if last_error is not None:
            raise last_error
        return None

    def _format_rest_page(self, page: dict[str, Any], requested_path: str) -> dict[str, object]:
        page_path = str(page.get("path") or requested_path)
        locale = str(page.get("locale") or "en")
        content = page.get("content")
        render = page.get("render")
        if isinstance(content, str) and content.strip():
            markdown = content
            if "<p" in content.lower() or "<div" in content.lower():
                markdown = html_to_markdown(content)
        elif isinstance(render, str) and render.strip():
            markdown = html_to_markdown(render)
        else:
            markdown = ""
        return {
            "ok": True,
            "source": "parch-wiki",
            "id": page.get("id"),
            "title": page.get("title") or page_path,
            "slug": normalize_slug(page_path),
            "path": page_path,
            "url": self._locale_url(locale, page_path),
            "description": page.get("description") or "",
            "locale": locale,
            "tags": page.get("tags") or [],
            "content": truncate(markdown),
            "content_format": "markdown",
            "updated_at": page.get("updatedAt"),
            "api": "rest",
        }

    async def search(self, query: str, *, limit: int = 5, include_arch: bool = True) -> dict[str, object]:
        """Search Parch Wiki, falling back to Arch Wiki for upstream topics."""

        limit = clamp(limit, 5, high=20)
        return await self.cache.get_or_set(
            (
                "wiki",
                "search",
                tuple(self.rest_api_bases),
                tuple(self.graphql_urls),
                self.arch_api_url,
                query.strip(),
                limit,
                bool(include_arch),
            ),
            lambda: self._search_uncached(query, limit=limit, include_arch=include_arch),
        )

    async def _search_uncached(
        self, query: str, *, limit: int = 5, include_arch: bool = True
    ) -> dict[str, object]:
        """Search Parch Wiki, falling back to Arch Wiki for upstream topics."""

        query = query.strip()
        if not query:
            return {"ok": False, "error": "empty_query", "message": "A search query is required."}
        limit = clamp(limit, 5, high=20)
        errors: list[str] = []

        async with self._http() as client:
            try:
                rest_results = await self._rest_search(client, query, limit=limit)
            except (httpx.HTTPError, ValueError) as exc:
                errors.append(f"REST search: {exc}")
                rest_results = []
            if rest_results:
                return {
                    "ok": True,
                    "query": query,
                    "source": "parch-wiki",
                    "count": len(rest_results),
                    "summary": (
                        f"{len(rest_results)} Parch Wiki result(s) for {query!r}."
                        if rest_results
                        else f"No Parch Wiki results for {query!r}."
                    ),
                    "results": rest_results,
                    "errors": errors,
                    "api": "rest",
                }

            for url in self.graphql_urls:
                try:
                    payload = await self._graphql(client, url, SEARCH_QUERY, {"query": query})
                except (httpx.HTTPError, ValueError) as exc:
                    errors.append(f"{url}: {exc}")
                    continue
                results = self._parse_search_payload(payload, limit=limit)
                if results:
                    return {
                        "ok": True,
                        "query": query,
                        "source": "parch-wiki",
                        "count": len(results),
                        "summary": f"{len(results)} Parch Wiki result(s) for {query!r}.",
                        "results": results,
                        "errors": errors,
                    }

            try:
                html_results = await self._parch_html_search(client, query, limit=limit)
            except (httpx.HTTPError, ValueError) as exc:
                errors.append(f"HTML fallback: {exc}")
                html_results = []
            if html_results:
                return {
                    "ok": True,
                    "query": query,
                    "source": "parch-wiki",
                    "count": len(html_results),
                    "results": html_results,
                    "errors": errors,
                }

            if not include_arch:
                return {
                    "ok": True,
                    "query": query,
                    "source": "parch-wiki",
                    "count": 0,
                    "results": [],
                    "errors": errors,
                    "message": "No Parch Wiki results were found.",
                }

            try:
                arch_results = await self._arch_search(client, query, limit=limit)
            except (httpx.HTTPError, ValueError) as exc:
                return {
                    "ok": False,
                    "query": query,
                    "source": "arch-wiki",
                    "error": "search_failed",
                    "message": str(exc),
                    "errors": errors,
                    "results": [],
                }

        return {
            "ok": True,
            "query": query,
            "source": "arch-wiki" if arch_results else "parch-wiki",
            "fallback": True,
            "count": len(arch_results),
            "summary": (
                f"{len(arch_results)} result(s) on the Arch Wiki for {query!r}."
                if arch_results
                else f"No wiki results for {query!r}."
            ),
            "results": arch_results,
            "errors": errors,
            "message": (
                "Parch Wiki had no results; showing Arch Wiki results."
                if arch_results
                else "No results were found in the Parch or Arch Wiki."
            ),
        }

    def _parse_search_payload(self, payload: dict[str, Any], *, limit: int) -> list[dict[str, object]]:
        results = _dig(payload, "data", "pages", "search", "results")
        if results is None:
            results = _dig(payload, "data", "pages", "search")
        if isinstance(results, dict):
            results = results.get("results", [])
        if not isinstance(results, list):
            return []
        parsed = []
        for item in results[:limit]:
            if not isinstance(item, dict):
                continue
            path = str(item.get("path") or "")
            parsed.append(
                {
                    "id": item.get("id"),
                    "title": item.get("title") or path,
                    "path": path,
                    "slug": normalize_slug(path),
                    "url": _wiki_url(self.base_url, path),
                    "description": item.get("description") or "",
                    "locale": item.get("locale") or "en",
                    "source": "parch-wiki",
                }
            )
        return parsed

    async def _parch_html_search(
        self, client: httpx.AsyncClient, query: str, *, limit: int
    ) -> list[dict[str, object]]:
        response = await client.get(f"{self.base_url}/search", params={"q": query})
        response.raise_for_status()
        from bs4 import BeautifulSoup

        soup = BeautifulSoup(response.text, "html.parser")
        results: list[dict[str, object]] = []
        seen: set[str] = set()
        for anchor in soup.find_all("a", href=True):
            href = str(anchor["href"])
            if not href or href.startswith(("mailto:", "javascript:")):
                continue
            absolute = urljoin(f"{self.base_url}/", href)
            parts = urlsplit(absolute)
            if parts.netloc and parts.netloc not in urlsplit(self.base_url).netloc:
                continue
            path = parts.path.strip("/")
            if not path or path in seen:
                continue
            lowered = path.lower()
            if lowered.startswith(("search", "login", "tags", "home")) or lowered.count("/") > 3:
                continue
            title = anchor.get_text(" ", strip=True)
            if not title or len(title) < 2:
                continue
            seen.add(path)
            results.append(
                {
                    "title": title,
                    "path": path,
                    "slug": normalize_slug(path),
                    "url": absolute,
                    "description": "",
                    "source": "parch-wiki",
                }
            )
            if len(results) >= limit:
                break
        return results

    async def _arch_search(
        self, client: httpx.AsyncClient, query: str, *, limit: int
    ) -> list[dict[str, object]]:
        response = await client.get(
            self.arch_api_url,
            params={
                "action": "query",
                "list": "search",
                "srsearch": query,
                "srlimit": limit,
                "format": "json",
                "srprop": "snippet|wordcount|timestamp",
            },
        )
        response.raise_for_status()
        payload = response.json()
        matches = _dig(payload, "query", "search")
        if not isinstance(matches, list):
            return []
        results = []
        for item in matches[:limit]:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or "")
            if not title:
                continue
            page = title.replace(" ", "_")
            results.append(
                {
                    "title": title,
                    "path": page,
                    "slug": page,
                    "url": f"{ARCH_WIKI_BASE}/title/{quote(page, safe='()_,-./')}",
                    "description": html_to_text(str(item.get("snippet") or ""), limit=300),
                    "wordcount": item.get("wordcount"),
                    "timestamp": item.get("timestamp"),
                    "source": "arch-wiki",
                }
            )
        return results

    async def get_page(self, slug: str, *, source: str = "auto", locale: str = "en") -> dict[str, object]:
        """Fetch a wiki page as Markdown, trying Parch then Arch.

        ``locale`` selects a Wiki.js page locale (for example ``en`` or
        ``fa``); the Arch Wiki fallback is always English.
        """

        return await self.cache.get_or_set(
            (
                "wiki",
                "page",
                tuple(self.rest_api_bases),
                tuple(self.graphql_urls),
                self.arch_api_url,
                normalize_slug(slug),
                source.lower(),
                locale.lower(),
            ),
            lambda: self._get_page_uncached(slug, source=source, locale=locale),
        )

    async def _get_page_uncached(
        self, slug: str, *, source: str = "auto", locale: str = "en"
    ) -> dict[str, object]:
        """Fetch a wiki page as Markdown, trying Parch then Arch."""

        path = normalize_slug(slug)
        if not path:
            return {"ok": False, "error": "empty_slug", "message": "A wiki page slug is required."}
        source = source.lower()
        if source not in {"auto", "parch", "arch"}:
            return {"ok": False, "error": "invalid_source", "message": "source must be auto, parch, or arch."}

        locale = locale.lower() or "en"
        errors: list[str] = []
        async with self._http() as client:
            if source in {"auto", "parch"}:
                try:
                    rest_page = await self._rest_page(client, path, locale=locale)
                    if rest_page is not None:
                        return rest_page
                except (httpx.HTTPError, ValueError) as exc:
                    errors.append(f"REST page: {exc}")

                for url in self.graphql_urls:
                    try:
                        payload = await self._graphql(
                            client, url, PAGE_QUERY, {"path": path, "locale": locale}
                        )
                        page = _dig(payload, "data", "pages", "singleByPath")
                        if isinstance(page, dict) and page:
                            return self._format_parch_page(page, path)
                    except (httpx.HTTPError, ValueError) as exc:
                        errors.append(f"GraphQL {url}: {exc}")

                if locale == "en":
                    try:
                        page = await self._parch_html_page(client, path)
                        if page is not None:
                            return page
                    except (httpx.HTTPError, ValueError) as exc:
                        errors.append(f"HTML page: {exc}")

                if source == "parch":
                    return {
                        "ok": False,
                        "error": "not_found",
                        "source": "parch-wiki",
                        "slug": path,
                        "message": f"No Parch Wiki page was found for {path!r}.",
                        "errors": errors,
                    }

            try:
                page = await self._arch_page(client, path)
                if page is not None:
                    page["errors"] = errors
                    return page
            except (httpx.HTTPError, ValueError) as exc:
                errors.append(f"Arch Wiki: {exc}")

        return {
            "ok": False,
            "error": "not_found",
            "slug": path,
            "message": f"No Parch or Arch Wiki page was found for {path!r}.",
            "errors": errors,
        }

    def _format_parch_page(self, page: dict[str, Any], requested_path: str) -> dict[str, object]:
        path = str(page.get("path") or requested_path)
        content = page.get("content")
        render = page.get("render")
        if isinstance(content, str) and content.strip():
            markdown = content
            if "<p" in content.lower() or "<div" in content.lower():
                markdown = html_to_markdown(content, selector=".contents, article, main")
        elif isinstance(render, str) and render.strip():
            markdown = html_to_markdown(render, selector=".contents, article, main")
        else:
            markdown = ""
        return {
            "ok": True,
            "source": "parch-wiki",
            "id": page.get("id"),
            "title": page.get("title") or path,
            "slug": normalize_slug(path),
            "path": path,
            "url": _wiki_url(self.base_url, path),
            "description": page.get("description") or "",
            "locale": page.get("locale") or "en",
            "content": truncate(markdown),
            "content_format": "markdown",
        }

    async def _parch_html_page(self, client: httpx.AsyncClient, path: str) -> dict[str, object] | None:
        response = await client.get(_wiki_url(self.base_url, path))
        if response.status_code == 404:
            return None
        response.raise_for_status()
        markdown = html_to_markdown(response.text, selector="article, main, #content, .contents")
        if not markdown.strip():
            return None
        from bs4 import BeautifulSoup

        soup = BeautifulSoup(response.text, "html.parser")
        title_tag = soup.find("title")
        title = title_tag.get_text(strip=True) if title_tag else path
        if " - " in title:
            title = title.split(" - ", 1)[0].strip()
        return {
            "ok": True,
            "source": "parch-wiki",
            "title": title or path,
            "slug": normalize_slug(path),
            "path": path,
            "url": _wiki_url(self.base_url, path),
            "description": "",
            "content": truncate(markdown),
            "content_format": "markdown",
            "render": "html-fallback",
        }

    async def _arch_page(self, client: httpx.AsyncClient, path: str) -> dict[str, object] | None:
        response = await client.get(
            self.arch_api_url,
            params={
                "action": "parse",
                "page": path,
                "prop": "text|displaytitle|revid",
                "format": "json",
                "redirects": 1,
            },
        )
        response.raise_for_status()
        payload = response.json()
        if "error" in payload:
            return None
        parsed = payload.get("parse")
        if not isinstance(parsed, dict):
            return None
        html = parsed.get("text")
        if isinstance(html, dict):
            html = html.get("*")
        if not isinstance(html, str):
            return None
        title = str(parsed.get("title") or html_to_text(str(parsed.get("displaytitle") or "")) or path)
        markdown = html_to_markdown(html)
        return {
            "ok": True,
            "source": "arch-wiki",
            "title": title,
            "slug": title.replace(" ", "_"),
            "path": title.replace(" ", "_"),
            "url": f"{ARCH_WIKI_BASE}/title/{quote(title.replace(' ', '_'), safe='()_,-./')}",
            "revid": parsed.get("revid"),
            "description": "",
            "content": truncate(markdown),
            "content_format": "markdown",
        }
