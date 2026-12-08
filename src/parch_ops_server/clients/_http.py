# SPDX-License-Identifier: AGPL-3.0-or-later

"""Shared HTTP stack for the network clients.

A single lazily-created :class:`httpx.AsyncClient` is reused across all
network clients so connections are pooled instead of being re-established for
every tool call.  The stack also retries transient failures (connection
errors and HTTP 429/5xx) with exponential backoff so a hiccup on wiki.parch
or aur.archlinux does not surface as a hard tool error.
"""

from __future__ import annotations

import asyncio
import logging

import httpx

from ._common import DEFAULT_TIMEOUT, USER_AGENT

logger = logging.getLogger(__name__)

RETRYABLE_STATUS = frozenset({429, 502, 503, 504})
MAX_RETRIES = 2


class RetryingTransport(httpx.AsyncBaseTransport):
    """Transport wrapper that retries transient errors with backoff."""

    def __init__(self, wrapped: httpx.AsyncBaseTransport, *, retries: int = MAX_RETRIES) -> None:
        self._wrapped = wrapped
        self._retries = retries

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        attempt = 0
        while True:
            try:
                response = await self._wrapped.handle_async_request(request)
            except httpx.TransportError as exc:
                if attempt >= self._retries:
                    raise
                delay = 0.5 * (2**attempt)
                logger.warning(
                    "transient network error on %s %s (attempt %d): %s; retrying in %.1fs",
                    request.method,
                    request.url,
                    attempt + 1,
                    type(exc).__name__,
                    delay,
                )
                attempt += 1
                await asyncio.sleep(delay)
                continue
            if response.status_code in RETRYABLE_STATUS and attempt < self._retries:
                delay = 0.5 * (2**attempt)
                logger.warning(
                    "retryable HTTP %d on %s %s (attempt %d); retrying in %.1fs",
                    response.status_code,
                    request.method,
                    request.url,
                    attempt + 1,
                    delay,
                )
                await response.aclose()
                attempt += 1
                await asyncio.sleep(delay)
                continue
            return response


_shared_client: httpx.AsyncClient | None = None


def shared_client() -> httpx.AsyncClient:
    """Return the process-wide HTTP client, creating it on first use.

    The caller must not close this client.  Tests can inject their own client
    on each :class:`WikiClient`/:class:`ForumClient`/:class:`AURClient` as
    before.
    """

    global _shared_client
    if _shared_client is None or _shared_client.is_closed:
        _shared_client = httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT},
            timeout=DEFAULT_TIMEOUT,
            follow_redirects=True,
            transport=RetryingTransport(httpx.AsyncHTTPTransport()),
        )
    return _shared_client


async def aclose_shared_client() -> None:
    """Close the shared client (mainly useful in tests)."""

    global _shared_client
    if _shared_client is not None and not _shared_client.is_closed:
        await _shared_client.aclose()
    _shared_client = None
