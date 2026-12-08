# SPDX-License-Identifier: AGPL-3.0-or-later

"""A small in-process TTL cache for network tool responses.

Wiki, forum, and AUR lookups are bursty and repetitive; a short-lived cache
keeps repeated tool calls from hammering the Parch community infrastructure.
Only successful responses are cached, values are deep-copied on both entry
and exit so callers can never observe or mutate shared state, and a zero TTL
disables caching entirely (used by tests).
"""

from __future__ import annotations

import asyncio
import copy
import os
import time
from collections.abc import Awaitable, Callable
from typing import Any

DEFAULT_TTL_SECONDS = 120.0
DEFAULT_MAX_ENTRIES = 256


def default_ttl() -> float:
    """Resolve the TTL from ``PARCH_OPS_CACHE_TTL`` (seconds)."""

    raw = os.environ.get("PARCH_OPS_CACHE_TTL", "")
    try:
        value = float(raw) if raw.strip() else DEFAULT_TTL_SECONDS
    except ValueError:
        return DEFAULT_TTL_SECONDS
    return max(0.0, value)


class TTLCache:
    """A bounded, async-safe TTL cache."""

    def __init__(self, ttl: float | None = None, *, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        self.ttl = default_ttl() if ttl is None else max(0.0, ttl)
        self.max_entries = max(1, max_entries)
        self._store: dict[Any, tuple[float, Any]] = {}
        self._lock = asyncio.Lock()

    async def get_or_set(
        self, key: Any, factory: Callable[[], Awaitable[dict[str, object]]]
    ) -> dict[str, object]:
        """Return the cached value for *key* or compute it via *factory*."""

        if self.ttl <= 0:
            return await factory()

        async with self._lock:
            hit = self._store.get(key)
            if hit is not None:
                expires_at, value = hit
                if expires_at > time.monotonic():
                    return copy.deepcopy(value)
                self._store.pop(key, None)

        value = await factory()

        async with self._lock:
            self._store[key] = (time.monotonic() + self.ttl, copy.deepcopy(value))
            while len(self._store) > self.max_entries:
                self._store.pop(next(iter(self._store)))
        return value


shared_cache = TTLCache()
