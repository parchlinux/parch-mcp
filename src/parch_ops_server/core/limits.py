# SPDX-License-Identifier: AGPL-3.0-or-later

"""Uniform result-size limits across all tools and clients.

Every search-like tool clamps its ``limit`` argument through
:func:`clamp` so callers get predictable envelopes: at least one result
slot, never more than the documented maximum, and no crashes on junk
input.
"""

from __future__ import annotations

from typing import Any


def clamp(value: Any, default: int, *, high: int, low: int = 1) -> int:
    """Coerce *value* to an int and clamp it into ``[low, high]``.

    Non-numeric or ``None`` input falls back to *default* instead of
    raising, so a hostile tool argument degrades gracefully.
    """

    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(number, high))
