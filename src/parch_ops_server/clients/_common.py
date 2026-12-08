# SPDX-License-Identifier: AGPL-3.0-or-later

"""Shared HTTP and HTML helpers for knowledge clients."""

from __future__ import annotations

import re
from typing import Any

from bs4 import BeautifulSoup
from markdownify import markdownify

from .. import __version__

USER_AGENT = f"parch-ops-server/{__version__} (+https://wiki.parchlinux.com/en/)"
DEFAULT_TIMEOUT = 20.0
MAX_CONTENT_CHARS = 120_000

_SCRIPT_STYLE = ["script", "style", "noscript", "template", "svg"]
_WHITESPACE_RE = re.compile(r"[ \t]+")


def html_to_markdown(html: str, *, selector: str | None = None) -> str:
    """Convert an HTML fragment or page into readable Markdown."""

    if not html:
        return ""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(_SCRIPT_STYLE):
        tag.decompose()
    container: Any = soup
    if selector:
        found = soup.select_one(selector)
        if found is not None:
            container = found
    markdown = markdownify(
        str(container),
        heading_style="ATX",
        bullets="-",
        strip=_SCRIPT_STYLE,
    )
    markdown = re.sub(r"\n{4,}", "\n\n\n", markdown)
    markdown = "\n".join(line.rstrip() for line in markdown.splitlines())
    return markdown.strip()


def html_to_text(html: str, *, limit: int | None = None) -> str:
    """Extract collapsed plain text from HTML."""

    if not html:
        return ""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(_SCRIPT_STYLE):
        tag.decompose()
    text = _WHITESPACE_RE.sub(" ", soup.get_text(" ", strip=True)).strip()
    if limit and len(text) > limit:
        return text[: limit - 1].rstrip() + "…"
    return text


def truncate(text: str, limit: int = MAX_CONTENT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit].rstrip() + "\n\n[content truncated by parch-ops-server]"


def error_payload(exc: BaseException, *, source: str) -> dict[str, object]:
    return {
        "ok": False,
        "error": type(exc).__name__,
        "source": source,
        "message": str(exc) or type(exc).__name__,
    }
