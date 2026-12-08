# SPDX-License-Identifier: AGPL-3.0-or-later

"""Parch and Arch mirror discovery and concurrent latency testing."""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx

PARCH_MIRROR_FILES = (
    Path("/etc/pacman.d/parch-mirrors"),
    Path("/etc/pacman.d/mirrorlist"),
    Path("/etc/pacman.d/chaotic-mirrorlist"),
)

_SERVER_RE = re.compile(r"^\s*Server\s*=\s*(?P<url>\S+)\s*$", re.IGNORECASE)
_COMMENT_RE = re.compile(r"^\s*#\s*(?P<comment>.*)$")

DEFAULT_ARCH = "x86_64"
DEFAULT_TIMEOUT = 6.0


@dataclass(slots=True)
class Mirror:
    url: str
    source: str
    label: str = ""
    line: int = 0
    enabled: bool = True

    @property
    def kind(self) -> str:
        if "parchlinux" in self.url:
            return "parch"
        if "chaotic" in self.url:
            return "chaotic"
        return "arch"

    def as_dict(self) -> dict[str, object]:
        return {
            "url": self.url,
            "source": self.source,
            "label": self.label,
            "line": self.line,
            "kind": self.kind,
            "enabled": self.enabled,
        }


def parse_mirrorlist(text: str, *, source: str = "") -> list[Mirror]:
    """Extract enabled ``Server =`` entries and their preceding labels."""

    mirrors: list[Mirror] = []
    label = ""
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        server = _SERVER_RE.match(raw_line)
        if server:
            mirrors.append(
                Mirror(
                    url=server.group("url"),
                    source=source,
                    label=label,
                    line=line_number,
                    enabled=not raw_line.lstrip().startswith("#"),
                )
            )
            continue
        comment = _COMMENT_RE.match(raw_line)
        if comment:
            value = comment.group("comment").strip().lstrip("#").strip()
            if value and not value.startswith(("Server", "Include")):
                label = value
        elif raw_line.strip():
            label = ""
    return [mirror for mirror in mirrors if mirror.enabled]


def load_mirrors(paths: Iterable[str | Path] | None = None) -> list[Mirror]:
    """Read mirror lists from disk, skipping missing files."""

    paths = list(paths) if paths is not None else list(PARCH_MIRROR_FILES)
    mirrors: list[Mirror] = []
    seen: set[str] = set()
    for path_value in paths:
        path = Path(path_value)
        if not path.exists():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for mirror in parse_mirrorlist(text, source=str(path)):
            if mirror.url not in seen:
                seen.add(mirror.url)
                mirrors.append(mirror)
    return mirrors


def build_probe_url(mirror: Mirror, *, arch: str = DEFAULT_ARCH, repo: str | None = None) -> str:
    """Turn a pacman server template into a small database probe URL."""

    if repo is None:
        repo = {"parch": "world", "chaotic": "chaotic-aur"}.get(mirror.kind, "core")
    templated = "$repo" in mirror.url or "$arch" in mirror.url
    if not templated:
        return mirror.url
    url = mirror.url.replace("$repo", repo).replace("$arch", arch)
    if "$repo" in mirror.url:
        return url.rstrip("/") + f"/{repo}.db"
    return url


async def _probe(client: httpx.AsyncClient, url: str, timeout: float) -> dict[str, object]:
    start = time.perf_counter()
    try:
        response = await client.head(url, timeout=timeout, follow_redirects=True)
        if response.status_code in {403, 405, 501}:
            response = await client.get(
                url,
                timeout=timeout,
                follow_redirects=True,
                headers={"Range": "bytes=0-0"},
            )
        latency_ms = round((time.perf_counter() - start) * 1000, 1)
        ok = response.status_code < 400 or response.status_code == 416
        return {
            "url": url,
            "ok": ok,
            "status_code": response.status_code,
            "latency_ms": latency_ms,
            "error": None if ok else f"HTTP {response.status_code}",
        }
    except (TimeoutError, httpx.HTTPError, OSError) as exc:
        latency_ms = round((time.perf_counter() - start) * 1000, 1)
        return {
            "url": url,
            "ok": False,
            "status_code": None,
            "latency_ms": latency_ms,
            "error": str(exc) or type(exc).__name__,
        }


def _hostname(url: str) -> str:
    try:
        return urlsplit(url).hostname or url
    except ValueError:
        return url


async def test_mirrors(
    *,
    paths: Iterable[str | Path] | None = None,
    urls: Sequence[str] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    concurrency: int = 8,
    arch: str = DEFAULT_ARCH,
) -> dict[str, object]:
    """Probe mirrors concurrently and rank reachable ones by latency."""

    if urls is not None:
        mirrors = [Mirror(url=url, source="explicit", label=_hostname(url)) for url in urls]
    else:
        mirrors = load_mirrors(paths)

    if not mirrors:
        return {
            "ok": False,
            "error": "no_mirrors",
            "message": "No enabled mirrors were found in the configured mirror lists.",
            "results": [],
        }

    semaphore = asyncio.Semaphore(max(1, concurrency))
    targets = [
        (mirror, build_probe_url(mirror, arch=arch) if urls is None else mirror.url) for mirror in mirrors
    ]

    async with httpx.AsyncClient(
        headers={
            "User-Agent": "parch-ops-server/0.1 (+https://wiki.parchlinux.com/en/)",
            "Accept": "*/*",
        }
    ) as client:

        async def limited(mirror: Mirror, target: str) -> dict[str, object]:
            async with semaphore:
                result = await _probe(client, target, timeout)
            result["mirror"] = mirror.url
            result["label"] = mirror.label
            result["kind"] = mirror.kind
            result["source"] = mirror.source
            return result

        results = await asyncio.gather(*(limited(mirror, target) for mirror, target in targets))

    ranked = sorted(
        results,
        key=lambda item: (
            0 if item.get("ok") else 1,
            float(value) if isinstance(value := item.get("latency_ms"), (int, float)) else 1e12,
        ),
    )
    for rank, item in enumerate(ranked, start=1):
        item["rank"] = rank

    reachable = [item for item in ranked if item.get("ok")]
    failed = [item for item in ranked if not item.get("ok")]
    fastest = reachable[0] if reachable else None
    return {
        "ok": True,
        "tested": len(ranked),
        "reachable": len(reachable),
        "failed": len(failed),
        "fastest": fastest,
        "results": ranked,
        "summary": (
            f"{len(reachable)}/{len(ranked)} mirrors reachable"
            + (
                f"; fastest: {fastest['label'] or fastest['mirror']} ({fastest['latency_ms']} ms)"
                if fastest
                else ""
            )
        ),
    }


def mirror_summary(mirrors: Iterable[Mirror] | None = None) -> dict[str, object]:
    mirrors = list(mirrors) if mirrors is not None else load_mirrors()
    by_kind: dict[str, int] = {}
    for mirror in mirrors:
        by_kind[mirror.kind] = by_kind.get(mirror.kind, 0) + 1
    return {
        "count": len(mirrors),
        "by_kind": by_kind,
        "mirrors": [mirror.as_dict() for mirror in mirrors],
    }
