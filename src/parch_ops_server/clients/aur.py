# SPDX-License-Identifier: AGPL-3.0-or-later

"""AUR RPC v5 client and a static PKGBUILD security scanner.

PKGBUILDs are never executed.  The scanner is a transparency aid: it highlights
risky patterns for human review and always recommends inspecting the PKGBUILD
before building.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, cast
from urllib.parse import quote

import httpx

from ..core.limits import clamp
from ._cache import TTLCache, shared_cache
from ._common import DEFAULT_TIMEOUT, truncate
from ._http import shared_client

AUR_RPC = "https://aur.archlinux.org/rpc/v5"
AUR_CGIT = "https://aur.archlinux.org/cgit/aur.git/plain"
AUR_PACKAGE_URL = "https://aur.archlinux.org/packages"
MAX_PKGBUILD_BYTES = 1_000_000

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_SCORE = {"critical": 100, "high": 75, "medium": 45, "low": 10}


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    severity: str
    pattern: re.Pattern[str]
    message: str
    recommendation: str


def _rule(rule_id: str, severity: str, pattern: str, message: str, recommendation: str) -> Rule:
    return Rule(rule_id, severity, re.compile(pattern, re.IGNORECASE), message, recommendation)


RULES: tuple[Rule, ...] = (
    _rule(
        "download-pipe-shell",
        "critical",
        r"\b(?:curl|wget)\b[^|\n;]*\|\s*(?:sudo\s+)?(?:ba|z|k|da)?sh\b",
        "Remote content is piped directly into a shell.",
        "Remove the pipe-to-shell pattern; download and verify a checksummed file instead.",
    ),
    _rule(
        "source-process-substitution",
        "critical",
        r"(?:^|[;&|]\s*)(?:source|\.)\s+<\(\s*(?:curl|wget)\b",
        "A remote script is sourced through process substitution.",
        "Download and verify the script with a checksum before sourcing it.",
    ),
    _rule(
        "base64-pipe-shell",
        "critical",
        r"base64\s+(?:-d|--decode)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|k|da)?sh\b",
        "Base64-decoded content is piped into a shell.",
        "This is a common obfuscation pattern; do not build this PKGBUILD.",
    ),
    _rule(
        "rm-rf-root",
        "critical",
        r"\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*)\s+(?:--no-preserve-root\s+)?/(?:\s|$|\*)",
        "Recursive force deletion targets the filesystem root.",
        "Do not build this PKGBUILD; remove any root-level destructive command.",
    ),
    _rule(
        "dd-device-write",
        "critical",
        r"\bdd\b[^\n]*\bof=/dev/(?:sd|nvme|hd|vd)[a-z0-9]*",
        "dd writes directly to a block device.",
        "Packages must not write to raw block devices.",
    ),
    _rule(
        "redirect-to-device",
        "critical",
        r">\s*/dev/(?:sd|nvme|hd|vd)[a-z0-9]*",
        "Output is redirected to a raw block device.",
        "Packages must not write to raw block devices.",
    ),
    _rule(
        "sudoers-modification",
        "critical",
        r"(?:>>?|\btee\b|\bcp\b|\bmv\b|\bchmod\b|\bchown\b|sed\s+-i)[^\n]*/etc/sudoers",
        "The PKGBUILD modifies /etc/sudoers.",
        "Packages must never modify sudoers configuration.",
    ),
    _rule(
        "ssh-key-access",
        "high",
        r"(?:>>?|\btee\b|\bcp\b|\bmv\b|\brm\b|\bchmod\b|\bchown\b|\bcat\b)[^\n]*(?:~|\$HOME|/root|/home/[^/\s]+)/\.ssh(?:/|\b)",
        "The PKGBUILD accesses SSH keys or configuration.",
        "Build scripts have no legitimate reason to read or modify ~/.ssh.",
    ),
    _rule(
        "dev-tcp",
        "high",
        r"/dev/(?:tcp|udp)/",
        "A raw /dev/tcp or /dev/udp network connection is used.",
        "Replace the raw socket with an auditable download step and checksum.",
    ),
    _rule(
        "eval",
        "high",
        r"(?:^|[;&|]\s*)eval\s+",
        "eval executes dynamically constructed shell code.",
        "Avoid eval; use explicit commands and validated variables.",
    ),
    _rule(
        "base64-decode",
        "high",
        r"\bbase64\s+(?:-d|--decode)\b",
        "Base64 content is decoded, which can hide payloads.",
        "Inspect the decoded content and prefer plain-text, checksummed sources.",
    ),
    _rule(
        "binary-decode",
        "high",
        r"\b(?:xxd\s+-r|openssl\s+enc\s+-d)\b",
        "Binary/encrypted content is decoded at build time.",
        "Provide the real source artifact and a checksum instead.",
    ),
    _rule(
        "sudo-use",
        "high",
        r"(?:^|[;&|]\s*)sudo\b",
        "The PKGBUILD invokes sudo.",
        "makepkg must run as an unprivileged user; remove sudo usage.",
    ),
    _rule(
        "kernel-module-load",
        "high",
        r"(?:^|[;&|]\s*)(?:insmod|modprobe)\b",
        "A kernel module is loaded during the build.",
        "Package installation must not load modules as a side effect.",
    ),
    _rule(
        "chmod-777",
        "medium",
        r"\bchmod\s+(?:-R\s+)?777\b",
        "World-writable permissions are applied.",
        "Use the narrowest permissions required (for example 644 or 755).",
    ),
    _rule(
        "hardcoded-ip",
        "medium",
        r"\b(?!127\.|10\.|0\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|255\.)"
        r"(?:\d{1,3}\.){3}\d{1,3}\b",
        "A hard-coded public IP address is present.",
        "Prefer a named, documented host and verify downloads with checksums.",
    ),
    _rule(
        "history-tampering",
        "high",
        r"(?:\bhistory\s+-c\b|\brm\b[^\n]*\.bash_history\b|\bunset\s+HISTFILE\b)",
        "Shell history is cleared or removed.",
        "This is an anti-forensics pattern; do not trust the PKGBUILD.",
    ),
    _rule(
        "ld-preload",
        "medium",
        r"\bLD_PRELOAD\s*=",
        "LD_PRELOAD is set, which can inject code into other processes.",
        "Explain and minimise LD_PRELOAD usage; never hide it in build steps.",
    ),
    _rule(
        "system-path-write",
        "medium",
        r"(?:^|[;&|]\s*)(?:cp|mv|install|mkdir|touch|ln|chmod|chown|rm)\b[^\n]*\s(?:/etc|/usr|/bin|/sbin|/opt|/var|/root|/home)/",
        "Files are written outside $pkgdir/$srcdir using absolute system paths.",
        "Only write below $pkgdir during package() and $srcdir during build().",
    ),
    _rule(
        "network-fetch",
        "medium",
        r"\b(?:curl|wget)\b",
        "The PKGBUILD performs an additional network fetch.",
        "Prefer declaring sources in the source=() array with checksums.",
    ),
    _rule(
        "opaque-blob",
        "medium",
        r"[A-Za-z0-9+/]{160,}={0,2}",
        "A long opaque base64-like blob is embedded in the PKGBUILD.",
        "Embedded blobs hide behaviour; obtain the content from a verifiable source.",
    ),
    _rule(
        "package-manager-install",
        "medium",
        r"(?:^|[;&|]\s*)(?:pip|pip3|npm|gem)\s+install\b",
        "A language package manager downloads dependencies during the build.",
        "Declare dependencies in depends/makedepends and build reproducibly.",
    ),
    _rule(
        "immutable-attribute",
        "medium",
        r"\bchattr\s+\+i\b",
        "The immutable attribute is set on a file.",
        "Packaging should not lock files with chattr.",
    ),
    _rule(
        "curl-insecure",
        "medium",
        r"\bcurl\b[^|;\n]{0,200}\s(?:-k|--insecure)\b",
        "curl disables TLS verification (--insecure/-k).",
        "Verify downloads with checksums instead of disabling certificate checks.",
    ),
    _rule(
        "wget-insecure",
        "medium",
        r"\bwget\b[^|;\n]{0,200}--no-check-certificate\b",
        "wget disables TLS verification (--no-check-certificate).",
        "Verify downloads with checksums instead of disabling certificate checks.",
    ),
    _rule(
        "gpg-recv-keys",
        "medium",
        r"\bgpg\b[^\n]*--recv-keys\b",
        "GPG keys are fetched from a keyserver at build time.",
        "Pin and verify key fingerprints out-of-band instead of trusting the keyserver.",
    ),
    _rule(
        "double-base64",
        "critical",
        r"base64\s+(?:-d|--decode)\b[^\n]*base64\s+(?:-d|--decode)\b",
        "Content is base64-decoded more than once, a classic payload-obfuscation pattern.",
        "Do not build this PKGBUILD; request deobfuscated, verifiable sources.",
    ),
)


def audit_pkgbuild(content: str, *, package: str | None = None) -> dict[str, object]:
    """Scan PKGBUILD text and return a structured risk report."""

    if not content or not content.strip():
        return {
            "ok": False,
            "error": "empty_pkgbuild",
            "package": package,
            "message": "No PKGBUILD content was provided.",
        }

    findings: list[dict[str, object]] = []
    seen: set[tuple[str, int]] = set()
    critical_download_lines: set[int] = set()
    lines = content.splitlines()

    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        for rule in RULES:
            if not rule.pattern.search(line):
                continue
            key = (rule.rule_id, line_number)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                {
                    "rule_id": rule.rule_id,
                    "severity": rule.severity,
                    "line": line_number,
                    "snippet": truncate(line, 240),
                    "message": rule.message,
                    "recommendation": rule.recommendation,
                    "context": {
                        "before": lines[line_number - 2].rstrip() if line_number >= 2 else "",
                        "after": lines[line_number].rstrip() if line_number < len(lines) else "",
                    },
                }
            )
            if rule.rule_id in {
                "download-pipe-shell",
                "source-process-substitution",
                "base64-pipe-shell",
                "network-fetch",
            }:
                critical_download_lines.add(line_number)

    # A pipe-to-shell already implies network access; avoid a redundant finding.
    findings = [
        finding
        for finding in findings
        if not (
            finding["rule_id"] == "network-fetch"
            and finding["line"] in critical_download_lines
            and any(
                other["line"] == finding["line"] and other["rule_id"] != "network-fetch" for other in findings
            )
        )
    ]

    findings.sort(
        key=lambda item: (
            SEVERITY_ORDER.get(str(item["severity"]), 9),
            int(item["line"]) if isinstance(item["line"], int) else 0,
        )
    )

    severities = {str(item["severity"]) for item in findings}
    if "critical" in severities:
        risk_level = "critical"
        score = 100
        recommendation = "Do not build or install this package without a full manual audit."
    elif "high" in severities:
        risk_level = "high"
        score = 75
        recommendation = "High-risk patterns found. Review every finding before building."
    elif "medium" in severities:
        risk_level = "medium"
        score = 45
        recommendation = "Review the highlighted lines and verify sources before building."
    else:
        risk_level = "low"
        score = 10
        recommendation = "No suspicious patterns matched, but always review the PKGBUILD manually."

    counts = dict.fromkeys(SEVERITY_ORDER, 0)
    for finding in findings:
        counts[str(finding["severity"])] = counts.get(str(finding["severity"]), 0) + 1

    return {
        "ok": True,
        "package": package,
        "risk_level": risk_level,
        "risk_score": score,
        "finding_count": len(findings),
        "counts": counts,
        "findings": findings,
        "recommendation": recommendation,
        "scanned_lines": len(content.splitlines()),
        "disclaimer": (
            "Static pattern matching cannot prove a PKGBUILD is safe. "
            "Always read the full PKGBUILD and its sources before building."
        ),
    }


def _parse_epoch(value: Any) -> datetime | None:
    if value in (None, "", 0):
        return None
    try:
        return datetime.fromtimestamp(int(value), tz=UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def score_trust(info: dict[str, Any]) -> dict[str, object]:
    """Compute an advisory trust score for an AUR package record."""

    votes = int(info.get("NumVotes") or 0)
    try:
        popularity = float(info.get("Popularity") or 0.0)
    except (TypeError, ValueError):
        popularity = 0.0
    maintainer = info.get("Maintainer")
    out_of_date = info.get("OutOfDate")
    now = datetime.now(UTC)
    last_modified = _parse_epoch(info.get("LastModified"))
    first_submitted = _parse_epoch(info.get("FirstSubmitted"))

    score = 40
    reasons: list[str] = []

    if votes >= 100:
        score += 25
        reasons.append(f"Strong vote count ({votes}).")
    elif votes >= 20:
        score += 15
        reasons.append(f"Moderate vote count ({votes}).")
    elif votes > 0:
        score += 6
        reasons.append(f"Low vote count ({votes}).")
    else:
        score -= 5
        reasons.append("No community votes.")

    if popularity >= 5:
        score += 20
    elif popularity >= 1:
        score += 12
    elif popularity >= 0.1:
        score += 6
    if popularity:
        reasons.append(f"AUR popularity {popularity:.2f}.")

    if not maintainer:
        score -= 30
        reasons.append("Package is orphaned (no maintainer).")
    else:
        reasons.append(f"Maintained by {maintainer}.")

    if out_of_date:
        score -= 25
        reasons.append("Package is flagged out of date.")

    if last_modified is not None:
        age_days = (now - last_modified).days
        if age_days <= 180:
            score += 8
            reasons.append("Recently updated.")
        elif age_days > 1095:
            score -= 12
            reasons.append("No update in over three years.")
        elif age_days > 730:
            score -= 6
            reasons.append("No update in over two years.")

    if first_submitted is not None and (now - first_submitted).days > 1095:
        score += 4
        reasons.append("Long-standing package.")

    score = max(0, min(100, score))
    if score >= 75:
        label = "good"
        recommendation = "Reasonable community signals, but still review the PKGBUILD and sources."
    elif score >= 50:
        label = "moderate"
        recommendation = "Mixed trust signals; review metadata and audit the PKGBUILD carefully."
    elif score >= 25:
        label = "low"
        recommendation = "Weak trust signals; prefer an official repository package if available."
    else:
        label = "untrusted"
        recommendation = "Treat this AUR package as untrusted and audit it before building."

    return {
        "score": score,
        "label": label,
        "reasons": reasons,
        "out_of_date": bool(out_of_date),
        "maintainer": maintainer,
        "num_votes": votes,
        "popularity": popularity,
        "recommendation": recommendation,
    }


def _simplify_package(item: dict[str, Any]) -> dict[str, object]:
    name = item.get("Name") or item.get("PackageBase") or ""
    trust = score_trust(item)
    return {
        "name": name,
        "package_base": item.get("PackageBase") or name,
        "version": item.get("Version") or "",
        "description": item.get("Description") or "",
        "url": item.get("URL") or (f"{AUR_PACKAGE_URL}/{name}" if name else ""),
        "maintainer": item.get("Maintainer"),
        "num_votes": item.get("NumVotes", 0),
        "popularity": item.get("Popularity", 0),
        "out_of_date": bool(item.get("OutOfDate")),
        "first_submitted": item.get("FirstSubmitted"),
        "last_modified": item.get("LastModified"),
        "trust": trust,
    }


class AURClient:
    """Async client for the AUR RPC v5 API and cgit PKGBUILD endpoint."""

    def __init__(
        self,
        *,
        rpc_url: str = AUR_RPC,
        cgit_url: str = AUR_CGIT,
        timeout: float = DEFAULT_TIMEOUT,
        client: httpx.AsyncClient | None = None,
        cache: TTLCache | None = None,
    ) -> None:
        self.rpc_url = rpc_url.rstrip("/")
        self.cgit_url = cgit_url.rstrip("/")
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
        """Search AUR packages by name and description."""

        limit = clamp(limit, 10, high=50)
        return await self.cache.get_or_set(
            ("aur", "search", self.rpc_url, query.strip(), limit),
            lambda: self._search_uncached(query, limit=limit),
        )

    async def _search_uncached(self, query: str, *, limit: int = 10) -> dict[str, object]:
        """Search AUR packages by name and description."""

        query = query.strip()
        if not query:
            return {"ok": False, "error": "empty_query", "message": "A search query is required."}
        limit = clamp(limit, 10, high=50)
        try:
            async with self._http() as client:
                response = await client.get(
                    f"{self.rpc_url}/search/{quote(query, safe='')}",
                    params={"by": "name-desc"},
                )
                response.raise_for_status()
                payload = response.json()
        except httpx.HTTPStatusError as exc:
            return {
                "ok": False,
                "error": "http_error",
                "status_code": exc.response.status_code,
                "message": f"AUR search failed with HTTP {exc.response.status_code}.",
            }
        except (httpx.HTTPError, ValueError) as exc:
            return {"ok": False, "error": "search_failed", "message": str(exc)}

        results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(results, list):
            results = []
        packages = [_simplify_package(item) for item in results[:limit] if isinstance(item, dict)]
        total = payload.get("resultcount", len(results)) if isinstance(payload, dict) else len(results)
        summary = (
            f"Top {len(packages)} of {total} AUR package(s) matching {query!r}; "
            "review the PKGBUILD before building anything."
        )
        return {
            "ok": True,
            "source": "aur",
            "query": query,
            "count": len(packages),
            "summary": summary,
            "total": total,
            "results": packages,
        }

    async def info(self, packages: Iterable[str]) -> dict[str, object]:
        """Fetch AUR metadata for one or more package names."""

        names = [name.strip() for name in packages if str(name).strip()]
        names = names[:50]
        return await self.cache.get_or_set(
            ("aur", "info", self.rpc_url, tuple(names)),
            lambda: self._info_uncached(names),
        )

    async def _info_uncached(self, names: list[str]) -> dict[str, object]:
        """Fetch AUR metadata for one or more package names."""

        if not names:
            return {"ok": False, "error": "empty_package", "message": "At least one package is required."}
        names = names[:50]
        try:
            async with self._http() as client:
                response = await client.get(
                    f"{self.rpc_url}/info",
                    params=[("arg[]", name) for name in names],
                )
                response.raise_for_status()
                payload = response.json()
        except httpx.HTTPStatusError as exc:
            return {
                "ok": False,
                "error": "http_error",
                "status_code": exc.response.status_code,
                "message": f"AUR info failed with HTTP {exc.response.status_code}.",
            }
        except (httpx.HTTPError, ValueError) as exc:
            return {"ok": False, "error": "info_failed", "message": str(exc)}

        results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(results, list):
            results = []
        found = [_simplify_package(item) for item in results if isinstance(item, dict)]
        by_name = {str(item["name"]).lower(): item for item in found}
        missing = [name for name in names if name.lower() not in by_name]
        return {
            "ok": True,
            "source": "aur",
            "requested": names,
            "count": len(found),
            "packages": found,
            "missing": missing,
        }

    async def get_pkgbuild(self, package: str) -> dict[str, object]:
        """Download a package's PKGBUILD text from cgit without executing it."""

        return await self.cache.get_or_set(
            ("aur", "pkgbuild", self.cgit_url, package.strip()),
            lambda: self._get_pkgbuild_uncached(package),
        )

    async def _get_pkgbuild_uncached(self, package: str) -> dict[str, object]:
        """Download a package's PKGBUILD text from cgit without executing it."""

        package = package.strip()
        if not package:
            return {"ok": False, "error": "empty_package", "message": "A package name is required."}
        try:
            async with self._http() as client:
                response = await client.get(
                    f"{self.cgit_url}/PKGBUILD",
                    params={"h": package},
                )
                if response.status_code == 404:
                    return {
                        "ok": False,
                        "error": "not_found",
                        "package": package,
                        "message": f"No PKGBUILD found for {package!r}.",
                    }
                response.raise_for_status()
                content = response.text
        except httpx.HTTPStatusError as exc:
            return {
                "ok": False,
                "error": "http_error",
                "status_code": exc.response.status_code,
                "package": package,
                "message": f"Fetching PKGBUILD failed with HTTP {exc.response.status_code}.",
            }
        except (httpx.HTTPError, ValueError) as exc:
            return {"ok": False, "error": "pkgbuild_failed", "package": package, "message": str(exc)}

        if len(content) > MAX_PKGBUILD_BYTES:
            return {
                "ok": False,
                "error": "pkgbuild_too_large",
                "package": package,
                "message": f"PKGBUILD exceeds {MAX_PKGBUILD_BYTES} bytes.",
            }
        return {
            "ok": True,
            "source": "aur-cgit",
            "package": package,
            "url": f"{self.cgit_url}/PKGBUILD?h={quote(package, safe='')}",
            "content": content,
            "content_format": "shell",
            "size_bytes": len(content.encode("utf-8")),
        }

    async def audit(self, package: str, *, include_pkgbuild: bool = True) -> dict[str, object]:
        """Fetch AUR metadata and PKGBUILD, then run the static scanner."""

        metadata = await self.info([package])
        if not metadata.get("ok"):
            return metadata
        packages = list(cast("list[dict[str, Any]]", metadata.get("packages") or []))
        if not packages:
            return {
                "ok": False,
                "error": "not_found",
                "package": package,
                "message": f"AUR package {package!r} was not found.",
            }
        record = packages[0]
        report: dict[str, object] = {
            "ok": True,
            "source": "aur",
            "package": record,
        }
        if include_pkgbuild:
            pkgbuild = await self.get_pkgbuild(package)
            report["pkgbuild"] = {
                "ok": pkgbuild.get("ok"),
                "url": pkgbuild.get("url"),
                "size_bytes": pkgbuild.get("size_bytes"),
                "error": pkgbuild.get("error"),
                "message": pkgbuild.get("message"),
            }
            if pkgbuild.get("ok") and isinstance(pkgbuild.get("content"), str):
                report["risk"] = audit_pkgbuild(str(pkgbuild["content"]), package=package)
                pkgbuild_summary = report.get("pkgbuild")
                if isinstance(pkgbuild_summary, dict):
                    pkgbuild_summary["content"] = truncate(str(pkgbuild["content"]), 200_000)
        return report
