# SPDX-License-Identifier: AGPL-3.0-or-later

"""Parsers and analysers for ``pacman.conf`` and ``makepkg.conf``.

The parser is deliberately conservative: it understands the configuration
syntax used by pacman/makepkg, ignores comments, and reports metadata even for
unknown repositories so operators can see the full picture.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

PACMAN_CONF = Path("/etc/pacman.conf")
MAKEPKG_CONF = Path("/etc/makepkg.conf")

PARCH_REPOS = frozenset({"world", "void"})
COMMUNITY_REPOS = frozenset({"chaotic-aur"})
UPSTREAM_REPOS = frozenset({"core", "extra", "multilib", "core-testing", "extra-testing", "multilib-testing"})
DEBUG_REPOS = frozenset({"core-debug", "extra-debug", "multilib-debug"})

MULTI_OPTION_KEYS = frozenset(
    {
        "IgnorePkg",
        "IgnoreGroup",
        "HoldPkg",
        "HoldGroup",
        "NoUpgrade",
        "NoExtract",
        "CacheDir",
        "HookDir",
        "Architecture",
    }
)

_COMMENT_RE = re.compile(r"(^|\s)#.*$")


def _strip_comment(raw_line: str) -> str:
    return _COMMENT_RE.sub("", raw_line).strip()


@dataclass(slots=True)
class RepoConfig:
    """A single ``[repository]`` stanza from ``pacman.conf``."""

    name: str
    servers: list[str] = field(default_factory=list)
    includes: list[str] = field(default_factory=list)
    sig_level: str | None = None
    usage: list[str] = field(default_factory=list)
    fields: dict[str, list[str]] = field(default_factory=dict)

    @property
    def category(self) -> str:
        lowered = self.name.lower()
        if lowered in PARCH_REPOS:
            return "parch"
        if lowered in COMMUNITY_REPOS:
            return "community"
        if lowered in UPSTREAM_REPOS:
            return "upstream"
        if lowered in DEBUG_REPOS:
            return "debug"
        return "unknown"

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "category": self.category,
            "servers": self.servers,
            "includes": self.includes,
            "sig_level": self.sig_level,
            "usage": self.usage,
            "fields": self.fields,
        }


@dataclass(slots=True)
class PacmanConfig:
    """Parsed representation of ``pacman.conf``."""

    path: str = str(PACMAN_CONF)
    options: dict[str, object] = field(default_factory=dict)
    repos: list[RepoConfig] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def repo(self, name: str) -> RepoConfig | None:
        lowered = name.lower()
        return next((repo for repo in self.repos if repo.name.lower() == lowered), None)

    @property
    def enabled_repo_names(self) -> list[str]:
        return [repo.name for repo in self.repos]

    @property
    def parch_repos(self) -> list[str]:
        return [repo.name for repo in self.repos if repo.category == "parch"]

    @property
    def upstream_repos(self) -> list[str]:
        return [repo.name for repo in self.repos if repo.category == "upstream"]

    @property
    def community_repos(self) -> list[str]:
        return [repo.name for repo in self.repos if repo.category == "community"]

    @property
    def ignored_packages(self) -> list[str]:
        return _as_list(self.options.get("IgnorePkg"))

    @property
    def held_packages(self) -> list[str]:
        return _as_list(self.options.get("HoldPkg"))

    def as_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "options": self.options,
            "repositories": [repo.as_dict() for repo in self.repos],
            "enabled_repositories": self.enabled_repo_names,
            "parch_repositories": self.parch_repos,
            "upstream_repositories": self.upstream_repos,
            "community_repositories": self.community_repos,
            "ignored_packages": self.ignored_packages,
            "errors": self.errors,
        }


def parse_pacman_conf(text: str, *, path: str = str(PACMAN_CONF)) -> PacmanConfig:
    """Parse ``pacman.conf`` content into a :class:`PacmanConfig`."""

    config = PacmanConfig(path=path)
    current: RepoConfig | None = None
    section_options = False

    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = _strip_comment(raw_line)
        if not line:
            continue

        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip()
            if not name:
                config.errors.append(f"line {line_number}: empty section header")
                current = None
                section_options = False
                continue
            if name.lower() == "options":
                section_options = True
                current = None
            else:
                section_options = False
                current = RepoConfig(name=name)
                if config.repo(name) is not None:
                    config.errors.append(f"line {line_number}: duplicate repository [{name}]")
                config.repos.append(current)
            continue

        if "=" in line:
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip()
        else:
            key, value = line.strip(), ""

        if not key:
            continue

        if section_options or current is None:
            if current is None and not section_options:
                config.errors.append(f"line {line_number}: directive outside a section")
            _record_option(config, key, value)
            continue

        current.fields.setdefault(key, []).append(value)
        lowered = key.lower()
        if lowered == "server":
            current.servers.append(value)
        elif lowered == "include":
            current.includes.append(value)
        elif lowered == "siglevel":
            current.sig_level = value
        elif lowered == "usage":
            current.usage.extend(part for part in re.split(r"[\s]+", value) if part)

    return config


def _record_option(config: PacmanConfig, key: str, value: str) -> None:
    if key in MULTI_OPTION_KEYS:
        existing = config.options.get(key)
        values = existing if isinstance(existing, list) else ([] if existing is None else [str(existing)])
        values.extend(part for part in re.split(r"[\s]+", value) if part)
        config.options[key] = values
    elif key in config.options:
        config.options[key] = value
    else:
        config.options[key] = value


def _as_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


def load_pacman_conf(path: str | Path = PACMAN_CONF) -> PacmanConfig:
    """Read and parse ``pacman.conf``; return an error list when unreadable."""

    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return PacmanConfig(path=str(path), errors=[f"cannot read {path}: {exc}"])
    return parse_pacman_conf(text, path=str(path))


def analyze_pacman_conf(config: PacmanConfig, *, is_parch: bool = True) -> dict[str, object]:
    """Return a structured review of a parsed pacman configuration."""

    warnings: list[dict[str, str]] = []
    recommendations: list[str] = []

    repos = config.enabled_repo_names
    lower_repos = {name.lower() for name in repos}

    if config.errors:
        for error in config.errors:
            warnings.append({"severity": "warning", "message": error})

    if not repos:
        warnings.append({"severity": "critical", "message": "No package repositories are enabled."})

    if is_parch:
        missing = [name for name in ("world", "void") if name not in lower_repos]
        if missing:
            warnings.append(
                {
                    "severity": "warning",
                    "message": (
                        "Parch repositories missing: "
                        + ", ".join(missing)
                        + ". This host may not receive Parch-specific packages."
                    ),
                }
            )
        if "parch" not in lower_repos and not config.parch_repos:
            recommendations.append(
                "Enable the Parch [world] and [void] repositories for a supported package set."
            )

    if "core" not in lower_repos:
        warnings.append({"severity": "high", "message": "Upstream [core] repository is not enabled."})
    if "extra" not in lower_repos:
        warnings.append({"severity": "high", "message": "Upstream [extra] repository is not enabled."})

    if any(name in DEBUG_REPOS for name in lower_repos):
        recommendations.append("Debug repositories are enabled; disable them unless debugging packages.")

    for repo in config.repos:
        if repo.category == "unknown":
            warnings.append(
                {
                    "severity": "info",
                    "message": f"Unrecognized repository [{repo.name}] is enabled.",
                }
            )

    sig_level = str(config.options.get("SigLevel", ""))
    if re.search(r"\b(Never|TrustAll|TrustAllKeys)\b", sig_level, re.IGNORECASE):
        warnings.append(
            {
                "severity": "critical",
                "message": f"Signature verification is weakened by SigLevel = {sig_level}.",
            }
        )
    elif not sig_level:
        warnings.append(
            {
                "severity": "medium",
                "message": "SigLevel is not set; pacman's compiled defaults will apply.",
            }
        )

    parallel = str(config.options.get("ParallelDownloads", ""))
    try:
        parallel_count = int(parallel) if parallel else 0
    except ValueError:
        parallel_count = 0
        warnings.append(
            {
                "severity": "low",
                "message": f"ParallelDownloads has a non-numeric value: {parallel!r}.",
            }
        )
    if parallel_count == 0:
        recommendations.append("Consider setting ParallelDownloads = 5 (or higher) to speed up downloads.")
    elif parallel_count == 1:
        recommendations.append("ParallelDownloads = 1 disables parallel downloads; consider raising it.")

    if config.ignored_packages:
        warnings.append(
            {
                "severity": "info",
                "message": "Packages are pinned via IgnorePkg: " + ", ".join(config.ignored_packages),
            }
        )
        recommendations.append(
            "Review IgnorePkg regularly; pinned packages can block partial-upgrade safety."
        )

    download_user = str(config.options.get("DownloadUser", ""))
    if not download_user:
        recommendations.append("Consider DownloadUser = alpm to avoid downloading packages as root.")

    severities = [item["severity"] for item in warnings]
    if "critical" in severities:
        status = "critical"
    elif "high" in severities:
        status = "warning"
    elif "medium" in severities:
        status = "attention"
    else:
        status = "ok"

    return {
        "status": status,
        "config": config.as_dict(),
        "warnings": warnings,
        "recommendations": recommendations,
        "summary": {
            "repository_count": len(config.repos),
            "parch_repository_count": len(config.parch_repos),
            "upstream_repository_count": len(config.upstream_repos),
            "ignored_package_count": len(config.ignored_packages),
        },
    }


@dataclass(slots=True)
class MakepkgConfig:
    """The subset of ``makepkg.conf`` that affects build behaviour."""

    path: str = str(MAKEPKG_CONF)
    variables: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @property
    def cflags(self) -> str:
        return self.variables.get("CFLAGS", "")

    @property
    def cxxflags(self) -> str:
        return self.variables.get("CXXFLAGS", "")

    @property
    def makeflags(self) -> str:
        return self.variables.get("MAKEFLAGS", "")

    @property
    def pkgdest(self) -> str:
        return self.variables.get("PKGDEST", "")

    @property
    def srcdest(self) -> str:
        return self.variables.get("SRCDEST", "")

    @property
    def options(self) -> list[str]:
        value = self.variables.get("OPTIONS", "").strip()
        if value.startswith("(") and value.endswith(")"):
            value = value[1:-1]
        return _split_shell_words(value)

    def as_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "cflags": self.cflags,
            "cxxflags": self.cxxflags,
            "makeflags": self.makeflags,
            "pkgdest": self.pkgdest,
            "srcdest": self.srcdest,
            "options": self.options,
            "variables": self.variables,
            "errors": self.errors,
        }


def parse_makepkg_conf(text: str, *, path: str = str(MAKEPKG_CONF)) -> MakepkgConfig:
    """Parse simple ``KEY=value`` assignments from ``makepkg.conf``."""

    config = MakepkgConfig(path=path)
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = _strip_comment(raw_line)
        if not line or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not key or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key in config.variables:
            config.errors.append(f"line {line_number}: duplicate variable {key}")
            continue
        config.variables[key] = value
    return config


def _split_shell_words(value: str) -> list[str]:
    return [part for part in re.split(r"[\s]+", value.strip()) if part]


def load_makepkg_conf(path: str | Path = MAKEPKG_CONF) -> MakepkgConfig:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return MakepkgConfig(path=str(path), errors=[f"cannot read {path}: {exc}"])
    return parse_makepkg_conf(text, path=str(path))


def build_config_report(
    pacman: PacmanConfig | None = None,
    makepkg: MakepkgConfig | None = None,
    *,
    is_parch: bool = True,
) -> dict[str, object]:
    """Combine pacman and makepkg analysis into one report."""

    pacman = pacman if pacman is not None else load_pacman_conf()
    makepkg = makepkg if makepkg is not None else load_makepkg_conf()
    report = analyze_pacman_conf(pacman, is_parch=is_parch)
    report["makepkg"] = makepkg.as_dict()

    build_warnings = cast("list[dict[str, object]]", report.get("warnings") or [])
    if makepkg.errors:
        build_warnings.extend({"severity": "warning", "message": error} for error in makepkg.errors)
    if makepkg.makeflags and re.search(r"(^|\s)-j\s*1(\s|$)", makepkg.makeflags):
        build_warnings.append(
            {
                "severity": "info",
                "message": "MAKEFLAGS restricts builds to a single job (-j1).",
            }
        )
    if not makepkg.pkgdest:
        cast("list[object]", report["recommendations"]).append(
            "Set PKGDEST in makepkg.conf to keep built packages out of the source tree."
        )
    report["warnings"] = build_warnings
    return report


def enabled_repository_categories(config: PacmanConfig) -> dict[str, list[str]]:
    categories: dict[str, list[str]] = {
        "parch": [],
        "upstream": [],
        "community": [],
        "debug": [],
        "unknown": [],
    }
    for repo in config.repos:
        categories.setdefault(repo.category, []).append(repo.name)
    return categories


def iter_include_paths(config: PacmanConfig) -> Iterable[str]:
    seen: set[str] = set()
    for repo in config.repos:
        for include in repo.includes:
            if include not in seen:
                seen.add(include)
                yield include
