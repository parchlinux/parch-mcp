# SPDX-License-Identifier: AGPL-3.0-or-later

"""MCP server wiring for Parch Linux operations.

Tools are read-only unless explicitly annotated otherwise.  The only mutating
tool, ``parch_manage_orphans``, is dry-run by default and requires
``confirm=true`` to issue a removal.  Nothing in this module prints to stdout:
stdout is reserved for JSON-RPC frames on the stdio transport.
"""

from __future__ import annotations

import json
import logging
import sys
from typing import Any, cast

from mcp.server import MCPServer
from mcp.types import ToolAnnotations

from .clients.aur import AURClient
from .clients.aur import audit_pkgbuild as analyze_pkgbuild
from .clients.forum import ForumClient
from .clients.news import NewsClient, summarize_items
from .clients.wiki import WikiClient
from .core.config import build_config_report, load_pacman_conf
from .core.distro import detect_distro
from .core.logs import query_log
from .core.mirrors import mirror_summary, test_mirrors
from .core.pacman import (
    check_updates,
    get_package_info,
    list_installed,
    list_orphans,
    manage_orphans,
    pacman_lock_status,
    query_ownership,
    search_packages,
    verify_integrity,
)
from .core.system import (
    collect_system_info,
    diagnose_system,
    get_failed_services,
    get_flatpak_updates,
    get_service_info,
    get_service_logs,
)

logger = logging.getLogger(__name__)


def configure_logging(level: str = "INFO") -> None:
    """Route all logging to stderr so stdio JSON-RPC frames stay clean."""

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))


def _json(data: Any, *, indent: int | None = 2) -> str:
    return json.dumps(data, indent=indent, ensure_ascii=False, default=str)


def _ok(payload: dict[str, Any]) -> dict[str, Any]:
    payload.setdefault("ok", True)
    return payload


mcp = MCPServer(
    "parch-ops-server",
    title="Parch Linux Operations",
    description=(
        "Clean-room MCP server for Parch Linux: distro detection, Parch/Arch wiki and "
        "forum search, pacman diagnostics, AUR metadata, and static PKGBUILD auditing."
    ),
    version="0.2.0",
    instructions=(
        "Use read-only tools for diagnosis first. Host package/diagnostic tools require a "
        "Parch or Arch Linux host. Never claim a PKGBUILD is safe based only on the static "
        "scanner; always recommend reading the full PKGBUILD and sources. The orphan remover "
        "defaults to a dry run and only mutates state with confirm=true."
    ),
    log_level="INFO",
)

READ_ONLY_LOCAL = ToolAnnotations(
    read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
)
READ_ONLY_NETWORK = ToolAnnotations(
    read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True
)
DESTRUCTIVE_LOCAL = ToolAnnotations(
    read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False
)


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


@mcp.tool(
    name="parch_get_distro_info",
    title="Get Parch distro information",
    description=(
        "Detect Parch Linux, its desktop variant, Parch tooling, AUR helpers, kernel, and "
        "the enabled pacman repositories."
    ),
    annotations=READ_ONLY_LOCAL,
)
async def parch_get_distro_info() -> dict[str, Any]:
    info = detect_distro()
    config = load_pacman_conf()
    return _ok(
        {
            "distro": info.as_dict(),
            "repositories": {
                "enabled": config.enabled_repo_names,
                "parch": config.parch_repos,
                "upstream": config.upstream_repos,
                "community": config.community_repos,
            },
            "ignored_packages": config.ignored_packages,
            "pacman_lock": pacman_lock_status(),
            "config_errors": config.errors,
        }
    )


@mcp.tool(
    name="parch_search_wiki",
    title="Search Parch Wiki",
    description=(
        "Search the Parch Wiki (Wiki.js). If Parch has no result, generic topics fall back "
        "to the Arch Wiki and results are tagged with source='arch-wiki'."
    ),
    annotations=READ_ONLY_NETWORK,
)
async def parch_search_wiki(query: str, limit: int = 5, include_arch_fallback: bool = True) -> dict[str, Any]:
    return await WikiClient().search(query, limit=limit, include_arch=include_arch_fallback)


@mcp.tool(
    name="parch_get_wiki_page",
    title="Get wiki page",
    description=(
        "Fetch a Parch Wiki page as Markdown by slug/path, falling back to the Arch Wiki. "
        "Source metadata is always included."
    ),
    annotations=READ_ONLY_NETWORK,
)
async def parch_get_wiki_page(slug: str, source: str = "auto", locale: str = "en") -> dict[str, Any]:
    return await WikiClient().get_page(slug, source=source, locale=locale)


@mcp.tool(
    name="parch_get_service",
    title="Get systemd unit state",
    description=(
        "Read-only systemd unit state via `systemctl show`: load/active/sub states, "
        "enabled state, main PID, and restart count. Never starts or stops anything."
    ),
    annotations=READ_ONLY_LOCAL,
)
async def parch_get_service(unit: str) -> dict[str, Any]:
    return await get_service_info(unit)


@mcp.tool(
    name="parch_get_service_logs",
    title="Get systemd unit logs",
    description=(
        "Read-only recent journal entries for one unit via `journalctl -u`. "
        "Strictly read-only; never modifies any state."
    ),
    annotations=READ_ONLY_LOCAL,
)
async def parch_get_service_logs(unit: str, lines: int = 50) -> dict[str, Any]:
    return await get_service_logs(unit, lines=lines)


@mcp.tool(
    name="parch_get_news",
    title="Get Arch Linux news",
    description=(
        "Latest entries from the Arch Linux news feed. Check this before a full system "
        "upgrade: manual interventions announced here can break a naive `pacman -Syu`."
    ),
    annotations=READ_ONLY_NETWORK,
)
async def parch_get_news(limit: int = 5) -> dict[str, Any]:
    return await NewsClient().latest(limit=limit)


@mcp.tool(
    name="parch_get_flatpak_updates",
    title="Get Flatpak apps and updates",
    description=(
        "List installed Flatpak applications and pending updates. Read-only; "
        "never installs or updates anything."
    ),
    annotations=READ_ONLY_LOCAL,
)
async def parch_get_flatpak_updates() -> dict[str, Any]:
    return await get_flatpak_updates()


@mcp.tool(
    name="parch_search_forum",
    title="Search Parch forum",
    description="Search Parch Linux Discourse topics and posts.",
    annotations=READ_ONLY_NETWORK,
)
async def parch_search_forum(query: str, limit: int = 10) -> dict[str, Any]:
    return await ForumClient().search(query, limit=limit)


@mcp.tool(
    name="parch_get_forum_topic",
    title="Get forum topic",
    description=(
        "Fetch a Parch forum topic thread as Markdown, including solved status, tags, and post metadata."
    ),
    annotations=READ_ONLY_NETWORK,
)
async def parch_get_forum_topic(topic_id: str, max_posts: int = 30) -> dict[str, Any]:
    return await ForumClient().get_topic(topic_id, max_posts=max_posts)


@mcp.tool(
    name="parch_search_packages",
    title="Search pacman packages",
    description="Search sync and installed pacman databases with `pacman -Ss` and `pacman -Qs`.",
    annotations=READ_ONLY_LOCAL,
)
async def parch_search_packages(query: str, include_installed: bool = True) -> dict[str, Any]:
    return await search_packages(query, include_installed=include_installed)


@mcp.tool(
    name="parch_get_package_info",
    title="Get package information",
    description=(
        "Get structured package metadata. scope='auto' prefers the installed package, then "
        "the sync database; scope may be 'auto', 'local', or 'sync'."
    ),
    annotations=READ_ONLY_LOCAL,
)
async def parch_get_package_info(package: str, scope: str = "auto") -> dict[str, Any]:
    return await get_package_info(package, scope=scope)


@mcp.tool(
    name="parch_check_updates",
    title="Check pending updates",
    description=(
        "Run checkupdates (pacman-contrib) for a safe dry-run of pending upgrades without "
        "touching the sync databases."
    ),
    annotations=READ_ONLY_LOCAL,
)
async def parch_check_updates() -> dict[str, Any]:
    return await check_updates()


@mcp.tool(
    name="parch_manage_orphans",
    title="Manage orphan packages",
    description=(
        "List orphan packages, or remove them with `pacman -Rns` only when confirm=true. "
        "Without confirmation this returns a dry-run preview."
    ),
    annotations=DESTRUCTIVE_LOCAL,
)
async def parch_manage_orphans(confirm: bool = False) -> dict[str, Any]:
    return await manage_orphans(confirm=confirm)


@mcp.tool(
    name="parch_verify_package",
    title="Verify package integrity",
    description="Verify installed files against the pacman database with `pacman -Qkk`.",
    annotations=READ_ONLY_LOCAL,
)
async def parch_verify_package(package: str) -> dict[str, Any]:
    return await verify_integrity(package)


@mcp.tool(
    name="parch_query_file_ownership",
    title="Query file ownership",
    description=(
        "Query ownership with mode='file' (`pacman -Qo`), mode='package' (`pacman -Ql`), or "
        "mode='database' (`pacman -F`)."
    ),
    annotations=READ_ONLY_LOCAL,
)
async def parch_query_file_ownership(mode: str, target: str) -> dict[str, Any]:
    return await query_ownership(mode, target)


@mcp.tool(
    name="parch_search_aur",
    title="Search AUR",
    description=(
        "Search the AUR RPC v5 API. Results include an advisory trust score based on votes, "
        "popularity, maintenance status, and freshness."
    ),
    annotations=READ_ONLY_NETWORK,
)
async def parch_search_aur(query: str, limit: int = 10) -> dict[str, Any]:
    return await AURClient().search(query, limit=limit)


@mcp.tool(
    name="parch_audit_pkgbuild",
    title="Audit PKGBUILD",
    description=(
        "Statically audit a PKGBUILD for risky patterns (pipe-to-shell, eval, destructive "
        "commands, credential access, obfuscation). Supply raw `pkgbuild` text or an AUR "
        "`package` name to fetch metadata and PKGBUILD. The PKGBUILD is never executed."
    ),
    annotations=READ_ONLY_NETWORK,
)
async def parch_audit_pkgbuild(
    package: str | None = None, pkgbuild: str | None = None, include_content: bool = True
) -> dict[str, Any]:
    if pkgbuild is not None and pkgbuild.strip():
        report = analyze_pkgbuild(pkgbuild, package=package)
        if not include_content:
            report.pop("content", None)
        return report
    if package:
        report = await AURClient().audit(package, include_pkgbuild=True)
        pkgbuild_info = report.get("pkgbuild")
        if not include_content and isinstance(pkgbuild_info, dict):
            pkgbuild_info.pop("content", None)
        return report
    return {
        "ok": False,
        "error": "missing_input",
        "message": "Provide either `package` (AUR name) or raw `pkgbuild` content.",
    }


@mcp.tool(
    name="parch_diagnose_system",
    title="Diagnose system",
    description=(
        "Collect kernel, uptime, memory, disk, pacman lock, failed systemd units, and recent "
        "boot errors, with recommended next steps."
    ),
    annotations=READ_ONLY_LOCAL,
)
async def parch_diagnose_system(boot_error_lines: int = 25) -> dict[str, Any]:
    return await diagnose_system(boot_error_lines=boot_error_lines)


@mcp.tool(
    name="parch_query_history",
    title="Query pacman history",
    description=("Read recent /var/log/pacman.log entries. filter is one of: all, package, failures, sync."),
    annotations=READ_ONLY_LOCAL,
)
async def parch_query_history(filter: str = "all", limit: int = 100) -> dict[str, Any]:
    return query_log(mode=filter, limit=limit)


@mcp.tool(
    name="parch_analyze_pacman_conf",
    title="Analyze pacman configuration",
    description=(
        "Parse /etc/pacman.conf and /etc/makepkg.conf, detect Parch repositories, and report "
        "signature, mirror, ignore, and build-configuration warnings."
    ),
    annotations=READ_ONLY_LOCAL,
)
async def parch_analyze_pacman_conf() -> dict[str, Any]:
    distro = detect_distro()
    return build_config_report(is_parch=distro.is_parch)


@mcp.tool(
    name="parch_test_mirrors",
    title="Test Parch mirrors",
    description=(
        "Probe configured Parch/Arch mirrors concurrently and rank them by reachability and "
        "latency. Optional `urls` probes explicit server URLs instead."
    ),
    annotations=READ_ONLY_NETWORK,
)
async def parch_test_mirrors(timeout: float = 6.0, urls: list[str] | None = None) -> dict[str, Any]:
    return await test_mirrors(timeout=timeout, urls=urls)


# ---------------------------------------------------------------------------
# Resources
# ---------------------------------------------------------------------------


@mcp.resource(
    "parchwiki://{slug}",
    name="Parch Wiki page",
    description="Parch Wiki (or Arch Wiki fallback) page rendered as Markdown.",
    mime_type="text/markdown",
)
async def parchwiki_resource(slug: str) -> str:
    page = await WikiClient().get_page(slug)
    if not page.get("ok"):
        return f"# Wiki page unavailable: {slug}\n\n```json\n{_json(page)}\n```"
    return (
        f"# {page.get('title') or slug}\n\n"
        f"- Source: `{page.get('source')}`\n"
        f"- URL: {page.get('url')}\n\n"
        f"{page.get('content') or ''}"
    )


@mcp.resource(
    "parchforum://topic/{topic_id}",
    name="Parch forum topic",
    description="A Parch forum topic thread converted to Markdown.",
    mime_type="text/markdown",
)
async def parchforum_topic_resource(topic_id: str) -> str:
    topic = await ForumClient().get_topic(topic_id)
    if not topic.get("ok"):
        return f"# Forum topic unavailable: {topic_id}\n\n```json\n{_json(topic)}\n```"
    lines = [
        f"# {topic.get('title')}",
        "",
        f"- URL: {topic.get('url')}",
        f"- Category id: {topic.get('category_id')}",
        f"- Solved: {topic.get('solved')}",
        "",
    ]
    posts = cast("list[dict[str, Any]]", topic.get("posts") or [])
    for post in posts:
        lines.append(f"## Post #{post.get('post_number')} — {post.get('username')}")
        lines.append("")
        lines.append(str(post.get("content") or ""))
        lines.append("")
    return "\n".join(lines)


@mcp.resource(
    "parchrepo://{package}",
    name="Package metadata",
    description="Installed or repository package metadata as JSON.",
    mime_type="application/json",
)
async def parchrepo_resource(package: str) -> str:
    return _json(await get_package_info(package))


@mcp.resource(
    "aur://{package}/pkgbuild",
    name="AUR PKGBUILD",
    description="Raw AUR PKGBUILD text (never executed).",
    mime_type="text/plain",
)
async def aur_pkgbuild_resource(package: str) -> str:
    result = await AURClient().get_pkgbuild(package)
    if not result.get("ok"):
        return _json(
            {
                "ok": False,
                "package": package,
                "error": result.get("error"),
                "message": result.get("message"),
            }
        )
    return str(result.get("content") or "")


@mcp.resource(
    "pacman://installed",
    name="Installed packages",
    description="A bounded list of installed packages and the total count.",
    mime_type="application/json",
)
async def pacman_installed_resource() -> str:
    return _json(await list_installed(limit=1000))


@mcp.resource(
    "pacman://orphans",
    name="Orphan packages",
    description="Packages installed as dependencies but no longer required.",
    mime_type="application/json",
)
async def pacman_orphans_resource() -> str:
    return _json(await list_orphans())


@mcp.resource(
    "pacman://log/recent",
    name="Recent pacman history",
    description="The 50 newest pacman log entries.",
    mime_type="application/json",
)
async def pacman_log_resource() -> str:
    return _json(query_log(mode="all", limit=50))


@mcp.resource(
    "system://info",
    name="System information",
    description="Kernel, uptime, memory, disks, load average, and pacman lock status.",
    mime_type="application/json",
)
async def system_info_resource() -> str:
    return _json(collect_system_info())


@mcp.resource(
    "system://services/failed",
    name="Failed systemd units",
    description="Failed systemd units as JSON.",
    mime_type="application/json",
)
async def system_failed_resource() -> str:
    return _json(await get_failed_services())


@mcp.resource(
    "config://pacman",
    name="Pacman configuration",
    description="Parsed pacman.conf and makepkg.conf with analysis and warnings.",
    mime_type="application/json",
)
async def config_pacman_resource() -> str:
    distro = detect_distro()
    return _json(build_config_report(is_parch=distro.is_parch))


@mcp.resource(
    "news://arch",
    name="Arch Linux news",
    description="The five newest Arch Linux news entries as text bullets.",
    mime_type="text/plain",
)
async def news_arch_resource() -> str:
    result = await NewsClient().latest(limit=5)
    if not result.get("ok"):
        return _json({"ok": False, "error": result.get("error"), "message": result.get("message")})
    items = cast("list[dict[str, object]]", result.get("items") or [])
    return "# Arch Linux news\n\n" + "\n".join(summarize_items(items)) + "\n"


@mcp.resource(
    "mirrors://parch",
    name="Parch mirrors",
    description="Configured mirror URLs and counts, without network probing.",
    mime_type="application/json",
)
async def mirrors_parch_resource() -> str:
    return _json(mirror_summary())


# ---------------------------------------------------------------------------
# Prompts
# ---------------------------------------------------------------------------


@mcp.prompt(
    name="parch_troubleshoot",
    title="Troubleshoot a Parch Linux issue",
    description="Run diagnostics, inspect package history, and search Parch Wiki/forum.",
)
def parch_troubleshoot(symptom: str) -> str:
    return (
        "You are troubleshooting a Parch Linux system. Follow this evidence-first workflow:\n\n"
        f"Reported symptom: {symptom or '(not specified)'}\n\n"
        "1. Call `parch_diagnose_system` and summarize disk/memory warnings, failed units, "
        "boot errors, and whether the pacman database is locked.\n"
        "2. Call `parch_query_history` with filter='failures' and then filter='package' to see "
        "recent package changes that correlate with the symptom.\n"
        "3. Search for the exact error text with `parch_search_wiki` and `parch_search_forum`.\n"
        "4. If relevant, call `parch_verify_package` or `parch_query_file_ownership`.\n"
        "5. Present a ranked list of likely causes with the commands/output that support each "
        "one, then propose safe next steps. Do not run mutating actions without user approval."
    )


@mcp.prompt(
    name="parch_safe_upgrade",
    title="Plan a safe Parch upgrade",
    description="Check free space, mirrors, forum notices, and pending updates before upgrading.",
)
def parch_safe_upgrade() -> str:
    return (
        "Prepare a safe Parch Linux upgrade. Do not execute the upgrade.\n\n"
        "1. Call `parch_get_news` and read the recent Arch news entries for upgrade-breaking "
        "manual interventions that affect the pending packages.\n"
        "2. Call `parch_diagnose_system` and stop if disk free space is under 10% or 2 GiB, "
        "or if the pacman database is locked.\n"
        "3. Call `parch_test_mirrors` and report the fastest reachable mirrors plus failures.\n"
        "4. Call `parch_search_forum` for recent upgrade issues and `parch_check_updates` for "
        "the pending package list.\n"
        "5. Call `parch_analyze_pacman_conf` and flag IgnorePkg pins or signature problems.\n"
        "6. Produce a checklist for running a full system upgrade (`pacman -Syu`), including "
        "backup and recovery advice. Wait for explicit user approval before any mutation."
    )


@mcp.prompt(
    name="parch_aur_audit",
    title="Audit an AUR package",
    description="Fetch AUR metadata and PKGBUILD, then review the static risk report.",
)
def parch_aur_audit(package: str) -> str:
    return (
        f"Audit the AUR package `{package or '<package>'}` before installation.\n\n"
        "1. Call `parch_search_aur` to find the exact package and note its trust score, "
        "maintainer, votes, and out-of-date status.\n"
        f"2. Call `parch_audit_pkgbuild` with package='{package or '<package>'}' to fetch "
        "metadata and the PKGBUILD and to run the static scanner.\n"
        "3. Read the full PKGBUILD text, not just the findings. Explain every critical/high "
        "finding and identify which sources or patches it touches.\n"
        "4. Check whether an official repository package already provides the same software "
        "with `parch_search_packages`.\n"
        "5. Conclude with a clear recommendation: do not build, build only after changes, or "
        "proceed with review. Never claim the package is definitely safe."
    )
