# SPDX-License-Identifier: AGPL-3.0-or-later

"""Read-only pacman operations and a guarded orphan-removal action.

Every function that invokes pacman checks the host distribution first.  Write
operations are dry-run by default and require an explicit ``confirm=True``.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import cast

from .config import PacmanConfig, load_pacman_conf
from .exec import CommandResult, command_exists, host_guard, run_command, run_privileged

PACMAN_LOCK = Path("/var/lib/pacman/db.lck")

# Core packages whose accidental removal can leave the host unbootable.
PROTECTED_BASE_PACKAGES = frozenset(
    {
        "base",
        "base-devel",
        "filesystem",
        "glibc",
        "bash",
        "coreutils",
        "systemd",
        "systemd-libs",
        "systemd-sysvcompat",
        "pacman",
        "pacman-mirrorlist",
        "archlinux-keyring",
        "parch-keyring",
        "grub",
        "grub-bios",
        "mkinitcpio",
        "dracut",
        "refind",
        "efibootmgr",
    }
)

# Parch/Arch kernel packages smaller than this vocabulary list.
_KERNEL_PREFIXES = ("linux",)

_SEARCH_LINE_RE = re.compile(
    r"^(?:(?P<repo>[^\s/]+)/)?(?P<name>[^\s/]+)\s+(?P<version>\S+)(?P<flags>(?:\s+\[[^\]]*\])*)\s*$"
)
_UPDATE_RE = re.compile(r"^(?P<name>\S+)\s+(?P<old>\S+)\s+->\s+(?P<new>\S+)\s*$")
_QKK_SUMMARY_RE = re.compile(
    r"(?P<package>\S+):\s+(?P<total>\d+)\s+total files?,\s+(?P<missing>\d+)\s+missing files?"
)

_INFO_LIST_KEYS = frozenset(
    {
        "depends_on",
        "optional_deps",
        "required_by",
        "optional_for",
        "conflicts_with",
        "replaces",
        "provides",
        "groups",
        "licenses",
        "backup_files",
        "checkdepends",
        "makedepends",
    }
)


def _guard(tool: str) -> dict[str, object] | None:
    return host_guard(tool)


def parse_search_output(text: str, *, local: bool = False) -> list[dict[str, object]]:
    """Parse ``pacman -Ss`` / ``pacman -Qs`` output into records."""

    packages: list[dict[str, object]] = []
    descriptions: list[list[str]] = []
    for raw_line in text.splitlines():
        if not raw_line.strip():
            continue
        if raw_line[:1].isspace():
            if descriptions:
                descriptions[-1].append(raw_line.strip())
            continue
        match = _SEARCH_LINE_RE.match(raw_line.strip())
        if not match:
            continue
        flags = match.group("flags") or ""
        installed = "installed" in flags
        packages.append(
            {
                "name": match.group("name"),
                "repo": None if local else match.group("repo"),
                "version": match.group("version"),
                "installed": installed,
                "description": "",
            }
        )
        descriptions.append([])

    for package, description in zip(packages, descriptions, strict=False):
        package["description"] = " ".join(part for part in description if part)
    return packages


def _merge_installed(
    sync: list[dict[str, object]], local: list[dict[str, object]]
) -> list[dict[str, object]]:
    installed = {str(item["name"]) for item in local}
    for item in sync:
        item["installed"] = bool(item["installed"]) or str(item["name"]) in installed
    return sync


async def search_packages(query: str, *, include_installed: bool = True) -> dict[str, object]:
    """Search both sync and local databases for *query*."""

    error = _guard("parch_search_packages")
    if error:
        return error
    if not query.strip():
        return {"ok": False, "error": "empty_query", "message": "A search query is required."}

    sync_result = await run_command(["pacman", "-Ss", query])
    sync_packages = parse_search_output(sync_result.stdout) if sync_result.ok else []
    if not sync_result.ok and sync_result.returncode != 1:
        return {
            "ok": False,
            "error": "pacman_failed",
            "message": (sync_result.error or sync_result.stderr or "pacman -Ss failed").strip(),
            "returncode": sync_result.returncode,
        }

    local_packages: list[dict[str, object]] = []
    if include_installed:
        local_result = await run_command(["pacman", "-Qs", query])
        if local_result.ok:
            local_packages = parse_search_output(local_result.stdout, local=True)

    merged = _merge_installed(sync_packages, local_packages)
    known = {str(item["name"]) for item in merged}
    for item in local_packages:
        if str(item["name"]) not in known:
            merged.append(item)
            known.add(str(item["name"]))

    summary = f"{len(merged)} matching package(s) for {query!r}" + (
        f" ({len(local_packages)} installed)." if local_packages else "."
    )
    return {
        "ok": True,
        "query": query,
        "count": len(merged),
        "packages": merged,
        "installed_matches": len(local_packages),
        "summary": summary,
        "sync_database_available": True,
    }


def parse_info_output(text: str) -> dict[str, str]:
    """Parse key/value output from ``pacman -Qi`` / ``pacman -Si``."""

    fields: dict[str, str] = {}
    current_key: str | None = None
    for raw_line in text.splitlines():
        if raw_line[:1].isspace() and current_key is not None:
            continuation = raw_line.strip()
            if continuation:
                fields[current_key] = f"{fields[current_key]} {continuation}".strip()
            continue
        if ":" not in raw_line:
            current_key = None
            continue
        key, _, value = raw_line.partition(":")
        key = key.strip()
        if not key:
            current_key = None
            continue
        current_key = key
        fields[key] = value.strip()

    return {key: value for key, value in fields.items() if value and value != "None"}


def _snake(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


def normalize_info(fields: dict[str, str], *, scope: str) -> dict[str, object]:
    """Turn pacman's human-readable fields into API-friendly values."""

    normalized: dict[str, object] = {"scope": scope, "fields": fields}
    for key, value in fields.items():
        snake = _snake(key)
        if snake in _INFO_LIST_KEYS:
            normalized[snake] = value.split()
        elif snake in {
            "name",
            "version",
            "description",
            "architecture",
            "url",
            "repository",
            "packager",
            "reason",
            "validation",
            "installed_size",
            "download_size",
            "build_date",
            "install_date",
            "signature",
            "md5_sum",
            "sha_256_sum",
        }:
            normalized[snake] = value
        else:
            normalized[snake] = value
    normalized.setdefault("name", fields.get("Name", ""))
    normalized.setdefault("version", fields.get("Version", ""))
    normalized.setdefault("description", fields.get("Description", ""))
    normalized["repository"] = fields.get("Repository")
    return normalized


async def _query_info(pkg: str, flag: str) -> CommandResult:
    return await run_command(["pacman", flag, pkg])


async def get_package_info(pkg: str, *, scope: str = "auto") -> dict[str, object]:
    """Return installed or sync package metadata.

    ``scope`` is one of ``auto``, ``local`` (``-Qi``) or ``sync`` (``-Si``).
    """

    error = _guard("parch_get_package_info")
    if error:
        return error
    pkg = pkg.strip()
    if not pkg:
        return {"ok": False, "error": "empty_package", "message": "A package name is required."}
    if scope not in {"auto", "local", "sync"}:
        return {"ok": False, "error": "invalid_scope", "message": "scope must be auto, local, or sync."}

    if scope in {"auto", "local"}:
        local = await _query_info(pkg, "-Qi")
        if local.ok:
            info = normalize_info(parse_info_output(local.stdout), scope="local")
            info["installed"] = True
            return {"ok": True, "package": pkg, "info": info}
        if scope == "local":
            return {
                "ok": False,
                "error": "not_installed",
                "package": pkg,
                "message": local.stderr.strip() or f"{pkg} is not installed.",
            }

    sync = await _query_info(pkg, "-Si")
    if sync.ok:
        info = normalize_info(parse_info_output(sync.stdout), scope="sync")
        info["installed"] = False
        return {"ok": True, "package": pkg, "info": info}
    return {
        "ok": False,
        "error": "not_found",
        "package": pkg,
        "message": sync.stderr.strip() or f"{pkg} was not found in the sync databases.",
    }


def parse_checkupdates_output(text: str) -> list[dict[str, str]]:
    updates = []
    for line in text.splitlines():
        match = _UPDATE_RE.match(line.strip())
        if match:
            updates.append(
                {"name": match.group("name"), "current": match.group("old"), "new": match.group("new")}
            )
    return updates


async def check_updates() -> dict[str, object]:
    """Check pending upgrades using ``checkupdates`` when available."""

    error = _guard("parch_check_updates")
    if error:
        return error
    if not command_exists("checkupdates"):
        return {
            "ok": False,
            "error": "checkupdates_unavailable",
            "available": False,
            "message": (
                "checkupdates (pacman-contrib) is not installed. Avoid `pacman -Sy` alone; "
                "install pacman-contrib and run checkupdates for a safe dry-run of upgrades."
            ),
            "updates": [],
        }

    result = await run_command(["checkupdates"], timeout=60.0)
    if result.returncode == 2 and not result.stdout.strip():
        return {
            "ok": True,
            "available": True,
            "updates": [],
            "count": 0,
            "summary": "System is up to date.",
            "message": "System is up to date.",
        }
    if not result.ok:
        return {
            "ok": False,
            "error": "checkupdates_failed",
            "available": True,
            "message": (result.error or result.stderr or "checkupdates failed").strip(),
            "updates": [],
        }
    updates = parse_checkupdates_output(result.stdout)
    summary = f"{len(updates)} pending update(s)." if updates else "System is up to date."
    return {
        "ok": True,
        "available": True,
        "count": len(updates),
        "updates": updates,
        "summary": summary,
    }


async def list_orphans() -> dict[str, object]:
    """Return packages installed as dependencies but no longer required."""

    error = _guard("parch_manage_orphans")
    if error:
        return error
    result = await run_command(["pacman", "-Qdtq"])
    if result.returncode == 1 and not result.stdout.strip():
        return {"ok": True, "count": 0, "orphans": []}
    if not result.ok:
        return {
            "ok": False,
            "error": "pacman_failed",
            "message": (result.error or result.stderr or "pacman -Qdtq failed").strip(),
        }
    names = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    return {"ok": True, "count": len(names), "orphans": names}


def _is_protected_base(name: str) -> bool:
    lowered = name.lower()
    if lowered in PROTECTED_BASE_PACKAGES:
        return True
    kernel_re = r"^linux(?:-(?:lts|zen|hardened|rt(?:-lts)?|parch\d*))?$"
    return re.match(kernel_re, lowered) is not None


def _protected_reason(name: str, pinned: set[str]) -> str:
    if name.lower() in pinned:
        return "held via pacman.conf (IgnorePkg/HoldPkg)"
    return "protected base or kernel package; removal must be deliberate, not automatic"


async def _orphan_details(orphans: list[str]) -> dict[str, dict[str, object]]:
    """Look up install reason and reverse dependencies for each orphan package."""

    if not orphans:
        return {}
    result = await run_command(["pacman", "-Qi", *orphans], timeout=30.0)
    details: dict[str, dict[str, object]] = {}
    for block in result.stdout.split("\n\n"):
        if not block.strip():
            continue
        fields = parse_info_output(block)
        name = fields.get("Name") or ""
        if not name:
            continue
        details[name] = {
            "name": name,
            "install_reason": fields.get("Install Reason") or "unknown",
            "required_by": fields.get("Depended On By") or "None",
        }
    return details


async def manage_orphans(*, confirm: bool = False) -> dict[str, object]:
    """Preview orphan removal; actually remove only with explicit confirmation.

    Orphans that are held via ``IgnorePkg``/``HoldPkg`` or belong to the
    protected base/kernel set are always excluded from removal.
    """

    error = _guard("parch_manage_orphans")
    if error:
        return error
    listing = await list_orphans()
    if not listing.get("ok"):
        return listing
    orphans = list(cast("list[str]", listing.get("orphans") or []))
    if not orphans:
        return {
            "ok": True,
            "dry_run": not confirm,
            "count": 0,
            "orphans": [],
            "details": [],
            "protected": [],
            "command": [],
            "message": "There are no orphan packages to remove.",
        }

    try:
        config: PacmanConfig = load_pacman_conf()
    except Exception:  # config must never block orphan preview; fall back to empty config
        config = PacmanConfig()
    pinned = set(config.ignored_packages) | set(config.held_packages)
    pinned_lower = {name.lower() for name in pinned}
    protected = sorted(
        (name for name in orphans if name.lower() in pinned_lower or _is_protected_base(name)),
        key=str.casefold,
    )
    protected_names = set(protected)
    removable = [name for name in orphans if name not in protected_names]
    details = await _orphan_details(orphans)

    protected_report = [{"name": name, "reason": _protected_reason(name, pinned_lower)} for name in protected]
    preview: dict[str, object] = {
        "ok": True,
        "dry_run": not confirm,
        "count": len(removable),
        "orphans": removable,
        "details": [details.get(name, {"name": name}) for name in removable],
        "protected": protected_report,
        "command": ["sudo", "pacman", "-Rns", "--noconfirm", *removable] if removable else [],
    }
    if protected:
        preview["protected_count"] = len(protected)
    if not confirm:
        preview["message"] = (
            f"Would remove {len(removable)} orphan package(s)."
            + (f" {len(protected)} protected orphan(s) are excluded." if protected else "")
            + " Re-run with confirm=true to proceed."
        )
        preview["destructive"] = True
        return preview

    if not removable:
        preview["message"] = (
            "All orphans are protected; nothing was removed. Remove them manually if you are sure."
        )
        preview["dry_run"] = False
        return preview

    removal = await run_privileged(
        ["pacman", "-Rns", "--noconfirm", *[str(name) for name in removable]],
        timeout=120.0,
    )
    message = "Orphan removal completed." if removal.ok else "Orphan removal failed."
    if protected:
        message += f" {len(protected)} protected orphan(s) were excluded."
    return {
        "ok": removal.ok,
        "dry_run": False,
        "count": len(removable),
        "orphans": removable,
        "details": [details.get(name, {"name": name}) for name in removable],
        "protected": protected_report,
        "returncode": removal.returncode,
        "stdout": removal.stdout,
        "stderr": removal.stderr,
        "error": removal.error,
        "message": message,
    }


def parse_qkk_output(package: str, text: str, returncode: int) -> dict[str, object]:
    total: int | None = None
    missing: int | None = None
    warnings: list[str] = []
    errors: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        summary = _QKK_SUMMARY_RE.search(stripped)
        if summary:
            total = int(summary.group("total"))
            missing = int(summary.group("missing"))
            continue
        if stripped.startswith("warning:"):
            warnings.append(stripped)
        elif stripped.startswith("error:"):
            errors.append(stripped)

    intact = returncode == 0 and not warnings and not errors and not missing
    return {
        "ok": True,
        "package": package,
        "intact": intact,
        "total_files": total,
        "missing_files": missing,
        "warnings": warnings,
        "errors": errors,
        "returncode": returncode,
        "message": "Package files match the database." if intact else "Package file discrepancies detected.",
    }


async def verify_integrity(pkg: str) -> dict[str, object]:
    """Verify installed files with ``pacman -Qkk``."""

    error = _guard("parch_verify_package")
    if error:
        return error
    pkg = pkg.strip()
    if not pkg:
        return {"ok": False, "error": "empty_package", "message": "A package name is required."}
    result = await run_command(["pacman", "-Qkk", pkg], timeout=60.0)
    if result.returncode == 1 and not result.stdout.strip() and "not installed" in result.stderr.lower():
        return {"ok": False, "error": "not_installed", "package": pkg, "message": result.stderr.strip()}
    if result.error and not result.stdout:
        return {"ok": False, "error": "command_failed", "package": pkg, "message": result.error}
    return parse_qkk_output(pkg, result.stdout or result.stderr, result.returncode)


async def query_ownership(mode: str, target: str) -> dict[str, object]:
    """Query package/file ownership.

    ``mode`` is ``file`` (``pacman -Qo``), ``package`` (``pacman -Ql``) or
    ``database`` (``pacman -F``).
    """

    error = _guard("parch_query_file_ownership")
    if error:
        return error
    target = target.strip()
    if not target:
        return {"ok": False, "error": "empty_target", "message": "A file or package is required."}

    mode = mode.lower()
    if mode == "file":
        result = await run_command(["pacman", "-Qo", "--", target])
        if result.ok:
            return {"ok": True, "mode": mode, "target": target, "owners": result.stdout.strip().splitlines()}
        return {
            "ok": False,
            "error": "not_owned",
            "mode": mode,
            "target": target,
            "message": result.stderr.strip() or f"No package owns {target}.",
        }
    if mode == "package":
        result = await run_command(["pacman", "-Ql", target], timeout=60.0)
        if result.ok:
            files = []
            for line in result.stdout.splitlines():
                parts = line.split(None, 1)
                if len(parts) == 2:
                    files.append({"package": parts[0], "path": parts[1], "directory": parts[1].endswith("/")})
            return {"ok": True, "mode": mode, "target": target, "count": len(files), "files": files}
        return {
            "ok": False,
            "error": "package_not_installed",
            "mode": mode,
            "target": target,
            "message": result.stderr.strip() or f"{target} is not installed.",
        }
    if mode == "database":
        result = await run_command(["pacman", "-F", target], timeout=60.0)
        if result.ok:
            matches = []
            current: dict[str, object] | None = None
            for line in result.stdout.splitlines():
                if not line.strip():
                    continue
                if not line[:1].isspace():
                    parts = line.split()
                    if len(parts) >= 2:
                        current = {"package": parts[0], "version": parts[1], "paths": []}
                        matches.append(current)
                elif current is not None:
                    paths = current["paths"]
                    if isinstance(paths, list):
                        paths.append(line.strip())
            return {"ok": True, "mode": mode, "target": target, "count": len(matches), "matches": matches}
        return {
            "ok": False,
            "error": "not_found",
            "mode": mode,
            "target": target,
            "message": result.stderr.strip() or f"No repository package contains {target}.",
        }
    return {
        "ok": False,
        "error": "invalid_mode",
        "message": "mode must be one of: file, package, database.",
    }


async def list_installed(*, limit: int = 500, query: str | None = None) -> dict[str, object]:
    """List installed package names, optionally filtered by substring."""

    error = _guard("pacman://installed")
    if error:
        return error
    result = await run_command(["pacman", "-Qq"], timeout=60.0)
    if not result.ok:
        return {"ok": False, "error": "pacman_failed", "message": (result.error or result.stderr).strip()}
    names = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    total = len(names)
    if query:
        needle = query.lower()
        names = [name for name in names if needle in name.lower()]
    limited = names[: max(1, limit)]
    return {
        "ok": True,
        "total_installed": total,
        "matched": len(names),
        "returned": len(limited),
        "truncated": len(names) > len(limited),
        "packages": limited,
    }


def pacman_lock_status() -> dict[str, object]:
    """Report whether the pacman database lock file exists."""

    exists = PACMAN_LOCK.exists()
    return {
        "locked": exists,
        "path": str(PACMAN_LOCK),
        "message": (
            "The pacman database is locked by another process."
            if exists
            else "No pacman database lock is present."
        ),
    }
