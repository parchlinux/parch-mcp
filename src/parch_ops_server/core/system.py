# SPDX-License-Identifier: AGPL-3.0-or-later

"""System diagnostics: memory, uptime, disks, systemd and journal errors."""

from __future__ import annotations

import json
import platform
import re
import shutil
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from .exec import command_exists, host_guard, run_command
from .limits import clamp
from .pacman import pacman_lock_status

PROC_MEMINFO = Path("/proc/meminfo")
PROC_UPTIME = Path("/proc/uptime")
PROC_LOADAVG = Path("/proc/loadavg")

DEFAULT_DISK_PATHS = ("/", "/boot")
TWO_GIB = 2 * 1024**3


def _read_text(path: str | Path) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def parse_meminfo(text: str) -> dict[str, int]:
    """Parse ``/proc/meminfo`` values into bytes."""

    values: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, rest = line.partition(":")
        parts = rest.split()
        if not parts:
            continue
        try:
            value = int(parts[0])
        except ValueError:
            continue
        values[key.strip()] = value * 1024 if len(parts) > 1 and parts[1].lower() == "kb" else value
    return values


def parse_uptime(text: str) -> float:
    parts = text.split()
    try:
        return float(parts[0])
    except (IndexError, ValueError):
        return 0.0


def human_bytes(value: float) -> str:
    value = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(value) < 1024.0 or unit == "TiB":
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} TiB"


def _disk_info(path: str | Path, *, min_free_bytes: int = TWO_GIB) -> dict[str, object]:
    try:
        usage = shutil.disk_usage(str(path))
    except OSError as exc:
        return {"path": str(path), "ok": False, "error": str(exc)}
    total = usage.total
    free = usage.free
    percent_free = (free / total * 100.0) if total else 0.0
    warnings = []
    if percent_free < 10.0:
        warnings.append(f"{path} has less than 10% free space ({percent_free:.1f}%).")
    if free < min_free_bytes:
        warnings.append(f"{path} has less than {human_bytes(min_free_bytes)} free.")
    return {
        "path": str(path),
        "ok": True,
        "total_bytes": total,
        "used_bytes": usage.used,
        "free_bytes": free,
        "percent_used": round((usage.used / total * 100.0) if total else 0.0, 1),
        "percent_free": round(percent_free, 1),
        "total_human": human_bytes(total),
        "used_human": human_bytes(usage.used),
        "free_human": human_bytes(free),
        "warnings": warnings,
    }


def _is_mounted(path: str) -> bool:
    try:
        return Path(path).exists()
    except OSError:
        return False


def collect_system_info(
    *,
    meminfo_path: str | Path = PROC_MEMINFO,
    uptime_path: str | Path = PROC_UPTIME,
    loadavg_path: str | Path = PROC_LOADAVG,
    disk_paths: Iterable[str] = DEFAULT_DISK_PATHS,
) -> dict[str, object]:
    """Collect host information using only local, read-only sources."""

    uname = platform.uname()
    meminfo = parse_meminfo(_read_text(meminfo_path))
    uptime = parse_uptime(_read_text(uptime_path))
    load_values = _read_text(loadavg_path).split()
    load_average = None
    if len(load_values) >= 3:
        try:
            load_average = [float(value) for value in load_values[:3]]
        except ValueError:
            load_average = None

    total = meminfo.get("MemTotal", 0)
    available = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
    used = max(total - available, 0)
    swap_total = meminfo.get("SwapTotal", 0)
    swap_free = meminfo.get("SwapFree", 0)
    swap_used = max(swap_total - swap_free, 0)

    disks = []
    for path in disk_paths:
        if _is_mounted(path):
            disks.append(_disk_info(path))

    warnings: list[str] = []
    for disk in disks:
        disk_warnings = disk.get("warnings")
        if isinstance(disk_warnings, list):
            warnings.extend(str(warning) for warning in disk_warnings)
    if total and (available / total) < 0.10:
        warnings.append("Available memory is below 10%.")

    return {
        "hostname": uname.node,
        "kernel": uname.release,
        "kernel_version": uname.version,
        "architecture": uname.machine,
        "platform": uname.system,
        "uptime_seconds": round(uptime, 1),
        "uptime_human": _human_duration(uptime),
        "load_average": load_average,
        "memory": {
            "total_bytes": total,
            "available_bytes": available,
            "used_bytes": used,
            "percent_used": round((used / total * 100.0) if total else 0.0, 1),
            "total_human": human_bytes(total),
            "available_human": human_bytes(available),
            "used_human": human_bytes(used),
            "swap_total_bytes": swap_total,
            "swap_used_bytes": swap_used,
            "swap_total_human": human_bytes(swap_total),
            "swap_used_human": human_bytes(swap_used),
        },
        "disks": disks,
        "pacman_lock": pacman_lock_status(),
        "warnings": warnings,
    }


def _human_duration(seconds: float) -> str:
    seconds = int(max(seconds, 0))
    days, remainder = divmod(seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, secs = divmod(remainder, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if secs or not parts:
        parts.append(f"{secs}s")
    return " ".join(parts)


def parse_failed_units_json(text: str) -> list[dict[str, object]]:
    """Parse ``systemctl --failed --output=json`` output."""

    text = text.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return parse_failed_units_plain(text)
    if isinstance(data, dict):
        data = [data]
    units = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            units.append(
                {
                    "unit": item.get("unit") or item.get("UNIT") or "",
                    "load": item.get("load") or item.get("LOAD") or "",
                    "active": item.get("active") or item.get("ACTIVE") or "",
                    "sub": item.get("sub") or item.get("SUB") or "",
                    "description": item.get("description") or item.get("DESCRIPTION") or "",
                }
            )
    return units


def parse_failed_units_plain(text: str) -> list[dict[str, object]]:
    units: list[dict[str, object]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("UNIT", "0 loaded")):
            continue
        parts = line.split(None, 4)
        unit_suffixes = (
            ".service",
            ".socket",
            ".mount",
            ".timer",
            ".target",
            ".path",
            ".slice",
            ".scope",
            ".device",
            ".swap",
            ".automount",
        )
        if len(parts) >= 2 and parts[0].endswith(unit_suffixes):
            units.append(
                {
                    "unit": parts[0],
                    "load": parts[1] if len(parts) > 1 else "",
                    "active": parts[2] if len(parts) > 2 else "",
                    "sub": parts[3] if len(parts) > 3 else "",
                    "description": parts[4] if len(parts) > 4 else "",
                }
            )
    return units


async def get_failed_services() -> dict[str, object]:
    """Return failed systemd units as structured records."""

    result = await run_command(
        ["systemctl", "--failed", "--no-pager", "--output=json", "--no-legend"],
        timeout=15.0,
    )
    if result.ok or result.stdout.strip():
        units = parse_failed_units_json(result.stdout)
        if result.ok:
            return {"ok": True, "count": len(units), "units": units}
    # Older systemd releases reject --output=json; retry with plain output.
    fallback = await run_command(["systemctl", "--failed", "--no-pager", "--no-legend"], timeout=15.0)
    if fallback.ok:
        units = parse_failed_units_plain(fallback.stdout)
        return {"ok": True, "count": len(units), "units": units, "format": "plain"}
    return {
        "ok": False,
        "error": "systemctl_failed",
        "message": (fallback.error or fallback.stderr or "systemctl --failed failed").strip(),
        "units": [],
    }


def _decode_journal_timestamp(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, (str, int, float)):
        return str(value)
    try:
        micros = int(value)
    except (TypeError, ValueError):
        return str(value)
    try:
        return datetime.fromtimestamp(micros / 1_000_000, tz=UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def parse_journal_json(text: str) -> list[dict[str, object]]:
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        message = item.get("MESSAGE", "")
        if isinstance(message, list):
            try:
                message = bytes(message).decode("utf-8", errors="replace")
            except (TypeError, ValueError):
                message = str(message)
        entries.append(
            {
                "timestamp": _decode_journal_timestamp(item.get("__REALTIME_TIMESTAMP")),
                "priority": str(item.get("PRIORITY", "")),
                "unit": item.get("_SYSTEMD_UNIT") or item.get("UNIT") or "",
                "identifier": item.get("SYSLOG_IDENTIFIER") or item.get("_COMM") or "",
                "message": str(message),
            }
        )
    return entries


async def get_boot_errors(lines: int = 50) -> dict[str, object]:
    """Return recent error-priority journal entries from this boot."""

    lines = clamp(lines, 50, high=500)
    result = await run_command(
        ["journalctl", "-b", "-p", "err", "-n", str(lines), "--output=json", "--no-pager"],
        timeout=20.0,
    )
    if not result.ok:
        return {
            "ok": False,
            "error": "journalctl_failed",
            "message": (result.error or result.stderr or "journalctl failed").strip(),
            "entries": [],
        }
    entries = parse_journal_json(result.stdout)
    return {"ok": True, "count": len(entries), "entries": entries, "lines_requested": lines}


async def diagnose_system(*, boot_error_lines: int = 25) -> dict[str, object]:
    """Combine host information, failed units, boot errors, and warnings."""

    error = host_guard("parch_diagnose_system")
    if error:
        return error

    info = collect_system_info()
    failed = await get_failed_services()
    errors = await get_boot_errors(boot_error_lines)

    raw_warnings = info.get("warnings")
    warnings = [str(item) for item in raw_warnings] if isinstance(raw_warnings, list) else []
    raw_lock = info.get("pacman_lock")
    lock_locked = isinstance(raw_lock, dict) and bool(raw_lock.get("locked"))
    if lock_locked:
        warnings.append("The pacman database is locked; another package operation may be running.")
    if failed.get("ok") and failed.get("count"):
        warnings.append(f"{failed['count']} systemd unit(s) have failed.")
    if errors.get("ok") and errors.get("count"):
        warnings.append(f"{errors['count']} error-level journal entries were found in this boot.")

    status = "ok"
    if warnings:
        status = "warning"
    if failed.get("ok") and failed.get("count"):
        status = "degraded"

    return {
        "ok": True,
        "status": status,
        "system": info,
        "failed_services": failed,
        "boot_errors": errors,
        "warnings": warnings,
        "recommended_next_steps": _next_steps(failed, errors, info),
    }


def _next_steps(
    failed: dict[str, object],
    errors: dict[str, object],
    info: dict[str, object],
) -> list[str]:
    steps = []
    if failed.get("count"):
        steps.append("Inspect failed units with: systemctl status <unit> and journalctl -u <unit> -b")
    if errors.get("count"):
        steps.append("Review the error-level journal entries for the failing component.")
    raw_lock = info.get("pacman_lock")
    if isinstance(raw_lock, dict) and raw_lock.get("locked"):
        steps.append("Do not start another pacman operation until the database lock is released.")
    raw_warnings = info.get("warnings")
    if isinstance(raw_warnings, list):
        for warning in raw_warnings:
            steps.append(f"Address disk/memory warning: {warning}")
    if not steps:
        steps.append("No immediate action required based on the collected diagnostics.")
    return steps


_UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9@._\-\\\\]+$")

_SERVICE_PROPERTIES = (
    "Id",
    "Description",
    "LoadState",
    "ActiveState",
    "SubState",
    "UnitFileState",
    "FragmentPath",
    "MainPID",
    "ExecMainStartTimestamp",
    "ExecMainStatus",
    "NRestarts",
    "After",
)


def validate_unit_name(unit: str) -> str | None:
    """Return the cleaned unit name, or ``None`` when it looks unsafe."""

    value = unit.strip()
    if not value or not _UNIT_NAME_RE.match(value) or value.startswith((".", "-")):
        return None
    return value


async def get_service_info(unit: str) -> dict[str, object]:
    """Return read-only systemd state for *unit* via ``systemctl show``."""

    error = host_guard("parch_get_service")
    if error:
        return error
    name = validate_unit_name(unit)
    if name is None:
        return {"ok": False, "error": "invalid_unit", "message": "Provide a valid systemd unit name."}
    result = await run_command(
        ["systemctl", "show", name, "--no-pager", f"--property={','.join(_SERVICE_PROPERTIES)}"],
        timeout=15.0,
    )
    if not result.ok:
        return {
            "ok": False,
            "error": "systemctl_failed",
            "unit": name,
            "message": (result.error or result.stderr or "systemctl show failed").strip(),
        }
    fields: dict[str, object] = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.partition("=")
        if not separator or not key.strip():
            continue
        fields[key.strip()] = value.strip()

    def _as_int(value: object, default: int = 0) -> int:
        try:
            return int(str(value))
        except (TypeError, ValueError):
            return default

    active = fields.get("ActiveState")
    main_pid_raw = fields.get("MainPID")
    main_pid = (
        _as_int(main_pid_raw) if isinstance(main_pid_raw, str) and main_pid_raw.isdigit() else main_pid_raw
    )
    return {
        "ok": True,
        "unit": name,
        "description": fields.get("Description") or "",
        "load_state": fields.get("LoadState") or "",
        "active_state": active or "",
        "sub_state": fields.get("SubState") or "",
        "enabled": fields.get("UnitFileState") or "",
        "main_pid": main_pid if isinstance(main_pid, int) else (main_pid or ""),
        "spawned_at": fields.get("ExecMainStartTimestamp") or "",
        "restart_count": _as_int(fields.get("NRestarts")),
        "unit_file": fields.get("FragmentPath") or "",
        "running": active == "active",
        "fields": fields,
    }


async def get_service_logs(unit: str, *, lines: int = 50) -> dict[str, object]:
    """Return recent ``journalctl`` entries for *unit*; strictly read-only."""

    error = host_guard("parch_get_service_logs")
    if error:
        return error
    name = validate_unit_name(unit)
    if name is None:
        return {"ok": False, "error": "invalid_unit", "message": "Provide a valid systemd unit name."}
    lines = clamp(lines, 50, high=500)
    result = await run_command(
        ["journalctl", "-u", name, f"-n{lines}", "--no-pager", "--no-hostname", "-o", "short-iso"],
        timeout=20.0,
    )
    if result.returncode not in {0, 1}:
        return {
            "ok": False,
            "error": "journalctl_failed",
            "unit": name,
            "message": (result.error or result.stderr or "journalctl failed").strip(),
        }
    entries = [line for line in result.stdout.splitlines() if line.strip()]
    if not entries and "-- No entries --" not in result.stdout:
        return {
            "ok": True,
            "unit": name,
            "count": 0,
            "logs": [],
            "message": f"No journal entries found for {name!r} in current boot.",
        }
    return {
        "ok": True,
        "unit": name,
        "count": len(entries),
        "logs": entries,
        "note": "journalctl output is read-only; nothing can be modified via this tool.",
    }


FLATPAK_COLUMNS = "application,ref,name,version,origin,installation"


async def get_flatpak_updates() -> dict[str, object]:
    """List installed Flatpak apps and pending updates; never installs anything."""

    if not command_exists("flatpak"):
        return {
            "ok": False,
            "error": "flatpak_unavailable",
            "message": "flatpak is not installed; install it with `pacman -S flatpak`.",
        }
    installed = await run_command(["flatpak", "list", "--app", f"--columns={FLATPAK_COLUMNS}"], timeout=20.0)
    if not installed.ok:
        return {
            "ok": False,
            "error": "flatpak_failed",
            "message": (installed.error or installed.stderr or "flatpak list failed").strip(),
        }

    def _rows(text: str) -> list[dict[str, str]]:
        rows: list[dict[str, str]] = []
        for line in text.splitlines():
            parts = [part.strip() for part in line.split("\t")]
            if not parts[0]:
                continue
            if parts[0].lower() in {"application", "application id", "id", "ref", "name"}:
                continue  # column header row
            rows.append(
                {
                    "application": parts[0],
                    "ref": parts[0],
                    "name": parts[1] if len(parts) > 1 else "",
                    "version": parts[2] if len(parts) > 2 else "",
                    "origin": parts[3] if len(parts) > 3 else "",
                    "installation": parts[4] if len(parts) > 4 else "system",
                }
            )
        return rows

    apps = _rows(installed.stdout)
    updates = await run_command(
        ["flatpak", "remote-ls", "--updates", "--app", f"--columns={FLATPAK_COLUMNS}"],
        timeout=30.0,
    )
    pending = _rows(updates.stdout) if updates.ok else []
    summary = (
        f"{len(apps)} installed Flatpak app(s); {len(pending)} update(s) available."
        if apps or pending
        else "Flatpak is installed but no applications were found."
    )
    return {
        "ok": True,
        "installed_count": len(apps),
        "installed": apps,
        "updates_count": len(pending),
        "updates": pending,
        "summary": summary,
        "note": "This tool never installs or updates anything; run `flatpak update` yourself.",
    }
