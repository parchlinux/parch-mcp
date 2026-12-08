# SPDX-License-Identifier: AGPL-3.0-or-later

"""Parser for ``/var/log/pacman.log``.

The log is read from the tail so large files never need to be fully loaded.
Entries are normalized into structured records suitable for MCP tool output.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .limits import clamp

PACMAN_LOG = Path("/var/log/pacman.log")
DEFAULT_TAIL_BYTES = 4 * 1024 * 1024

_LINE_RE = re.compile(r"^\[(?P<timestamp>[^\]]+)\]\s+\[(?P<source>[A-Za-z]+)\]\s+(?P<message>.*)$")
_PKG_RE = re.compile(r"^(?P<package>\S+)\s+\((?P<version>[^)]+)\)\s*$")
_UPGRADE_RE = re.compile(r"^(?P<package>\S+)\s+\((?P<from>\S+)\s+->\s+(?P<to>\S+)\)\s*$")
_HOOK_RE = re.compile(r"^running\s+'(?P<hook>[^']+)'(?P<rest>.*)$")

PACKAGE_ACTIONS = frozenset({"installed", "upgraded", "removed", "reinstalled", "downgraded"})
SYNC_ACTIONS = frozenset(
    {
        "synchronizing package lists",
        "starting full system upgrade",
        "transaction started",
        "transaction completed",
    }
)
FILTERS = frozenset({"all", "package", "failures", "sync"})


@dataclass(slots=True)
class LogEntry:
    timestamp: str
    source: str
    action: str
    message: str
    package: str | None = None
    version: str | None = None
    previous_version: str | None = None
    severity: str = "info"
    hook: str | None = None
    raw: str = ""

    @property
    def is_failure(self) -> bool:
        lowered = self.message.lower()
        return self.severity == "error" or any(
            marker in lowered for marker in ("failed", "failure", "could not", "unable to", "error:")
        )

    def as_dict(self) -> dict[str, object]:
        return {
            "timestamp": self.timestamp,
            "source": self.source,
            "action": self.action,
            "severity": self.severity,
            "package": self.package,
            "version": self.version,
            "previous_version": self.previous_version,
            "hook": self.hook,
            "message": self.message,
        }


def parse_log_line(line: str) -> LogEntry | None:
    """Parse one pacman log line, returning ``None`` for blank/unmatched lines."""

    raw = line.rstrip("\n")
    if not raw.strip():
        return None
    match = _LINE_RE.match(raw)
    if not match:
        return None

    timestamp = match.group("timestamp")
    source = match.group("source")
    message = match.group("message").strip()
    entry = LogEntry(timestamp=timestamp, source=source, action="", message=message, raw=raw)

    if message.startswith(("error:", "ERROR:")):
        entry.severity = "error"
        entry.action = "error"
        entry.message = message.split(":", 1)[1].strip()
        return entry
    if message.startswith(("warning:", "WARNING:")):
        entry.severity = "warning"
        entry.action = "warning"
        entry.message = message.split(":", 1)[1].strip()
        return entry

    hook = _HOOK_RE.match(message)
    if hook:
        entry.action = "running hook"
        entry.hook = hook.group("hook")
        return entry

    if message in SYNC_ACTIONS or message.lower() in SYNC_ACTIONS:
        entry.action = message.lower()
        return entry

    for action in PACKAGE_ACTIONS:
        prefix = action + " "
        if message.startswith(prefix):
            detail = message[len(prefix) :].strip()
            entry.action = action
            if action == "upgraded":
                upgraded = _UPGRADE_RE.match(detail)
                if upgraded:
                    entry.package = upgraded.group("package")
                    entry.previous_version = upgraded.group("from")
                    entry.version = upgraded.group("to")
            else:
                package = _PKG_RE.match(detail)
                if package:
                    entry.package = package.group("package")
                    entry.version = package.group("version")
            return entry

    # Catch-all: preserve the first few words as the action.
    words = message.split()
    entry.action = " ".join(words[:2]).lower() if words else "unknown"
    return entry


def _tail_lines(path: Path, count: int, max_bytes: int = DEFAULT_TAIL_BYTES) -> list[str]:
    """Return at most *count* trailing lines without loading the whole file."""

    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size > max_bytes:
                handle.seek(size - max_bytes)
                data = handle.read()
                first_break = data.find(b"\n")
                data = data[first_break + 1 :] if first_break >= 0 else data
            else:
                data = handle.read()
    except OSError:
        return []
    text = data.decode("utf-8", errors="replace")
    return list(deque(text.splitlines(), maxlen=count)) if count > 0 else []


def _matches(entry: LogEntry, mode: str) -> bool:
    if mode == "package":
        return entry.action in PACKAGE_ACTIONS
    if mode == "failures":
        return entry.is_failure
    if mode == "sync":
        return entry.action in SYNC_ACTIONS or entry.action == "running hook"
    return True


def parse_log(text: str, *, mode: str = "all", limit: int = 100) -> list[LogEntry]:
    """Parse log *text* and return the newest matching entries (newest first)."""

    mode = mode.lower()
    entries = []
    for line in text.splitlines():
        entry = parse_log_line(line)
        if entry is None:
            continue
        if _matches(entry, mode):
            entries.append(entry)
    if limit > 0:
        entries = entries[-limit:]
    return entries


def summarize_entries(entries: Iterable[LogEntry]) -> dict[str, object]:
    entries = list(entries)
    actions: dict[str, int] = {}
    for entry in entries:
        actions[entry.action] = actions.get(entry.action, 0) + 1
    timestamps = [entry.timestamp for entry in entries]
    return {
        "count": len(entries),
        "actions": actions,
        "failures": sum(1 for entry in entries if entry.is_failure),
        "first_timestamp": timestamps[0] if timestamps else None,
        "last_timestamp": timestamps[-1] if timestamps else None,
    }


def query_log(
    *,
    mode: str = "all",
    limit: int = 100,
    path: str | Path = PACMAN_LOG,
) -> dict[str, object]:
    """Read and filter the pacman log from the host."""

    mode = mode.lower()
    if mode not in FILTERS:
        return {
            "ok": False,
            "error": "invalid_filter",
            "message": f"filter must be one of: {', '.join(sorted(FILTERS))}",
        }
    limit = clamp(limit, 100, high=1000)
    path = Path(path)
    # Read extra lines so the filter still has enough candidates.
    raw_lines = _tail_lines(path, max(limit * 20, limit))
    if not raw_lines and not path.exists():
        return {
            "ok": False,
            "error": "log_unavailable",
            "path": str(path),
            "message": f"{path} does not exist or cannot be read.",
            "entries": [],
        }
    text = "\n".join(raw_lines)
    entries = parse_log(text, mode=mode, limit=limit)
    return {
        "ok": True,
        "filter": mode,
        "path": str(path),
        "entries": [entry.as_dict() for entry in entries],
        "summary": summarize_entries(entries),
        "order": "newest_first",
    }


def parse_log_file(
    path: str | Path = PACMAN_LOG, *, mode: str = "all", limit: int = 100
) -> dict[str, object]:
    return query_log(mode=mode, limit=limit, path=path)
