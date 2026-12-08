# SPDX-License-Identifier: AGPL-3.0-or-later

"""Safe asynchronous command execution for host-dependent operations.

Every command is executed with :func:`asyncio.create_subprocess_exec` (never a
shell), with a hard timeout and structured results.  Privileged commands are
only attempted when passwordless sudo is already available; the server must
never block a stdio session waiting for interactive input.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import shutil
import signal
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 15.0
MAX_OUTPUT_BYTES = 4 * 1024 * 1024

PARCH_OR_ARCH_IDS = frozenset(
    {
        "parch",
        "arch",
        "archarm",
        "archlinux",
        "manjaro",
        "endeavouros",
        "garuda",
        "artix",
        "cachyos",
    }
)


class CommandExecutionError(RuntimeError):
    """Raised when a command fails and ``check=True`` was requested."""

    def __init__(self, result: CommandResult) -> None:
        self.result = result
        super().__init__(result.error or f"command failed with exit code {result.returncode}")


@dataclass(slots=True)
class CommandResult:
    """Structured result of a finished (or timed out) subprocess."""

    command: tuple[str, ...]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and self.error is None

    def as_dict(self) -> dict[str, object]:
        return {
            "command": list(self.command),
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "error": self.error,
            "ok": self.ok,
        }


def command_exists(name: str) -> bool:
    """Return ``True`` when *name* resolves to an executable on ``PATH``."""

    return shutil.which(name) is not None


async def run_command(
    command: Sequence[str],
    *,
    timeout: float = DEFAULT_TIMEOUT,
    check: bool = False,
    stdin_data: bytes | None = None,
    env: Mapping[str, str] | None = None,
) -> CommandResult:
    """Run *command* without a shell and return a :class:`CommandResult`.

    The subprocess is placed in its own session so that a timeout can terminate
    the whole process tree instead of leaving children behind.
    """

    argv = tuple(str(part) for part in command)
    if not argv:
        return CommandResult(argv, returncode=2, error="empty command")

    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=dict(env) if env is not None else None,
            start_new_session=True,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(input=stdin_data), timeout=timeout)
    except TimeoutError:
        if proc is not None:
            _terminate(proc)
            try:
                await asyncio.wait_for(proc.wait(), timeout=5.0)
            except TimeoutError:  # pragma: no cover - defensive
                proc.kill()
        logger.warning("command timed out after %.1fs: %s", timeout, argv[0])
        result = CommandResult(
            argv,
            returncode=-1,
            timed_out=True,
            error=f"command timed out after {timeout:g}s",
        )
        if check:
            raise CommandExecutionError(result) from None
        return result
    except FileNotFoundError as exc:
        result = CommandResult(
            argv,
            returncode=127,
            error=f"executable not found: {argv[0]}",
        )
        logger.debug("executable not found: %s (%s)", argv[0], exc)
        if check:
            raise CommandExecutionError(result) from exc
        return result
    except OSError as exc:
        result = CommandResult(argv, returncode=126, error=f"failed to execute: {exc}")
        if check:
            raise CommandExecutionError(result) from exc
        return result

    stdout = _decode(stdout_b)
    stderr = _decode(stderr_b)
    result = CommandResult(argv, returncode=proc.returncode or 0, stdout=stdout, stderr=stderr)
    if check and not result.ok:
        raise CommandExecutionError(result)
    return result


def _decode(data: bytes | None) -> str:
    if not data:
        return ""
    if len(data) > MAX_OUTPUT_BYTES:
        data = data[:MAX_OUTPUT_BYTES]
    return data.decode("utf-8", errors="replace")


def _terminate(proc: asyncio.subprocess.Process) -> None:
    """Terminate a process group, falling back to a direct kill."""

    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        with contextlib.suppress(ProcessLookupError):  # pragma: no cover - already gone
            proc.terminate()


async def sudo_available(timeout: float = 3.0) -> bool:
    """Return ``True`` only when ``sudo -n true`` succeeds.

    ``-n`` guarantees sudo exits immediately instead of prompting, which is
    essential for stdio MCP sessions where no terminal is attached.
    """

    result = await run_command(["sudo", "-n", "true"], timeout=timeout)
    return result.ok


async def run_privileged(
    command: Sequence[str],
    *,
    timeout: float = DEFAULT_TIMEOUT,
    check: bool = False,
) -> CommandResult:
    """Run a command through non-interactive sudo, or fail clearly."""

    if not await sudo_available():
        result = CommandResult(
            tuple(str(part) for part in command),
            returncode=126,
            error=(
                "passwordless sudo is not available; refusing to prompt for a password "
                "on a non-interactive MCP session"
            ),
        )
        if check:
            raise CommandExecutionError(result)
        return result
    return await run_command(["sudo", "-n", *[str(part) for part in command]], timeout=timeout, check=check)


def read_os_release_ids(path: str | Path = "/etc/os-release") -> set[str]:
    """Read distribution IDs from an ``os-release`` style file."""

    ids: set[str] = set()
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ids
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("ID="):
            ids.add(_unquote(line.partition("=")[2]).lower())
        elif line.startswith("ID_LIKE="):
            value = _unquote(line.partition("=")[2])
            ids.update(part.lower() for part in value.split())
    return {item for item in ids if item}


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def is_parch_or_arch_host() -> bool:
    """Detect an Arch-family host without depending on any external tool."""

    ids = read_os_release_ids()
    if "parch" in ids or ids & PARCH_OR_ARCH_IDS:
        return True
    return Path("/etc/arch-release").exists()


def host_guard(tool: str) -> dict[str, object] | None:
    """Return a structured error when a host tool is unusable here."""

    if is_parch_or_arch_host():
        return None
    return {
        "ok": False,
        "error": "unsupported_host",
        "tool": tool,
        "message": (
            f"{tool!r} requires a Parch/Arch Linux host with pacman and systemd. "
            "Wiki, forum, and AUR tools remain available from this client."
        ),
    }


def which_all(names: Iterable[str]) -> dict[str, str]:
    """Map every available executable name to its resolved path."""

    found: dict[str, str] = {}
    for name in names:
        path = shutil.which(name)
        if path:
            found[name] = path
    return found
