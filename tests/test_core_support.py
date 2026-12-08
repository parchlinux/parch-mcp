# SPDX-License-Identifier: AGPL-3.0-or-later

from __future__ import annotations

import json
from pathlib import Path

from parch_ops_server.core import system
from parch_ops_server.core.config import (
    analyze_pacman_conf,
    build_config_report,
    parse_makepkg_conf,
    parse_pacman_conf,
)
from parch_ops_server.core.exec import CommandResult
from parch_ops_server.core.logs import parse_log_line, query_log
from parch_ops_server.core.mirrors import Mirror, build_probe_url, parse_mirrorlist

PACMAN_CONF = """\
[options]
HoldPkg = pacman glibc
IgnorePkg = linux linux-firmware
ParallelDownloads = 5
SigLevel = Required DatabaseOptional
# a comment

[core]
Include = /etc/pacman.d/mirrorlist

[extra]
Server = https://mirror.example/extra/$arch

[world]
Server = https://mirror.parchlinux.com/$repo/$arch

[void]
Server = https://mirror.parchlinux.ir/$repo/$arch

[chaotic-aur]
Include = /etc/pacman.d/chaotic-mirrorlist
"""

MAKEPKG_CONF = """\
CFLAGS="-O2 -pipe"
MAKEFLAGS="-j4"
PKGDEST=/var/cache/makepkg/pkg
OPTIONS=(!strip docs)
"""


def test_parse_pacman_conf_sections_and_options() -> None:
    config = parse_pacman_conf(PACMAN_CONF)
    assert config.enabled_repo_names == ["core", "extra", "world", "void", "chaotic-aur"]
    assert config.parch_repos == ["world", "void"]
    assert config.upstream_repos == ["core", "extra"]
    assert config.community_repos == ["chaotic-aur"]
    assert config.ignored_packages == ["linux", "linux-firmware"]
    assert config.options["ParallelDownloads"] == "5"
    assert config.repo("core").includes == ["/etc/pacman.d/mirrorlist"]  # type: ignore[union-attr]
    assert config.repo("extra").servers == ["https://mirror.example/extra/$arch"]  # type: ignore[union-attr]


def test_analyze_pacman_conf_on_parch() -> None:
    report = analyze_pacman_conf(parse_pacman_conf(PACMAN_CONF), is_parch=True)
    assert report["status"] == "ok"
    messages = [warning["message"] for warning in report["warnings"]]  # type: ignore[index]
    assert any("IgnorePkg" in message for message in messages)
    assert any("DownloadUser" in item for item in report["recommendations"])


def test_analyze_pacman_conf_flags_weakened_signatures() -> None:
    text = "[options]\nSigLevel = Never\n[core]\n[extra]\n"
    report = analyze_pacman_conf(parse_pacman_conf(text), is_parch=False)
    assert report["status"] == "critical"
    assert any("Signature verification" in warning["message"] for warning in report["warnings"])  # type: ignore[index]


def test_parse_makepkg_conf() -> None:
    config = parse_makepkg_conf(MAKEPKG_CONF)
    assert config.cflags == "-O2 -pipe"
    assert config.makeflags == "-j4"
    assert config.pkgdest == "/var/cache/makepkg/pkg"
    assert config.options == ["!strip", "docs"]


def test_build_config_report() -> None:
    report = build_config_report(
        parse_pacman_conf(PACMAN_CONF),
        parse_makepkg_conf(MAKEPKG_CONF),
        is_parch=True,
    )
    assert report["makepkg"]["pkgdest"] == "/var/cache/makepkg/pkg"  # type: ignore[index]
    assert report["config"]["ignored_packages"] == ["linux", "linux-firmware"]  # type: ignore[index]


def test_parse_log_line_actions() -> None:
    installed = parse_log_line("[2026-01-01T10:00:00+0000] [ALPM] installed neovim (0.11.0-1)")
    assert installed is not None
    assert installed.action == "installed"
    assert installed.package == "neovim"
    assert installed.version == "0.11.0-1"

    upgraded = parse_log_line("[2026-01-01T10:00:00+0000] [ALPM] upgraded linux (6.14.1 -> 6.14.2)")
    assert upgraded is not None
    assert upgraded.previous_version == "6.14.1"
    assert upgraded.version == "6.14.2"

    failure = parse_log_line("[2026-01-01T10:00:00+0000] [ALPM] error: failed to commit transaction")
    assert failure is not None
    assert failure.is_failure is True
    assert failure.severity == "error"


def test_parse_log_filters_and_summary(tmp_path: Path) -> None:
    log = tmp_path / "pacman.log"
    log.write_text(
        "[2026-01-01T09:00:00+0000] [PACMAN] synchronizing package lists\n"
        "[2026-01-01T10:00:00+0000] [ALPM] installed neovim (0.11.0-1)\n"
        "[2026-01-01T11:00:00+0000] [ALPM] error: failed to commit transaction",
        encoding="utf-8",
    )
    result = query_log(mode="all", limit=10, path=log)
    assert result["ok"] is True
    assert result["summary"]["count"] == 3  # type: ignore[index]
    assert result["summary"]["failures"] == 1  # type: ignore[index]
    assert result["summary"]["first_timestamp"] == "2026-01-01T09:00:00+0000"  # type: ignore[index]
    assert result["summary"]["last_timestamp"] == "2026-01-01T11:00:00+0000"  # type: ignore[index]

    failures = query_log(mode="failures", limit=10, path=log)
    assert failures["summary"]["count"] == 1  # type: ignore[index]

    packages = query_log(mode="package", limit=10, path=log)
    assert packages["summary"]["count"] == 1  # type: ignore[index]


def test_parse_mirrorlist_and_probe_urls() -> None:
    text = """\
## Iran
Server = https://mirror.parchlinux.ir/$repo/$arch
## Global
Server = https://mirror.parchlinux.com/$repo/$arch
# Server = https://disabled.example/$repo/$arch
"""
    mirrors = parse_mirrorlist(text, source="test")
    assert len(mirrors) == 2
    assert mirrors[0].label == "Iran"
    assert mirrors[1].label == "Global"
    assert build_probe_url(mirrors[1]) == "https://mirror.parchlinux.com/world/x86_64/world.db"

    chaotic = Mirror(url="https://de-2-mirror.chaotic.cx/$repo/$arch", source="test")
    assert build_probe_url(chaotic) == "https://de-2-mirror.chaotic.cx/chaotic-aur/x86_64/chaotic-aur.db"

    arch = Mirror(url="https://mirror.example/archlinux/$repo/os/$arch", source="test")
    assert build_probe_url(arch) == "https://mirror.example/archlinux/core/os/x86_64/core.db"

    plain = Mirror(url="https://mirror.example/status", source="test")
    assert build_probe_url(plain) == "https://mirror.example/status"


def test_system_parsers() -> None:
    memory = system.parse_meminfo("MemTotal: 2048 kB\nMemAvailable: 1024 kB\nSwapTotal: 0 kB\n")
    assert memory["MemTotal"] == 2048 * 1024
    assert memory["MemAvailable"] == 1024 * 1024
    assert system.parse_uptime("3600.50 1200.00") == 3600.5
    assert system.human_bytes(2048) == "2.0 KiB"

    units = system.parse_failed_units_json(
        json.dumps(
            [
                {
                    "unit": "nginx.service",
                    "load": "loaded",
                    "active": "failed",
                    "sub": "failed",
                    "description": "Nginx",
                }
            ]
        )
    )
    assert units[0]["unit"] == "nginx.service"

    entries = system.parse_journal_json(
        json.dumps({"__REALTIME_TIMESTAMP": "1700000000000000", "PRIORITY": "3", "MESSAGE": "boom"})
    )
    assert entries[0]["message"] == "boom"
    assert entries[0]["timestamp"] is not None


async def test_diagnose_system_guards_non_arch(monkeypatch) -> None:
    monkeypatch.setattr(
        system,
        "host_guard",
        lambda tool: {"ok": False, "error": "unsupported_host", "tool": tool},
    )
    result = await system.diagnose_system()
    assert result["ok"] is False
    assert result["error"] == "unsupported_host"
    assert result["tool"] == "parch_diagnose_system"


async def test_get_service_info_and_logs(monkeypatch) -> None:
    captured: dict[str, list[str]] = {}

    async def fake_run(command, **kwargs):
        captured["command"] = list(command)
        if command[:2] == ["systemctl", "show"]:
            return CommandResult(
                tuple(command),
                0,
                stdout=(
                    "Id=sshd.service\nDescription=OpenSSH Server Daemon\n"
                    "LoadState=loaded\nActiveState=active\nSubState=running\n"
                    "UnitFileState=enabled\nMainPID=4242\nNRestarts=1\n"
                ),
            )
        return CommandResult(tuple(command), 0, stdout="Jul 01 10:00:00 host sshd[4242]: ok\n")

    monkeypatch.setattr(system, "host_guard", lambda tool: None)
    monkeypatch.setattr(system, "run_command", fake_run)

    info = await system.get_service_info("sshd.service")
    assert info["ok"] is True
    assert info["active_state"] == "active"
    assert info["running"] is True
    assert info["restart_count"] == 1
    assert captured["command"][2] == "sshd.service"

    logs = await system.get_service_logs("sshd.service", lines=10)
    assert logs["ok"] is True
    assert logs["unit"] == "sshd.service"
    assert logs["count"] == 1


async def test_service_tools_reject_bad_unit_names(monkeypatch) -> None:
    monkeypatch.setattr(system, "host_guard", lambda tool: None)
    for bad in ["", "-rf /etc", ".hidden", "ssh;reboot"]:
        info = await system.get_service_info(bad)
        assert info["ok"] is False and info["error"] == "invalid_unit", bad


async def test_get_flatpak_updates(monkeypatch) -> None:
    async def fake_run(command, **kwargs):
        if command[:2] == ["flatpak", "list"]:
            return CommandResult(
                tuple(command),
                0,
                stdout="app.org.Wiki\tapp/org.Wiki\tWiki Viewer\t2.0\tflathub\tsystem\n",
            )
        return CommandResult(tuple(command), 0, stdout="")

    monkeypatch.setattr(system, "command_exists", lambda name: True)
    monkeypatch.setattr(system, "run_command", fake_run)
    result = await system.get_flatpak_updates()
    assert result["ok"] is True
    assert result["installed_count"] == 1
    assert result["installed"][0]["application"] == "app.org.Wiki"
    assert result["updates_count"] == 0


async def test_get_flatpak_updates_without_flatpak(monkeypatch) -> None:
    monkeypatch.setattr(system, "command_exists", lambda name: False)
    result = await system.get_flatpak_updates()
    assert result["ok"] is False
    assert result["error"] == "flatpak_unavailable"
