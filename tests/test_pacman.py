# SPDX-License-Identifier: AGPL-3.0-or-later

from __future__ import annotations

from parch_ops_server.core import pacman
from parch_ops_server.core.exec import CommandResult

REMOTE_SEARCH = """\
extra/neovim 0.11.0-1 [installed]
    Vim-fork focused on extensibility and usability
core/bash 5.2.037-2
    The GNU Bourne Again shell
"""

LOCAL_SEARCH = """\
neovim 0.11.0-1
    Vim-fork focused on extensibility and usability
"""

INFO_OUTPUT = """\
Repository      : extra
Name            : neovim
Version         : 0.11.0-1
Description     : Vim-fork focused on extensibility and usability
Architecture    : x86_64
URL             : https://neovim.io/
Licenses        : Apache-2.0
Groups          : None
Provides        : vim=9.0.0
Depends On      : libutf8proc  libuv  luajit  msgpack-c  tree-sitter
Optional Deps   : python-pynvim: for Python plugin support
Required By     : None
Installed Size  : 15.00 MiB
Build Date      : Tue 03 Jun 2025 10:00:00 AM UTC
Validated By    : MD5 Sum  SHA-256 Sum  Signature
"""


def test_parse_search_output_remote() -> None:
    packages = pacman.parse_search_output(REMOTE_SEARCH)
    assert packages == [
        {
            "name": "neovim",
            "repo": "extra",
            "version": "0.11.0-1",
            "installed": True,
            "description": "Vim-fork focused on extensibility and usability",
        },
        {
            "name": "bash",
            "repo": "core",
            "version": "5.2.037-2",
            "installed": False,
            "description": "The GNU Bourne Again shell",
        },
    ]


def test_parse_search_output_local() -> None:
    packages = pacman.parse_search_output(LOCAL_SEARCH, local=True)
    assert len(packages) == 1
    assert packages[0]["repo"] is None
    assert packages[0]["name"] == "neovim"


def test_parse_info_output_continuations() -> None:
    fields = pacman.parse_info_output(INFO_OUTPUT)
    assert fields["Name"] == "neovim"
    assert fields["Repository"] == "extra"
    assert fields["Depends On"] == "libutf8proc  libuv  luajit  msgpack-c  tree-sitter"
    assert "Optional Deps" in fields
    assert "Required By" not in fields  # value None is dropped


def test_normalize_info() -> None:
    fields = pacman.parse_info_output(INFO_OUTPUT)
    info = pacman.normalize_info(fields, scope="sync")
    assert info["name"] == "neovim"
    assert info["depends_on"] == ["libutf8proc", "libuv", "luajit", "msgpack-c", "tree-sitter"]
    assert info["licenses"] == ["Apache-2.0"]
    assert info["repository"] == "extra"


def test_parse_checkupdates_output() -> None:
    text = "linux 6.14.1-1 -> 6.14.2-1\nneovim 0.11.0-1 -> 0.11.1-1\n"
    updates = pacman.parse_checkupdates_output(text)
    assert updates == [
        {"name": "linux", "current": "6.14.1-1", "new": "6.14.2-1"},
        {"name": "neovim", "current": "0.11.0-1", "new": "0.11.1-1"},
    ]


def test_parse_qkk_output() -> None:
    text = "warning: neovim: /usr/bin/nvim (Size mismatch)\nneovim: 220 total files, 1 missing files\n"
    report = pacman.parse_qkk_output("neovim", text, returncode=1)
    assert report["ok"] is True
    assert report["intact"] is False
    assert report["total_files"] == 220
    assert report["missing_files"] == 1
    assert report["warnings"]


async def test_search_packages_merges_installed(monkeypatch) -> None:
    calls: list[list[str]] = []

    async def fake_run(command, **kwargs):
        calls.append(list(command))
        if command[:2] == ["pacman", "-Ss"]:
            return CommandResult(tuple(command), 0, stdout=REMOTE_SEARCH)
        if command[:2] == ["pacman", "-Qs"]:
            return CommandResult(tuple(command), 0, stdout=LOCAL_SEARCH)
        return CommandResult(tuple(command), 1)

    monkeypatch.setattr(pacman, "host_guard", lambda tool: None)
    monkeypatch.setattr(pacman, "run_command", fake_run)
    result = await pacman.search_packages("vim")

    assert result["ok"] is True
    assert result["count"] == 2
    assert result["installed_matches"] == 1
    packages = result["packages"]
    assert isinstance(packages, list)
    assert sum(1 for item in packages if isinstance(item, dict) and item.get("installed")) == 1
    assert calls[0] == ["pacman", "-Ss", "vim"]


async def test_search_packages_rejects_empty_query(monkeypatch) -> None:
    # The empty-query check must fire on any host, so bypass the host guard.
    monkeypatch.setattr(pacman, "host_guard", lambda tool: None)
    monkeypatch_result = await pacman.search_packages("   ")
    assert monkeypatch_result["ok"] is False
    assert monkeypatch_result["error"] == "empty_query"


async def test_get_package_info_falls_back_to_sync(monkeypatch) -> None:
    async def fake_run(command, **kwargs):
        if command == ["pacman", "-Qi", "neovim"]:
            return CommandResult(tuple(command), 1, stderr="error: package 'neovim' was not found")
        return CommandResult(tuple(command), 0, stdout=INFO_OUTPUT)

    monkeypatch.setattr(pacman, "host_guard", lambda tool: None)
    monkeypatch.setattr(pacman, "run_command", fake_run)
    result = await pacman.get_package_info("neovim")
    assert result["ok"] is True
    assert result["info"]["scope"] == "sync"
    assert result["info"]["installed"] is False


async def test_manage_orphans_dry_run_and_confirm(monkeypatch) -> None:
    async def fake_orphans():
        return {"ok": True, "count": 2, "orphans": ["foo", "bar"]}

    captured: dict[str, object] = {}

    async def fake_privileged(command, **kwargs):
        captured["command"] = command
        return CommandResult(tuple(command), 0, stdout="removed")

    monkeypatch.setattr(pacman, "host_guard", lambda tool: None)
    monkeypatch.setattr(pacman, "list_orphans", fake_orphans)
    monkeypatch.setattr(pacman, "run_privileged", fake_privileged)

    preview = await pacman.manage_orphans()
    assert preview["dry_run"] is True
    assert preview["count"] == 2
    assert "command" in preview
    assert "command" not in captured

    confirmed = await pacman.manage_orphans(confirm=True)
    assert confirmed["dry_run"] is False
    assert confirmed["ok"] is True
    assert captured["command"][:3] == ["pacman", "-Rns", "--noconfirm"]


async def test_manage_orphans_empty(monkeypatch) -> None:
    async def fake_orphans():
        return {"ok": True, "count": 0, "orphans": []}

    monkeypatch.setattr(pacman, "host_guard", lambda tool: None)
    monkeypatch.setattr(pacman, "list_orphans", fake_orphans)
    result = await pacman.manage_orphans(confirm=True)
    assert result["count"] == 0
    assert result["command"] == []
    assert "no orphan" in result["message"].lower()


async def test_query_ownership_database(monkeypatch) -> None:
    output = "extra/neovim 0.11.0-1\n    usr/bin/nvim\n    usr/share/nvim/\n"

    async def fake_run(command, **kwargs):
        return CommandResult(tuple(command), 0, stdout=output)

    monkeypatch.setattr(pacman, "host_guard", lambda tool: None)
    monkeypatch.setattr(pacman, "run_command", fake_run)
    result = await pacman.query_ownership("database", "bin/nvim")
    assert result["ok"] is True
    assert result["count"] == 1
    assert result["matches"][0]["package"] == "extra/neovim"
    assert result["matches"][0]["paths"] == ["usr/bin/nvim", "usr/share/nvim/"]


async def test_manage_orphans_protects_held_and_base(monkeypatch) -> None:
    qi_output = (
        "Name            : glibc\n"
        "Install Reason  : Installed as a dependency for another package\n"
        "Depended On By  : None\n"
        "\n"
        "Name            : topwidget\n"
        "Install Reason  : Installed as a dependency for another package\n"
        "Depended On By  : None\n"
    )

    async def fake_orphans():
        return {"ok": True, "count": 3, "orphans": ["glibc", "zsh", "topwidget"]}

    async def fake_run(command, **kwargs):
        if command[:3] == ["pacman", "-Qdtq"]:
            return CommandResult(tuple(command), 0, stdout="glibc\nzsh\ntopwidget\n")
        if command[:2] == ["pacman", "-Qi"]:
            return CommandResult(tuple(command), 0, stdout=qi_output)
        raise AssertionError(command)

    monkeypatch.setattr(pacman, "host_guard", lambda tool: None)
    monkeypatch.setattr(pacman, "list_orphans", fake_orphans)
    monkeypatch.setattr(pacman, "run_command", fake_run)
    monkeypatch.setattr(
        pacman,
        "load_pacman_conf",
        lambda: pacman.PacmanConfig(options={"HoldPkg": ["zsh"]}),
    )

    preview = await pacman.manage_orphans()
    assert preview["dry_run"] is True
    assert preview["orphans"] == ["topwidget"]
    assert preview["protected_count"] == 2
    protected = {item["name"]: item["reason"] for item in preview["protected"]}
    assert protected["glibc"].startswith("protected base")
    assert protected["zsh"].startswith("held via pacman.conf")
    details = {item["name"]: item for item in preview["details"]}
    assert details["topwidget"]["install_reason"].startswith("Installed as a dependency")


async def test_manage_orphans_all_protected_never_runs_removal(monkeypatch) -> None:
    async def fake_orphans():
        return {"ok": True, "count": 2, "orphans": ["glibc", "systemd"]}

    async def fake_privileged(command, **kwargs):
        raise AssertionError("removal must not run")

    async def fake_qi(command, **kwargs):
        return CommandResult(tuple(command), 0, stdout="")

    monkeypatch.setattr(pacman, "host_guard", lambda tool: None)
    monkeypatch.setattr(pacman, "list_orphans", fake_orphans)
    monkeypatch.setattr(pacman, "run_privileged", fake_privileged)
    monkeypatch.setattr(pacman, "run_command", fake_qi)

    result = await pacman.manage_orphans(confirm=True)
    assert result["dry_run"] is False
    assert result["count"] == 0
    assert result["orphans"] == []
    assert "nothing was removed" in result["message"].lower()


def test_is_protected_base_kernels() -> None:
    assert pacman._is_protected_base("glibc")
    assert pacman._is_protected_base("linux")
    assert pacman._is_protected_base("linux-lts")
    assert pacman._is_protected_base("linux-parch")
    assert not pacman._is_protected_base("linux-headers")
    assert not pacman._is_protected_base("topwidget")
