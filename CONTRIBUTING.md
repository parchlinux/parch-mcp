<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Contributing to parch-ops-server

Thanks for helping make Parch Linux tooling better! This project follows the
AGPL-3.0-or-later license for all contributions.

## Development setup

The recommended workflow uses [uv](https://docs.astral.sh/uv/):

```bash
git clone <your fork>
cd parch-mcp
uv sync --all-extras
uv run pytest
```

Without `uv`, any Python 3.11+ environment works:

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[http,dev]'
.venv/bin/python -m pytest
```

## Quality gates (all required before a PR)

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
uv run pytest
```

Both `ruff` and `mypy` are configured in `pyproject.toml`. New code must be
fully typed; public data shapes returned by tools are plain JSON-like dicts.

A GitHub Actions workflow runs the same gates on Python 3.11, 3.12, and 3.13.

## Change guidelines

1. **Safety first.** Any command that can modify the host must remain
   dry-run by default, never use a shell, never prompt for a password, and
   must respect the existing guards (`host_guard`, passwordless-sudo check,
   unit-name validation).
2. **Every new tool gets tests.** Cover parsers, security rules, host guards,
   and MCP registration/annotations.
3. **Read-only tools** must carry `readOnlyHint=true`; the only destructive
   tool remains `parch_manage_orphans`.
4. **Check the license of anything you add.** Runtime dependencies must be
   permissively licensed; this project is AGPL-3.0-or-later.
5. **Keep PRs small and focused.** One feature or fix per pull request,
   with a short description of the user-visible effect.

## Commit style

Use Conventional Commits (`feat:`, `fix:`, `chore:`, `docs:`, `refactor:`)
and sign your commits (DCO):

```bash
git commit -s
```

The `Signed-off-by` trailer means you certify the Developer Certificate of
Origin — that you have the right to submit this code.

## Reporting issues

Open a GitHub issue with the exact error output, your OS (`cat /etc/os-release`),
and the tool that failed. Security-sensitive reports: please open an issue
marked `security` rather than public reproduction steps first.
