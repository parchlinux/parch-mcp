<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Changelog

All notable changes to `parch-ops-server` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/1.1.0/) and
the project uses [Semantic Versioning](https://semver.org/).

## [0.2.0] — 2026-12

### Added

- `parch_get_news` tool and `news://arch` resource: latest Arch Linux news via
  RSS; the `parch_safe_upgrade` prompt now reads news before any upgrade plan.
- `parch_get_service` and `parch_get_service_logs`: strictly read-only systemd
  unit state (`systemctl show`) and unit logs (`journalctl -u`), with unit-name
  validation.
- `parch_get_flatpak_updates`: installed Flatpak apps and pending updates;
  never installs anything.
- `parch_get_wiki_page` accepts a `locale` parameter (for example `fa`);
  non-English requests never silently serve another locale's page.
- Persian documentation (`README.fa.md`) and `CONTRIBUTING.md`.
- GitHub Actions CI (ruff, mypy, pytest on Python 3.11–3.13) and a release
  workflow; lightweight pre-commit configuration.

### Changed

- All network clients share one pooled `httpx.AsyncClient` and retry transient
  errors (connection errors, HTTP 429/5xx) with exponential backoff.
- Wiki, forum, AUR, and news responses are cached with a bounded TTL
  (`PARCH_OPS_CACHE_TTL`, default 120 s; `0` disables it).
- Every search tool clamps its `limit` through `core/limits.clamp` with a
  documented maximum (wiki 20, forum 30/100, AUR 50, news 20, journal 500).
- `checkupdates`, package search, and wiki/forum/AUR searches return a short
  human-friendly `summary` field next to the structured payload.
- The package ships a PEP 561 `py.typed` marker.

### Hardened

- `parch_manage_orphans` always excludes packages pinned via `IgnorePkg` /
  `HoldPkg` and protected base/kernel packages (kernels included), reports each
  orphan's install reason and reverse dependencies, and refuses to run when
  every orphan is protected.
- PKGBUILD scanner: new rules for insecure TLS fetches (`curl -k`,
  `--no-check-certificate`), keyserver key fetches, and multi-stage base64
  decoding; `hardcoded-ip` no longer flags private/link-local ranges; every
  finding carries the surrounding line context.

## [0.1.0] — initial public release

Clean-room MCP server for Parch Linux operations, documentation lookup, and
package auditing: distro detection, Parch/Arch wiki and forum search, pacman
diagnostics, AUR metadata with trust scoring, static PKGBUILD auditing, and a
guarded orphan remover.
