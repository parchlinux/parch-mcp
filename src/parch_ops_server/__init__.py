# SPDX-License-Identifier: AGPL-3.0-or-later

"""Entry points for the Parch Linux operations MCP server."""

from __future__ import annotations

import os

__version__ = "0.2.0"

__all__ = ["__version__", "main", "main_http_sync", "main_sync"]


def main_sync() -> None:
    """Run the MCP server over stdio (the default transport)."""

    from .server import configure_logging, mcp

    configure_logging(os.environ.get("PARCH_OPS_LOG_LEVEL", "INFO"))
    mcp.run()


def main_http_sync() -> None:
    """Run the MCP server over an HTTP transport."""

    from .http_server import run_http

    run_http()


def main() -> None:
    """Backwards-compatible alias for the stdio entry point."""

    main_sync()
