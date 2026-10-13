"""`arsenal-mcp`: speaks MCP over stdio. Run it locally or launch it over SSH."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
import sys

from . import __version__
from .catalog import CatalogError, load_catalog
from .config import Config


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="arsenal-mcp",
        description="MCP server that gives any AI a full offensive-security workstation.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--list-tools", action="store_true", help="print the catalog and exit")
    parser.add_argument("--self-test", action="store_true", help="run the health check and exit")
    args = parser.parse_args(argv)

    # stdout carries the MCP protocol; anything meant for humans goes to stderr
    logging.basicConfig(
        level=os.environ.get("ARSENAL_LOG", "WARNING").upper(),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    config = Config.from_env()

    try:
        if args.list_tools:
            for spec in load_catalog(config.tools_file).values():
                mark = "x" if spec.available() else " "
                print(f"[{mark}] {spec.name:<12} {' '.join(spec.argv)}")
            return
        from .server import build_server  # imported late: --list-tools works without mcp

        server, arsenal = build_server(config)
    except CatalogError as exc:
        sys.exit(f"arsenal-mcp: {exc}")

    if args.self_test:
        report = asyncio.run(arsenal.health())
        print(json.dumps(report, indent=2))
        sys.exit(0 if report["ok"] else 1)

    def _on_signal(signum: int, _frame: object) -> None:
        if config.kill_on_exit:
            arsenal.jobs.kill_all_sync()
        os._exit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, _on_signal)
    try:
        server.run("stdio")
    finally:
        # stdin closed (client or SSH went away): don't leave scans running unattended
        if config.kill_on_exit:
            arsenal.jobs.kill_all_sync()
    if not config.kill_on_exit:
        # Skip interpreter teardown: garbage-collected asyncio subprocess transports kill
        # children that are still running, which would defeat ARSENAL_KILL_ON_EXIT=0.
        sys.stderr.flush()
        os._exit(0)
