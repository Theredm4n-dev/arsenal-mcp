# AGENTS.md

Guide for coding agents (Codex, Claude Code, ...) working on this repository.

## What this is

`arsenal-mcp`: an MCP server that gives any MCP client a shell and security tooling on a
Linux box, with background jobs, clean output and an audit log. Read
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before changing anything in `jobs.py` or
`server.py`. The decisions there (D1–D11) are deliberate.

## Layout

```
src/arsenal_mcp/
  cli.py        entry point (stdio server, --self-test, --list-tools), signal handling
  server.py     FastMCP tool definitions; thin, delegates to Arsenal / JobManager
  jobs.py       job engine: process groups, timeouts, cancel, audit log
  output.py     ANSI/\r cleanup, head+tail caps, byte-offset paging
  catalog.py    loads tools.toml (+ user overrides) into ToolSpec
  tools.toml    built-in shortcut catalog
  config.py     ARSENAL_* environment variables
tests/          pytest; POSIX only
docs/           architecture and decisions
```

## Commands

```bash
python3 -m pytest -q                       # full suite (Linux)
PYTHONPATH=src python3 -m arsenal_mcp --self-test
PYTHONPATH=src python3 -m arsenal_mcp --list-tools
ruff check .
```

Tests need Linux, because process groups don't exist on Windows. When developing from
Windows, copy the tree to the Linux box and run the tests there.

## Rules

- **Keep the core MCP-free.** `jobs.py`, `output.py`, `catalog.py` and `config.py` must not
  import `mcp`. Only `server.py` and `cli.py` may.
- **Never write to stdout** outside the MCP transport. Logs go to stderr.
- **Every spawned process** goes through `JobManager.start` (own session, `stdin=DEVNULL`).
  The one exception is `server._capture`, for tiny internal probes with a timeout.
- **All tools are `async`** (see D5).
- **Behaviour changes need a test.** Process-control bugs need a regression test that
  spawns real processes and checks that PIDs are gone (see `gone()` in `tests/test_jobs.py`).
- **Catalog entries:** verify every flag in `default_args` against the tool's real
  `--help` before adding it. Keep defaults low-noise (rate limits, silent modes).
- **Keep the repo free of anything environment-specific:** no real IPs, hostnames,
  usernames, home paths, VPN details or machine specs in code, docs, tests or commit
  messages. Examples use `example.com`, RFC 5737 addresses (`192.0.2.0/24`) and
  `user@attackbox`.
- Python ≥ 3.11, stdlib only besides `mcp`. Ask before adding a dependency.
- Style: ruff (line length 100), type hints, short docstrings that explain *why*.
