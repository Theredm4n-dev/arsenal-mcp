"""Runtime settings, read from ARSENAL_* environment variables."""

from __future__ import annotations

import math
import os
import shutil
from dataclasses import dataclass
from pathlib import Path

MAX_WAIT_SECONDS = 110.0


def bounded_wait(seconds: float) -> float:
    """Return control before common client timeouts; never change the job's lifetime."""
    if not math.isfinite(seconds) or seconds < 0:
        raise ValueError("wait must be a finite, non-negative number of seconds")
    return min(seconds, MAX_WAIT_SECONDS)


def _xdg(var: str, fallback: str) -> Path:
    base = os.environ.get(var)
    return Path(base) if base else Path.home() / fallback


def _number(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        raise SystemExit(f"{name} must be a number, got {raw!r}") from None


def _flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Config:
    home: Path  # job logs and the audit log
    workdir: Path  # default cwd for commands
    shell: str  # interpreter behind `run`
    wait: float  # seconds a call blocks before handing back a job id
    timeout: float  # hard kill per job; 0 = no limit
    max_output: int  # characters of stdout returned inline (stderr gets half); 0 = no cap
    audit: bool  # append every job to <home>/audit.jsonl
    kill_on_exit: bool  # stop running jobs when the MCP session ends
    tools_file: Path | None  # user catalog that extends/overrides the built-in one
    ip_echo_url: str  # used by egress_info; empty string disables the lookup

    @classmethod
    def from_env(cls) -> Config:
        try:
            wait = bounded_wait(_number("ARSENAL_WAIT", 60))
        except ValueError as exc:
            raise SystemExit(f"ARSENAL_WAIT: {exc}") from None
        home = os.environ.get("ARSENAL_HOME") or (
            _xdg("XDG_DATA_HOME", ".local/share") / "arsenal-mcp"
        )
        tools = os.environ.get("ARSENAL_TOOLS")
        default_tools = _xdg("XDG_CONFIG_HOME", ".config") / "arsenal-mcp" / "tools.toml"
        if tools:
            tools_file: Path | None = Path(tools).expanduser()
        else:
            tools_file = default_tools if default_tools.is_file() else None
        return cls(
            home=Path(home).expanduser(),
            workdir=Path(os.environ.get("ARSENAL_WORKDIR") or Path.home()).expanduser(),
            shell=os.environ.get("ARSENAL_SHELL") or shutil.which("bash") or "/bin/sh",
            wait=wait,
            timeout=_number("ARSENAL_TIMEOUT", 0),
            max_output=int(_number("ARSENAL_MAX_OUTPUT", 20000)),
            audit=_flag("ARSENAL_AUDIT", True),
            kill_on_exit=_flag("ARSENAL_KILL_ON_EXIT", True),
            tools_file=tools_file,
            ip_echo_url=os.environ.get("ARSENAL_IP_ECHO_URL", "https://api.ipify.org"),
        )
