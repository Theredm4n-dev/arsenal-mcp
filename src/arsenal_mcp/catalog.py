"""Tool catalog: typed shortcuts defined in TOML instead of code.

Each entry becomes its own MCP tool. `run` can already do anything; shortcuts
exist so a model discovers your toolbox by name and gets sane defaults.
"""

from __future__ import annotations

import re
import shlex
import shutil
import tomllib
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

_NAME = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
RESERVED = frozenset(
    {"run", "job_status", "job_output", "job_cancel", "job_list", "health", "egress_info"}
)


class CatalogError(ValueError):
    pass


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    argv: tuple[str, ...]
    default_args: str = ""
    binary: str = ""
    destructive: bool = False

    @property
    def needs_target(self) -> bool:
        return any("{target}" in token for token in self.argv)

    def available(self) -> bool:
        return shutil.which(self.binary or self.argv[0]) is not None

    def build(self, target: str = "", args: str = "", replace_defaults: bool = False) -> list[str]:
        """Expand the argv template. `args` goes after the defaults unless replace_defaults."""
        target = target.strip()
        if self.needs_target and not target:
            raise ValueError(f"{self.name} needs a target")
        extra = [] if replace_defaults else shlex.split(self.default_args)
        extra += shlex.split(args) if args else []
        argv: list[str] = []
        for token in self.argv:
            if token == "{args}":
                argv.extend(extra)
            else:
                argv.append(token.replace("{target}", target))
        return argv


def _parse(name: str, raw: dict[str, Any], origin: str) -> ToolSpec:
    if not _NAME.match(name):
        raise CatalogError(f"{origin}: invalid tool name {name!r} (use lowercase, digits, _)")
    if name in RESERVED:
        raise CatalogError(f"{origin}: {name!r} is a reserved tool name")
    argv = raw.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(t, str) for t in argv):
        raise CatalogError(f"{origin}: [{name}] argv must be a non-empty list of strings")
    if "{args}" not in argv:
        raise CatalogError(f"{origin}: [{name}] argv needs an \"{{args}}\" token")
    description = raw.get("description")
    if not isinstance(description, str) or not description.strip():
        raise CatalogError(f"{origin}: [{name}] needs a description")
    return ToolSpec(
        name=name,
        description=description.strip(),
        argv=tuple(argv),
        default_args=str(raw.get("default_args", "")),
        binary=str(raw.get("binary") or argv[0]),
        destructive=bool(raw.get("destructive", False)),
    )


def _read_toml(text: str, origin: str) -> dict[str, Any]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise CatalogError(f"{origin}: {exc}") from None
    for name, entry in data.items():
        if not isinstance(entry, dict):
            raise CatalogError(f"{origin}: {name!r} must be a [table]")
    return data


def load_catalog(user_file: Path | None = None) -> dict[str, ToolSpec]:
    """Built-in catalog, then the user's file on top (override, add, or `enabled = false`)."""
    builtin_text = resources.files("arsenal_mcp").joinpath("tools.toml").read_text("utf-8")
    builtin = _read_toml(builtin_text, "built-in catalog")
    catalog = {name: _parse(name, raw, "built-in catalog") for name, raw in builtin.items()}
    if user_file is not None:
        origin = str(user_file)
        try:
            user_text = user_file.read_text("utf-8")
        except OSError as exc:
            raise CatalogError(f"{origin}: {exc}") from None
        for name, raw in _read_toml(user_text, origin).items():
            if raw.get("enabled", True) is False:
                catalog.pop(name, None)
                continue
            merged = {**builtin.get(name, {}), **raw}  # partial overrides keep built-in fields
            catalog[name] = _parse(name, merged, origin)
    return catalog
