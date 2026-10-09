"""Turn raw terminal output into text an LLM can read."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

# CSI (colors, cursor moves), OSC (titles, hyperlinks) and single-char escapes
_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
# control chars except \t and \n (\r is handled separately)
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean(text: str) -> str:
    """Strip terminal escapes and keep only the final state of lines redrawn with \\r."""
    text = _ANSI.sub("", text)
    lines = []
    for line in text.split("\n"):
        if "\r" in line:
            # progress bars redraw with \r: a terminal only shows what follows the last one
            parts = [p for p in line.split("\r") if p]
            line = parts[-1] if parts else ""
        lines.append(line)
    return _CTRL.sub("", "\n".join(lines))


def cap(text: str, limit: int) -> tuple[str, bool]:
    """Keep the head and (mostly) the tail: scanners print their findings last."""
    if limit <= 0 or len(text) <= limit:
        return text, False
    head = limit // 4
    omitted = len(text) - limit
    marker = f"\n[... {omitted} chars not shown: page through them with job_output ...]\n"
    return f"{text[:head]}{marker}{text[-(limit - head):]}", True


def _decode(data: bytes) -> str:
    return data.decode("utf-8", "replace")


def excerpt(path: Path, limit: int) -> tuple[str, bool]:
    """Cleaned head+tail of a log file without reading huge files into memory."""
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return "", False
    with path.open("rb") as f:
        raw_budget = limit * 2  # escapes and \r redraws shrink once cleaned
        if limit <= 0 or size <= raw_budget:
            return cap(clean(_decode(f.read())), limit)
        head = f.read(raw_budget // 4)
        f.seek(size - raw_budget * 3 // 4)
        tail = f.read()
    head_text = clean(_decode(head))[: limit // 4]
    tail_text = clean(_decode(tail))[-(limit - limit // 4) :]
    marker = (
        f"\n[... ~{size - raw_budget} bytes not shown: page through them with job_output ...]\n"
    )
    return f"{head_text}{marker}{tail_text}", True


def read_chunk(path: Path, offset: int, limit: int) -> dict[str, Any]:
    """One page of a log file by raw byte offset; follow next_offset to continue."""
    offset = max(offset, 0)
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return {"offset": offset, "next_offset": offset, "size": 0, "eof": True, "text": ""}
    with path.open("rb") as f:
        f.seek(offset)
        data = f.read(limit if limit > 0 else -1)
    end = offset + len(data)
    return {
        "offset": offset,
        "next_offset": end,
        "size": size,
        "eof": end >= size,
        "text": clean(_decode(data)),
    }
