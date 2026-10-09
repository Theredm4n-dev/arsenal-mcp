import asyncio
import shutil
import sys

import pytest

pytest.importorskip("mcp")
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")

from arsenal_mcp.config import Config  # noqa: E402
from arsenal_mcp.server import build_server  # noqa: E402


@pytest.fixture
def config(tmp_path):
    return Config(
        home=tmp_path / "home",
        workdir=tmp_path,
        shell=shutil.which("bash") or "/bin/sh",
        wait=10,
        timeout=0,
        max_output=2000,
        audit=True,
        kill_on_exit=True,
        tools_file=None,
        ip_echo_url="",
    )


def test_core_tools_are_registered(config):
    server, _ = build_server(config)
    names = {t.name for t in asyncio.run(server.list_tools())}
    assert {"run", "job_status", "job_output", "job_cancel", "job_list", "health",
            "egress_info"} <= names


def test_catalog_tools_registered_only_when_installed(config):
    server, arsenal = build_server(config)
    names = {t.name for t in asyncio.run(server.list_tools())}
    for name, spec in arsenal.catalog.items():
        assert (name in names) == spec.available()


def test_run_tool_end_to_end(config):
    server, _ = build_server(config)
    result = asyncio.run(server.call_tool("run", {"command": "echo arsenal-ok"}))
    assert "arsenal-ok" in str(result)


def test_health_exercises_both_execution_paths(config):
    _, arsenal = build_server(config)
    report = asyncio.run(arsenal.health())
    assert report["ok"] is True
    assert report["engine"] == {"argv": True, "shell": True}
