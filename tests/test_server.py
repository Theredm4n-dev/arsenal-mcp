import asyncio
import shutil
import sys
from dataclasses import replace

import pytest

pytest.importorskip("mcp")
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")

from mcp.server.fastmcp.exceptions import ToolError  # noqa: E402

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
    assert {"run", "job_status", "job_wait", "job_output", "job_cancel", "job_list", "health",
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


@pytest.mark.parametrize("seconds", [-1, float("inf"), float("nan")])
def test_invalid_wait_never_spawns_a_job(config, seconds):
    _, arsenal = build_server(config)
    with pytest.raises(ToolError, match="finite, non-negative"):
        asyncio.run(arsenal.launch("true", "run", wait=seconds))
    assert arsenal.jobs.jobs == {}
    assert not (config.home / "audit.jsonl").exists()


@pytest.mark.parametrize("explicit_wait", [None, 9999])
def test_launch_caps_default_and_explicit_wait(config, monkeypatch, explicit_wait):
    _, arsenal = build_server(replace(config, wait=9999))
    original_wait = arsenal.jobs.wait
    observed = []

    async def observe_wait(job, seconds):
        observed.append(seconds)
        await original_wait(job, 10)

    monkeypatch.setattr(arsenal.jobs, "wait", observe_wait)
    result = asyncio.run(arsenal.launch("true", "run", wait=explicit_wait))
    assert result["status"] == "done"
    assert observed == [110]


def test_job_wait_does_not_cancel_a_running_job(config):
    _, arsenal = build_server(config)

    async def go():
        started = await arsenal.launch("sleep 0.2; echo completed", "run", wait=0)
        immediate = await arsenal.wait_for_job(started["job_id"], 0)
        finished = await arsenal.wait_for_job(started["job_id"], 10)
        repeated = await arsenal.wait_for_job(started["job_id"], 10)
        return immediate, finished, repeated

    immediate, finished, repeated = asyncio.run(go())
    assert immediate["status"] == "running"
    assert finished["status"] == "done"
    assert finished["stdout"].strip() == "completed"
    assert finished == repeated


def test_job_wait_tool_round_trip(config):
    server, arsenal = build_server(config)

    async def go():
        started = await arsenal.launch("sleep 0.1; echo wait-ok", "run", wait=0)
        return await server.call_tool("job_wait", {"job_id": started["job_id"], "seconds": 10})

    assert "wait-ok" in str(asyncio.run(go()))


def test_job_wait_caps_wait_and_rejects_unknown_jobs(config, monkeypatch):
    _, arsenal = build_server(config)
    observed = []
    original_wait = arsenal.jobs.wait

    async def observe_wait(job, seconds):
        observed.append(seconds)
        await original_wait(job, 10)

    async def go():
        started = await arsenal.launch("true", "run", wait=0)
        monkeypatch.setattr(arsenal.jobs, "wait", observe_wait)
        result = await arsenal.wait_for_job(started["job_id"], 9999)
        with pytest.raises(ToolError, match="unknown job_id"):
            await arsenal.wait_for_job("does-not-exist", 0)
        with pytest.raises(ToolError, match="finite, non-negative"):
            await arsenal.wait_for_job(started["job_id"], -1)
        return result

    assert asyncio.run(go())["status"] == "done"
    assert observed == [110]


def test_jobs_of_an_earlier_session_are_reachable_through_the_tools(config):
    _, first = build_server(config)
    started = asyncio.run(first.launch("echo from-before", "run", wait=10))
    server, _ = build_server(config)  # a new session: fresh process, same home

    async def go():
        status = await server.call_tool("job_status", {"job_id": started["job_id"]})
        listed = await server.call_tool("job_list", {"history": 3})
        with pytest.raises(ToolError, match="history must be between"):
            await server.call_tool("job_list", {"history": -1})
        return status, listed

    status, listed = asyncio.run(go())
    assert "from-before" in str(status)
    assert started["job_id"] in str(listed)
