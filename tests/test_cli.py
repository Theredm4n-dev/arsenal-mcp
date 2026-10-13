import asyncio
import json
import os
import signal
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("mcp")
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")

from mcp import ClientSession, StdioServerParameters  # noqa: E402
from mcp.client.stdio import stdio_client  # noqa: E402

SRC = str(Path(__file__).resolve().parents[1] / "src")


def group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    return True


def settle(pgid: int, alive: bool, within: float = 5.0) -> bool:
    """Wait for the group to reach the expected state; the server exits asynchronously."""
    deadline = time.monotonic() + within
    while time.monotonic() < deadline:
        if group_alive(pgid) == alive:
            return True
        time.sleep(0.1)
    return False


@pytest.mark.parametrize("kill_on_exit", ["1", "0"])
def test_closing_the_session_honours_kill_on_exit(tmp_path, kill_on_exit):
    # regression: with ARSENAL_KILL_ON_EXIT=0 a client closing stdin still killed the job
    # (event-loop teardown, then asyncio's subprocess transport on garbage collection)
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "arsenal_mcp"],
        env={
            **os.environ,
            "PYTHONPATH": SRC,
            "ARSENAL_HOME": str(tmp_path / "home"),
            "ARSENAL_KILL_ON_EXIT": kill_on_exit,
        },
    )

    async def session() -> int:
        async with stdio_client(params) as (read, write), ClientSession(read, write) as client:
            await client.initialize()
            result = await client.call_tool("run", {"command": "sleep 300", "wait": 0.2})
            return json.loads(result.content[0].text)["pid"]

    pgid = asyncio.run(asyncio.wait_for(session(), 30))
    try:
        if kill_on_exit == "1":
            assert settle(pgid, alive=False)
        else:
            time.sleep(1.0)  # give a wrongly exiting server time to kill it
            assert group_alive(pgid)
    finally:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
