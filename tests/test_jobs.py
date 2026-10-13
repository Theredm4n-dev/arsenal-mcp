import asyncio
import hashlib
import json
import shutil
import sys
import time
from pathlib import Path

import pytest

from arsenal_mcp.jobs import JobManager

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")

SHELL = shutil.which("bash") or "/bin/sh"


@pytest.fixture
def mgr(tmp_path: Path) -> JobManager:
    return JobManager(tmp_path / "home", SHELL, grace=1.0)


def gone(pid: int, within: float = 3.0) -> bool:
    """True once pid no longer exists (zombies awaiting reaping count as gone)."""
    deadline = time.monotonic() + within
    while time.monotonic() < deadline:
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except (FileNotFoundError, ProcessLookupError):
            return True
        if state == "Z":
            return True
        time.sleep(0.05)
    return False


def run_job(mgr: JobManager, command, *, wait: float = 15, **kw):
    async def go():
        job = await mgr.start(command, "test", cwd=kw.pop("cwd", mgr.home), **kw)
        await mgr.wait(job, wait)
        return job, mgr.snapshot(job, 1000)

    return asyncio.run(go())


def test_shell_command_captures_streams_and_exit_code(mgr):
    job, snap = run_job(mgr, "echo hello; echo oops >&2; exit 3")
    assert snap["status"] == "failed"
    assert snap["returncode"] == 3
    assert snap["stdout"].strip() == "hello"
    assert "oops" in snap["stderr"]


def test_argv_is_not_shell_parsed(mgr):
    _, snap = run_job(mgr, ["printf", "%s", "a;b $HOME"])
    assert snap["status"] == "done"
    assert snap["stdout"] == "a;b $HOME"


def test_children_never_read_our_stdin(mgr):
    # our stdin is the MCP protocol stream; `cat` must see EOF, not hang or eat it
    _, snap = run_job(mgr, "cat", wait=5)
    assert snap["status"] == "done"


def test_timeout_kills_the_whole_tree(mgr, tmp_path):
    # regression: the shell got killed but its children kept running
    pidfile = tmp_path / "child.pid"
    _, snap = run_job(mgr, f"sleep 300 & echo $! > {pidfile}; wait", timeout=1)
    assert snap["status"] == "timeout"
    assert gone(int(pidfile.read_text()))


def test_cancel_kills_the_whole_tree(mgr, tmp_path):
    pidfile = tmp_path / "child.pid"

    async def go():
        job = await mgr.start(f"sleep 300 & echo $! > {pidfile}; wait", "test", cwd=mgr.home)
        await asyncio.sleep(0.5)
        await mgr.cancel(job.id)
        return job

    job = asyncio.run(go())
    assert job.status == "cancelled"
    assert gone(int(pidfile.read_text()))


def test_backgrounded_leftovers_are_stopped_when_command_returns(mgr, tmp_path):
    pidfile = tmp_path / "child.pid"
    started = time.monotonic()
    _, snap = run_job(mgr, f"sleep 300 & echo $! > {pidfile}; echo started")
    assert snap["status"] == "done"
    assert time.monotonic() - started < 10
    assert gone(int(pidfile.read_text()))


def test_wait_hands_back_a_running_job_that_keeps_going(mgr):
    async def go():
        job = await mgr.start("sleep 1; echo late", "test", cwd=mgr.home)
        await mgr.wait(job, 0.1)
        first = mgr.snapshot(job, 1000)
        await mgr.wait(job, 10)
        return first, mgr.snapshot(job, 1000)

    first, last = asyncio.run(go())
    assert first["status"] == "running" and "hint" in first
    assert last["status"] == "done"
    assert last["stdout"].strip() == "late"


def test_missing_binary_fails_cleanly(mgr):
    _, snap = run_job(mgr, ["arsenal-no-such-binary-xyz"])
    assert snap["status"] == "failed"
    assert "error" in snap


def test_missing_cwd_fails_cleanly(mgr, tmp_path):
    _, snap = run_job(mgr, "true", cwd=tmp_path / "nope")
    assert snap["status"] == "failed"
    assert "working directory" in snap["error"]


def test_audit_log_records_start_and_end_with_output_hash(mgr):
    job, _ = run_job(mgr, "echo hi")
    lines = [json.loads(x) for x in (mgr.home / "audit.jsonl").read_text().splitlines()]
    assert [x["event"] for x in lines] == ["start", "end"]
    end = lines[1]
    assert end["job_id"] == job.id and end["status"] == "done"
    assert end["stdout_sha256"] == hashlib.sha256(b"hi\n").hexdigest()
    assert end["ts"][-6] in "+-"  # timestamp carries its UTC offset


def test_job_dir_exposed_to_command(mgr):
    job, _ = run_job(mgr, 'echo data > "$ARSENAL_JOB_DIR/out.txt"')
    assert (job.dir / "out.txt").read_text() == "data\n"
    assert json.loads((job.dir / "command.json").read_text())["tool"] == "test"


def test_large_output_is_truncated_but_keeps_the_tail(mgr):
    _, snap = run_job(mgr, "seq 1 200000")
    assert snap["truncated"] is True
    assert len(snap["stdout"]) < 1200
    assert snap["stdout"].rstrip().endswith("200000")


def test_kill_all_sync_stops_running_jobs(mgr, tmp_path):
    pidfile = tmp_path / "child.pid"

    async def go():
        job = await mgr.start(f"sleep 300 & echo $! > {pidfile}; wait", "test", cwd=mgr.home)
        await asyncio.sleep(0.5)
        return job, mgr.kill_all_sync()

    job, killed = asyncio.run(go())
    assert killed == 1
    assert job.status == "killed_on_exit"
    assert gone(int(pidfile.read_text()))


def test_unrecorded_jobs_stay_out_of_registry_and_audit(mgr):
    job, snap = run_job(mgr, "true", record=False)
    assert snap["status"] == "done"
    assert job.id not in mgr.jobs
    assert not (mgr.home / "audit.jsonl").exists()
    shutil.rmtree(job.dir)


def test_activity_reports_both_streams_and_keeps_finished_values_stable(mgr):
    job, snap = run_job(mgr, "printf hello; printf err >&2")
    assert snap["pid"] == job.pid
    assert snap["stdout_bytes"] == 5
    assert snap["stderr_bytes"] == 3
    assert snap["last_output_at"][-6] in "+-"
    assert snap["output_idle_s"] >= 0
    assert mgr.snapshot(job, 1000) == snap


def test_activity_does_not_invent_output_for_a_silent_running_job(mgr):
    async def go():
        job = await mgr.start("sleep 0.2", "test", cwd=mgr.home)
        snap = mgr.snapshot(job, 1000)
        await mgr.wait(job, 10)
        return snap

    snap = asyncio.run(go())
    assert snap["status"] == "running"
    assert snap["stdout_bytes"] == snap["stderr_bytes"] == 0
    assert snap["last_output_at"] is None
    assert snap["output_idle_s"] is None


def test_activity_still_reports_bytes_when_output_is_truncated(mgr):
    _, snap = run_job(mgr, [sys.executable, "-c", "print('x' * 10000, end='')"])
    assert snap["truncated"] is True
    assert snap["stdout_bytes"] == 10000
    assert len(snap["stdout"]) < snap["stdout_bytes"]
