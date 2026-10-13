import asyncio
import hashlib
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import pytest

from arsenal_mcp.jobs import JobManager, _boot_id, _proc_start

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


# --- jobs left behind by an earlier server --------------------------------------------------


def audit_ends(home: Path) -> list[dict]:
    lines = (home / "audit.jsonl").read_text().splitlines()
    return [r for r in map(json.loads, lines) if r["event"] == "end"]


def earlier_job(home: Path, *, pid: int, proc_start: int, boot_id: str | None = None) -> str:
    """Lay out a job dir the way a server that has since died would have left it."""
    job_id = f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"
    job_dir = home / "jobs" / job_id
    job_dir.mkdir(parents=True)
    started = datetime.now().astimezone().isoformat(timespec="seconds")
    meta = {"tool": "run", "command": "sleep 300", "cwd": str(home), "started": started}
    (job_dir / "command.json").write_text(json.dumps(meta))
    (job_dir / "stdout.log").write_bytes(b"partial\n")
    (job_dir / "stderr.log").write_bytes(b"")
    identity = {
        "pid": pid,
        "proc_start": proc_start,
        "boot_id": boot_id or _boot_id(),
        "server_pid": os.getpid(),
        "server_start": -1,  # never matches: that server is gone
    }
    (job_dir / "process.json").write_text(json.dumps(identity))
    return job_id


def leaderless_group() -> tuple[int, int]:
    """A group whose leader already exited, like a scan still running after its server died."""
    p = subprocess.Popen(
        [SHELL, "-c", "sleep 300 >/dev/null 2>&1 & echo $!"],
        stdout=subprocess.PIPE,
        start_new_session=True,
        text=True,
    )
    child = int(p.stdout.readline())
    p.wait()
    return p.pid, child


def kill_group(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def test_orphan_of_a_dead_server_is_adopted_and_can_be_cancelled(tmp_path):
    home = tmp_path / "home"
    pgid, child = leaderless_group()
    try:
        job_id = earlier_job(home, pid=pgid, proc_start=0)
        mgr = JobManager(home, SHELL, grace=1.0)
        job = mgr.jobs[job_id]
        snap = mgr.snapshot(job, 1000)
        assert snap["status"] == "running" and snap["recovered"] is True
        assert snap["supervisor"] == "none"
        assert snap["stdout"] == "partial\n"

        assert mgr.kill_all_sync() == 0  # not ours to stop on exit
        assert not gone(child, within=0.3)

        asyncio.run(mgr.cancel(job_id))
        assert job.status == "cancelled"
        assert gone(child)
        [end] = audit_ends(home)
        assert end["status"] == "cancelled" and end["recovered"] is True
    finally:
        kill_group(pgid)


def test_job_that_ended_unsupervised_is_recorded_once_as_lost(tmp_path):
    home = tmp_path / "home"
    finished = subprocess.Popen(["true"])
    finished.wait()
    job_id = earlier_job(home, pid=finished.pid, proc_start=12345)

    job = JobManager(home, SHELL).jobs[job_id]
    assert job.status == "lost"
    assert job.returncode is None and job.duration is None
    JobManager(home, SHELL)  # a second server must not record it again

    [end] = audit_ends(home)
    assert end["job_id"] == job_id and end["status"] == "lost" and end["recovered"] is True
    assert end["stdout_sha256"] == hashlib.sha256(b"partial\n").hexdigest()


@pytest.mark.parametrize("boot_id, start_offset", [("another-boot", 0), (None, 1)])
def test_unrelated_process_reusing_a_recorded_pid_is_never_signalled(
    tmp_path, boot_id, start_offset
):
    # after a reboot, or once the PID is recycled, the recorded PID names someone else
    victim = subprocess.Popen(["sleep", "300"], start_new_session=True)
    try:
        start = _proc_start(victim.pid)
        job_id = earlier_job(
            tmp_path / "home", pid=victim.pid, proc_start=start + start_offset, boot_id=boot_id
        )
        mgr = JobManager(tmp_path / "home", SHELL, grace=0.5)
        assert mgr.jobs[job_id].status == "lost"
        asyncio.run(mgr.cancel(job_id))
        assert victim.poll() is None
    finally:
        victim.kill()
        victim.wait()


def test_job_of_another_live_server_is_shown_and_its_owner_records_the_end(tmp_path):
    home = tmp_path / "home"
    owner = JobManager(home, SHELL, grace=1.0)

    async def go():
        job = await owner.start("sleep 300", "test", cwd=home)
        await asyncio.sleep(0.2)
        other = JobManager(home, SHELL, grace=1.0)
        seen = other.get(job.id)
        first = other.snapshot(seen, 100)
        await owner.cancel(job.id)
        await other.wait(seen, 5)
        return first, seen

    first, seen = asyncio.run(go())
    assert first["status"] == "running" and first["supervisor"] == "another server"
    assert seen.status == "cancelled"
    [end] = audit_ends(home)
    assert "recovered" not in end


def test_finished_jobs_of_earlier_sessions_stay_readable(tmp_path):
    home = tmp_path / "home"
    job, _ = run_job(JobManager(home, SHELL), "echo kept")

    later = JobManager(home, SHELL)
    assert later.summary() == []  # finished jobs don't clutter the session list
    assert [j["job_id"] for j in later.summary(history=5)] == [job.id]
    old = later.get(job.id)
    assert old.recovered and old.status == "done" and old.returncode == 0
    assert later.snapshot(old, 100)["stdout"].strip() == "kept"


def test_jobs_from_older_versions_fall_back_to_the_audit_log(tmp_path):
    home = tmp_path / "home"
    job, _ = run_job(JobManager(home, SHELL), "echo old")
    for name in ("process.json", "result.json"):  # what earlier versions left on disk
        (job.dir / name).unlink()

    assert JobManager(home, SHELL).get(job.id).status == "done"
    (home / "audit.jsonl").unlink()
    later = JobManager(home, SHELL)
    assert later.get(job.id).status == "unknown"
    assert later.get(job.id).duration is None


@pytest.mark.parametrize("bad", ["../../etc", "nope", "20260101-000000-abcdef/..", ""])
def test_job_ids_from_the_client_cannot_leave_the_jobs_dir(mgr, bad):
    with pytest.raises(LookupError, match="unknown job_id"):
        mgr.get(bad)


@pytest.mark.parametrize("kill_on_exit", [True, False])
def test_loop_teardown_honours_kill_on_exit(tmp_path, kill_on_exit):
    # regression: the end of asyncio.run() (a client closing stdin) killed jobs even with
    # ARSENAL_KILL_ON_EXIT=0, and recorded nothing when it did
    home = tmp_path / "home"
    mgr = JobManager(home, SHELL, kill_on_exit=kill_on_exit)

    async def go():
        job = await mgr.start("sleep 300", "test", cwd=home)
        await asyncio.sleep(0.2)
        return job

    job = asyncio.run(go())
    try:
        if kill_on_exit:
            assert gone(job.pid)
            assert job.status == "killed_on_exit"
            assert [e["status"] for e in audit_ends(home)] == ["killed_on_exit"]
        else:
            assert not gone(job.pid, within=0.3)
            assert job.status == "running"
            assert JobManager(home, SHELL).jobs[job.id].status == "running"
    finally:
        kill_group(job.pid)
        try:
            os.waitpid(job.pid, 0)
        except ChildProcessError:
            pass
