"""Job engine: every command runs as a job in its own process group.

The process group is what makes timeouts and cancels honest. Killing only the
direct child (what most wrappers do) leaves pipelines and `&` children alive,
which in a pentest means a scan you think you stopped keeps hitting the target.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import secrets
import shlex
import signal
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .output import excerpt

log = logging.getLogger(__name__)

RUNNING = "running"


def now_iso() -> str:
    """Local time with UTC offset: what a triager needs to match your traffic to their logs."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _signal_group(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _digest(path: Path) -> tuple[int, str]:
    sha = hashlib.sha256()
    size = 0
    try:
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                sha.update(chunk)
                size += len(chunk)
    except FileNotFoundError:
        pass
    return size, sha.hexdigest()


@dataclass(eq=False)
class Job:
    id: str
    tool: str
    command: str | list[str]
    cwd: str
    dir: Path
    record: bool = True
    started: float = field(default_factory=time.time)
    started_iso: str = field(default_factory=now_iso)
    status: str = RUNNING
    returncode: int | None = None
    error: str | None = None
    ended: float | None = None
    pid: int | None = None
    proc: asyncio.subprocess.Process | None = field(default=None, repr=False)
    finished: asyncio.Event = field(default_factory=asyncio.Event, repr=False)
    stop_reason: str | None = field(default=None, repr=False)

    @property
    def stdout_path(self) -> Path:
        return self.dir / "stdout.log"

    @property
    def stderr_path(self) -> Path:
        return self.dir / "stderr.log"

    @property
    def duration(self) -> float:
        return round((self.ended or time.time()) - self.started, 2)

    @property
    def command_line(self) -> str:
        return self.command if isinstance(self.command, str) else shlex.join(self.command)


class JobManager:
    def __init__(self, home: Path, shell: str, *, audit: bool = True, grace: float = 5.0) -> None:
        self.home = home
        self.shell = shell
        self.audit = audit
        self.grace = grace
        self.jobs: dict[str, Job] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        (home / "jobs").mkdir(parents=True, exist_ok=True)

    def get(self, job_id: str) -> Job:
        try:
            return self.jobs[job_id]
        except KeyError:
            raise LookupError(f"unknown job_id {job_id!r}") from None

    async def start(
        self,
        command: str | list[str],
        tool: str,
        *,
        cwd: Path,
        timeout: float = 0,
        record: bool = True,
    ) -> Job:
        """Spawn a command and return at once; it is supervised in the background.

        A string runs through the shell; a list runs as-is (no shell parsing).
        record=False keeps the job out of the registry and the audit log.
        """
        job_id = f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"
        if record:
            job_dir = self.home / "jobs" / job_id
            job_dir.mkdir(parents=True)
        else:
            job_dir = Path(tempfile.mkdtemp(prefix="arsenal-"))
        job = Job(id=job_id, tool=tool, command=command, cwd=str(cwd), dir=job_dir, record=record)
        if record:
            self.jobs[job_id] = job
            meta = {"tool": tool, "command": command, "cwd": job.cwd, "started": job.started_iso}
            (job_dir / "command.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

        argv = [self.shell, "-c", command] if isinstance(command, str) else list(command)
        env = {**os.environ, "NO_COLOR": "1", "TERM": "dumb", "ARSENAL_JOB_DIR": str(job_dir)}
        try:
            if not cwd.is_dir():
                raise FileNotFoundError(f"working directory does not exist: {cwd}")
            with job.stdout_path.open("wb") as out, job.stderr_path.open("wb") as err:
                # Output goes straight to files: no pipes to drain, nothing to deadlock, and a
                # backgrounded grandchild can't hold the job open.
                # stdin is /dev/null because our own stdin is the MCP protocol stream.
                job.proc = await asyncio.create_subprocess_exec(
                    *argv,
                    cwd=cwd,
                    env=env,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=out,
                    stderr=err,
                    start_new_session=True,
                )
        except OSError as exc:
            job.error = str(exc)
            self._audit("start", job)
            self._finish(job, status="failed")
            return job

        job.pid = job.proc.pid  # start_new_session: the child leads a group with pgid == pid
        self._audit("start", job)
        task = asyncio.get_running_loop().create_task(self._supervise(job, timeout))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return job

    async def _supervise(self, job: Job, timeout: float) -> None:
        assert job.proc is not None and job.pid is not None
        try:
            if timeout and timeout > 0:
                await asyncio.wait_for(job.proc.wait(), timeout)
            else:
                await job.proc.wait()
        except TimeoutError:
            job.stop_reason = job.stop_reason or "timeout"
            await self._terminate(job)
        except asyncio.CancelledError:
            # the event loop is going away: never leave the tree behind
            _signal_group(job.pid, signal.SIGKILL)
            raise
        await self._sweep(job.pid)
        self._finish(job)

    async def _terminate(self, job: Job) -> None:
        assert job.proc is not None and job.pid is not None
        _signal_group(job.pid, signal.SIGTERM)
        try:
            await asyncio.wait_for(job.proc.wait(), self.grace)
        except TimeoutError:
            _signal_group(job.pid, signal.SIGKILL)
            await job.proc.wait()

    async def _sweep(self, pgid: int) -> None:
        """Stop whatever the job left running in its group after the main process exited."""
        if not _group_alive(pgid):
            return
        _signal_group(pgid, signal.SIGTERM)
        for _ in range(20):
            await asyncio.sleep(0.1)
            if not _group_alive(pgid):
                return
        _signal_group(pgid, signal.SIGKILL)

    async def cancel(self, job_id: str) -> Job:
        job = self.get(job_id)
        if job.status == RUNNING and job.proc is not None:
            job.stop_reason = "cancelled"
            await self._terminate(job)
            await job.finished.wait()
        return job

    async def wait(self, job: Job, seconds: float) -> None:
        """Block until the job ends or `seconds` pass, whichever comes first."""
        if job.finished.is_set() or seconds <= 0:
            return
        try:
            await asyncio.wait_for(job.finished.wait(), seconds)
        except TimeoutError:
            pass

    def kill_all_sync(self, grace: float = 1.0) -> int:
        """Last-resort cleanup at interpreter exit, when there is no event loop to await on."""
        running = [j for j in self.jobs.values() if j.status == RUNNING and j.pid]
        for job in running:
            _signal_group(job.pid, signal.SIGTERM)
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline:
            for job in running:
                try:  # reap our direct child so it stops counting as a live group member
                    os.waitpid(job.pid, os.WNOHANG)
                except ChildProcessError:
                    pass
            if not any(_group_alive(j.pid) for j in running):
                break
            time.sleep(0.05)
        for job in running:
            _signal_group(job.pid, signal.SIGKILL)
            self._finish(job, status="killed_on_exit")
        return len(running)

    def _finish(self, job: Job, status: str | None = None) -> None:
        if job.finished.is_set():
            return
        job.ended = time.time()
        if job.proc is not None and job.proc.returncode is not None:
            job.returncode = job.proc.returncode
        job.status = status or job.stop_reason or ("done" if job.returncode == 0 else "failed")
        self._audit("end", job)
        job.finished.set()

    def _audit(self, event: str, job: Job) -> None:
        if not (self.audit and job.record):
            return
        rec: dict[str, Any] = {"ts": now_iso(), "event": event, "job_id": job.id, "tool": job.tool}
        if event == "start":
            rec.update(command=job.command, cwd=job.cwd, pid=job.pid)
        else:
            out_bytes, out_sha = _digest(job.stdout_path)
            err_bytes, err_sha = _digest(job.stderr_path)
            rec.update(
                status=job.status,
                returncode=job.returncode,
                duration_s=job.duration,
                stdout_bytes=out_bytes,
                stdout_sha256=out_sha,
                stderr_bytes=err_bytes,
                stderr_sha256=err_sha,
            )
        if job.error:
            rec["error"] = job.error
        try:
            with (self.home / "audit.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError as exc:
            log.warning("could not write audit log: %s", exc)

    def output_activity(self, job: Job) -> dict[str, Any]:
        """Report observable file activity; silent/buffered tools may still be working."""
        sizes = {}
        writes = []
        for stream, path in (("stdout", job.stdout_path), ("stderr", job.stderr_path)):
            try:
                stat = path.stat()
            except FileNotFoundError:
                sizes[f"{stream}_bytes"] = 0
                continue
            sizes[f"{stream}_bytes"] = stat.st_size
            if stat.st_size:
                writes.append(stat.st_mtime)
        last_write = max(writes) if writes else None
        observed_at = job.ended if job.ended is not None else time.time()
        return {
            **sizes,
            "last_output_at": (
                datetime.fromtimestamp(last_write).astimezone().isoformat(timespec="seconds")
                if last_write is not None else None
            ),
            "output_idle_s": (
                round(max(0.0, observed_at - last_write), 2) if last_write is not None else None
            ),
        }

    def snapshot(self, job: Job, limit: int) -> dict[str, Any]:
        stdout, cut_out = excerpt(job.stdout_path, limit)
        stderr, cut_err = excerpt(job.stderr_path, max(limit // 2, 1) if limit > 0 else 0)
        snap: dict[str, Any] = {
            "job_id": job.id,
            "tool": job.tool,
            "status": job.status,
            "pid": job.pid,
            "returncode": job.returncode,
            "started": job.started_iso,
            "duration_s": job.duration,
            "command": job.command_line,
            "stdout": stdout,
            "stderr": stderr,
            "truncated": cut_out or cut_err,
            "job_dir": str(job.dir),
            **self.output_activity(job),
        }
        if job.error:
            snap["error"] = job.error
        if job.status == RUNNING:
            snap["hint"] = "still running: use job_wait / job_output, or stop it with job_cancel"
        return snap

    def summary(self) -> list[dict[str, Any]]:
        return [
            {
                "job_id": j.id,
                "tool": j.tool,
                "status": j.status,
                "returncode": j.returncode,
                "started": j.started_iso,
                "duration_s": j.duration,
                "command": j.command_line[:200],
            }
            for j in self.jobs.values()
        ]
