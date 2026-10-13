"""Job engine: every command runs as a job in its own process group.

The process group is what makes timeouts and cancels honest. Killing only the
direct child (what most wrappers do) leaves pipelines and `&` children alive,
which in a pentest means a scan you think you stopped keeps hitting the target.

Jobs outlive the server that started them on disk. A later server indexes what an
earlier one left unfinished (see D11): still running, or ended with nobody recording it.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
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
LOST = "lost"  # ended while no server supervised it: exit code and end time unknown
UNKNOWN = "unknown"  # left by a version that didn't record enough to tell
JOB_ID = re.compile(r"\d{8}-\d{6}-[0-9a-f]{6}")
POLL_SECONDS = 0.5


def now_iso() -> str:
    """Local time with UTC offset: what a triager needs to match your traffic to their logs."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds") if ts else None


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


def _boot_id() -> str | None:
    """Changes on every boot: a PID recorded in another boot never names the same process."""
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip() or None
    except OSError:
        return None


def _proc_start(pid: int) -> int | None:
    """Start time in clock ticks since boot. With the boot id it pins down one process."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        return int(stat.rsplit(")", 1)[1].split()[19])  # field 22; fields 1-2 precede ")"
    except (OSError, ValueError, IndexError):
        return None


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _write_json(path: Path, data: dict[str, Any], *, exclusive: bool = False) -> bool:
    """Write atomically. exclusive=True succeeds only for the first writer; others get False."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(3)}")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    try:
        if exclusive:
            os.link(tmp, path)  # refuses to replace: two servers can't both close one job
        else:
            os.replace(tmp, path)
    except FileExistsError:
        return False
    finally:
        tmp.unlink(missing_ok=True)
    return True


def _epoch(iso: Any) -> float | None:
    try:
        return datetime.fromisoformat(iso).timestamp()
    except (TypeError, ValueError):
        return None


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
    recovered: bool = False  # loaded from disk: started by an earlier or another server
    identity: dict[str, Any] | None = field(default=None, repr=False)  # process.json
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
    def duration(self) -> float | None:
        if self.ended is None and self.status != RUNNING:
            return None  # ended unobserved: there is no honest end time
        return round((self.ended or time.time()) - self.started, 2)

    @property
    def command_line(self) -> str:
        return self.command if isinstance(self.command, str) else shlex.join(self.command)


class JobManager:
    def __init__(
        self,
        home: Path,
        shell: str,
        *,
        audit: bool = True,
        grace: float = 5.0,
        kill_on_exit: bool = True,
    ) -> None:
        self.home = home
        self.shell = shell
        self.audit = audit
        self.grace = grace
        self.kill_on_exit = kill_on_exit
        self.jobs: dict[str, Job] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        self._boot = _boot_id()
        self._server_start = _proc_start(os.getpid())
        self._legacy_ends: dict[str, dict[str, Any]] | None = None
        (home / "jobs").mkdir(parents=True, exist_ok=True)
        self.recover()

    def get(self, job_id: str) -> Job:
        """A job from this session, or from disk by id: earlier output stays reachable."""
        job = self.jobs.get(job_id)
        if job is None:
            job = self._load(job_id)
            if job is None:
                raise LookupError(f"unknown job_id {job_id!r}")
            self.jobs[job_id] = job
        self._refresh(job)
        return job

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
        if record:
            self._write_identity(job)
        self._audit("start", job)
        task = asyncio.get_running_loop().create_task(self._supervise(job, timeout))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return job

    def _write_identity(self, job: Job) -> None:
        """Enough for a later server to find this group again, and to know if we still own it."""
        assert job.pid is not None
        job.identity = {
            "pid": job.pid,
            "proc_start": _proc_start(job.pid),  # our unreaped child: /proc still has it
            "boot_id": self._boot,
            "server_pid": os.getpid(),
            "server_start": self._server_start,
        }
        try:
            _write_json(job.dir / "process.json", job.identity)
        except OSError as exc:
            log.warning("could not write process.json: %s", exc)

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
            # The event loop is going away (the client closed stdin). Unless the operator asked
            # for jobs to outlive the session, never leave the tree behind, and say so.
            if self.kill_on_exit:
                _signal_group(job.pid, signal.SIGKILL)
                self._finish(job, status="killed_on_exit")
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
        if job.status != RUNNING:
            return job
        job.stop_reason = "cancelled"
        if job.proc is not None:
            await self._terminate(job)
            await job.finished.wait()
        else:
            await self._stop_adopted(job)
        return job

    async def _stop_adopted(self, job: Job) -> None:
        """Stop a group this server didn't spawn, re-checking its identity before every signal."""
        for sig, patience in ((signal.SIGTERM, self.grace), (signal.SIGKILL, 2.0)):
            if job.pid is None or not self._job_alive(job):
                break
            _signal_group(job.pid, sig)
            deadline = time.monotonic() + patience
            while self._job_alive(job) and time.monotonic() < deadline:
                await asyncio.sleep(0.1)
        await self.wait(job, 3.0)  # its owner records the end, or we do if it has none

    async def wait(self, job: Job, seconds: float) -> None:
        """Block until the job ends or `seconds` pass, whichever comes first."""
        if job.finished.is_set() or seconds <= 0:
            return
        if job.proc is None and job.recovered:
            # not our child, so there is no exit to await: watch it instead
            deadline = time.monotonic() + seconds
            while not job.finished.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                await asyncio.sleep(min(POLL_SECONDS, remaining))
                self._refresh(job)
            return
        try:
            await asyncio.wait_for(job.finished.wait(), seconds)
        except TimeoutError:
            pass

    def kill_all_sync(self, grace: float = 1.0) -> int:
        """Last-resort cleanup at interpreter exit, when there is no event loop to await on.

        Only jobs this server spawned: adopted ones were left running on purpose, or still
        belong to another live server.
        """
        running = [j for j in self.jobs.values() if j.status == RUNNING and j.proc is not None]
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
        self._close(job)

    def _close(self, job: Job, *, claim: bool = False) -> None:
        """Persist the outcome, then audit it.

        The result goes first: if the server dies in between, the next one finds the outcome
        instead of inventing another. claim=True (closing someone else's job) lets exactly one
        server record it; the others adopt that record.
        """
        if job.record:
            result = {
                "status": job.status,
                "returncode": job.returncode,
                "ended": _iso(job.ended),
                "ended_epoch": job.ended,
                "duration_s": job.duration,
                "error": job.error,
                "recovered": job.recovered,
            }
            try:
                if not _write_json(job.dir / "result.json", result, exclusive=claim):
                    self._apply_result(job, _read_json(job.dir / "result.json") or {})
                    job.finished.set()
                    return
            except OSError as exc:
                log.warning("could not write result.json: %s", exc)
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
            if job.recovered:
                rec["recovered"] = True
        if job.error:
            rec["error"] = job.error
        try:
            with (self.home / "audit.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError as exc:
            log.warning("could not write audit log: %s", exc)

    # --- jobs from earlier servers -------------------------------------------------------

    def recover(self) -> None:
        """Index what earlier servers left unfinished: still running, or ended unrecorded."""
        for job_dir in sorted((self.home / "jobs").iterdir()):
            if (
                job_dir.name in self.jobs
                or (job_dir / "result.json").exists()
                or not (job_dir / "process.json").exists()
            ):
                continue
            job = self._load(job_dir.name)
            if job is not None:
                self.jobs[job.id] = job
                self._refresh(job)

    def _load(self, job_id: str) -> Job | None:
        if not JOB_ID.fullmatch(job_id):  # also keeps model-supplied ids inside jobs/
            return None
        job_dir = self.home / "jobs" / job_id
        meta = _read_json(job_dir / "command.json")
        if meta is None:
            return None
        command = meta.get("command", "")
        if isinstance(command, list):
            command = [str(part) for part in command]
        elif not isinstance(command, str):
            command = str(command)
        started_iso = str(meta.get("started") or "")
        job = Job(
            id=job_id,
            tool=str(meta.get("tool") or "?"),
            command=command,
            cwd=str(meta.get("cwd") or ""),
            dir=job_dir,
            started=_epoch(started_iso) or (job_dir / "command.json").stat().st_mtime,
            started_iso=started_iso,
            recovered=True,
        )
        job.identity = _read_json(job_dir / "process.json")
        if job.identity is not None and isinstance(job.identity.get("pid"), int):
            job.pid = job.identity["pid"]
        result = _read_json(job_dir / "result.json")
        if result is not None:
            self._apply_result(job, result)
            job.finished.set()
        elif job.identity is None:
            self._apply_legacy(job)
            job.finished.set()
        return job  # unfinished with an identity: _refresh decides whether it still runs

    def _apply_result(self, job: Job, result: dict[str, Any]) -> None:
        job.status = str(result.get("status") or UNKNOWN)
        returncode = result.get("returncode")
        job.returncode = returncode if isinstance(returncode, int) else None
        ended = result.get("ended_epoch")
        job.ended = float(ended) if isinstance(ended, (int, float)) else None
        if result.get("error"):
            job.error = str(result["error"])

    def _apply_legacy(self, job: Job) -> None:
        """Older versions wrote no result.json: the audit log is the only record of the end."""
        if self._legacy_ends is None:
            self._legacy_ends = {}
            try:
                with (self.home / "audit.jsonl").open(encoding="utf-8") as f:
                    for line in f:
                        try:
                            rec = json.loads(line)
                        except ValueError:
                            continue
                        if isinstance(rec, dict) and rec.get("event") == "end":
                            self._legacy_ends[str(rec.get("job_id"))] = rec
            except OSError:
                pass
        end = self._legacy_ends.get(job.id)
        if end is None:
            job.status = UNKNOWN
            return
        duration = end.get("duration_s")
        self._apply_result(job, {
            "status": end.get("status"),
            "returncode": end.get("returncode"),
            "ended_epoch": job.started + duration if isinstance(duration, (int, float)) else None,
            "error": end.get("error"),
        })

    def _refresh(self, job: Job) -> None:
        """Re-evaluate a job another server started: it may have ended or lost its supervisor."""
        if job.finished.is_set() or job.proc is not None or not job.recovered:
            return
        result = _read_json(job.dir / "result.json")
        if result is not None:
            self._apply_result(job, result)
            job.finished.set()
            return
        if self._job_alive(job) or self._owner_alive(job):
            return  # still running, or its own server is about to record the end
        job.status = job.stop_reason or LOST
        job.ended = None
        self._close(job, claim=True)

    def _job_alive(self, job: Job) -> bool:
        """True only when the group provably is the one this job started."""
        ident = job.identity or {}
        pid, start = ident.get("pid"), ident.get("proc_start")
        if not isinstance(pid, int) or pid <= 1 or pid == os.getpgrp() or start is None:
            return False
        if self._boot is None or ident.get("boot_id") != self._boot:
            return False  # rebooted, or no way to tell: that PID now means something else
        current = _proc_start(pid)
        if current is not None and current != start:
            return False  # PID reused by an unrelated process
        # Leader alive, or gone while its group lives on. Linux doesn't hand out a PID that is
        # still in use as a process group ID, so a live group with this ID is still ours.
        return _group_alive(pid)

    def _owner_alive(self, job: Job) -> bool:
        ident = job.identity or {}
        pid, start = ident.get("server_pid"), ident.get("server_start")
        if not isinstance(pid, int) or start is None:
            return False
        if self._boot is None or ident.get("boot_id") != self._boot:
            return False
        return _proc_start(pid) == start

    # --- reporting ------------------------------------------------------------------------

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
            "recovered": job.recovered,
            **self.output_activity(job),
        }
        if job.error:
            snap["error"] = job.error
        if job.status == RUNNING:
            if job.recovered:
                snap["supervisor"] = "another server" if self._owner_alive(job) else "none"
            snap["hint"] = "still running: use job_wait / job_output, or stop it with job_cancel"
        elif job.status == LOST:
            snap["note"] = "ended while no server supervised it: exit code and end time unknown"
        elif job.status == UNKNOWN:
            snap["note"] = "left by an older version without a record of how it ended"
        return snap

    def summary(self, history: int = 0) -> list[dict[str, Any]]:
        """This session's jobs plus adopted ones; history=N adds N earlier jobs from disk."""
        for job in list(self.jobs.values()):
            self._refresh(job)
        jobs = list(self.jobs.values())
        if history > 0:
            names = sorted(p.name for p in (self.home / "jobs").iterdir() if p.is_dir())
            earlier = [n for n in names if n not in self.jobs][-history:]
            for name in earlier:
                job = self._load(name)
                if job is not None:
                    self._refresh(job)
                    jobs.append(job)
        return [
            {
                "job_id": j.id,
                "tool": j.tool,
                "status": j.status,
                "returncode": j.returncode,
                "started": j.started_iso,
                "duration_s": j.duration,
                "command": j.command_line[:200],
                "recovered": j.recovered,
            }
            for j in sorted(jobs, key=lambda j: j.id)
        ]
