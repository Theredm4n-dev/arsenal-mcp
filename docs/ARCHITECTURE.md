# Architecture

arsenal-mcp is a small **layered monolith**: one process, one package, four layers with
dependencies pointing inward. Nothing fancy on purpose. The hard parts are process control
and output handling, not distribution.

```
 MCP client (Claude Code, Codex, ...)
        │  JSON-RPC over stdio (usually tunnelled through SSH)
        ▼
┌─────────────────────────────────────────────┐
│ cli.py      entry point, signals, shutdown   │  interface
│ server.py   FastMCP tools → Arsenal methods  │
├─────────────────────────────────────────────┤
│ jobs.py     process groups, timeouts, audit  │  core (knows nothing about MCP)
│ output.py   ANSI/\r cleanup, caps, paging    │
├─────────────────────────────────────────────┤
│ catalog.py + tools.toml   tool shortcuts     │  data / configuration
│ config.py                 ARSENAL_* env vars │
└─────────────────────────────────────────────┘
        │ fork/exec (own session + process group, stdin=/dev/null)
        ▼
   nmap, ffuf, bash -c "...", ...  → stdout.log / stderr.log in the job dir
```

## Request flow

1. The client calls a tool (`run`, `nmap`, ...). `server.py` turns it into a command:
   a string for `run` (goes through the shell), an argv list for shortcuts (no shell).
2. `JobManager.start` creates `<home>/jobs/<id>/`, writes `command.json`, appends a `start`
   record to `audit.jsonl`, and spawns the process in a **new session** with its output
   redirected **straight to files**.
3. A supervisor task waits for exit or timeout. On timeout or cancel it signals the whole
   **process group** (SIGTERM, grace, SIGKILL), then sweeps leftovers, then writes the `end`
   audit record with exit code and SHA-256 of both output files.
4. The tool call waits up to `wait` seconds. If the job is done, the result is returned.
   Otherwise the client gets `status: running` and a `job_id` to poll.
5. When the session ends (stdin EOF, SIGTERM, SIGHUP), running jobs are killed unless
   `ARSENAL_KILL_ON_EXIT=0`.

## Decisions

Each one records the problem, the choice, and what we gave up.

**D1: Single stdio process instead of client + HTTP API.**
The upstream design ran a Flask API on `localhost:5000` and an MCP client that called it.
Behind SSH that hop added an unauthenticated port, reachable through DNS rebinding from any
browser on the box, and gave nothing back. *Trade-off:* no remote HTTP transport. If one
is ever added, it must validate `Host` and require a token.

**D2: Process group per job.**
Killing only the direct child left pipelines and `&` children running after a "timeout".
*Trade-off:* a command that backgrounds something with `&` has that child stopped when the
command returns. Long-lived things should run as their own job.

**D3: Output to files, not pipes.**
No reader threads, no deadlocks, no unbounded memory, and a grandchild holding a pipe
can't keep a job open. The files double as evidence. *Trade-off:* disk usage grows. Jobs
are never auto-deleted.

**D4: stdin is `/dev/null` for every child.**
Our own stdin is the MCP protocol stream. A child that reads stdin would corrupt the session.

**D5: Async tools.**
FastMCP runs sync tools inside the event loop, so one long scan would freeze the session.
Every tool here is `async`.

**D6: Shortcuts are data (TOML), `run` is the escape hatch.**
Shortcuts give models discoverable names and low-noise defaults. Users extend them without
touching code. Anything else installed on the box is reachable through `run`.

**D7: The operator decides; the server doesn't police.**
There are no allowlists or blocked tools. The safeguards that do exist protect the operator
from *others* (no listener, process isolation, honest kills), not from themselves. Optional
guardrails, if ever added, are opt-in.

**D8: Audit log as evidence.**
Every job is logged with a local timestamp including its UTC offset, the exact command,
exit code and output hashes, so findings can be tied to precise requests.

**D9: Call waiting and job lifetime are separate.**
The MCP layer validates and caps waits at 110 seconds before starting a job. `job_wait`
uses the same cap and waits on the existing completion event. It never starts a shell or
cancels a job merely because its wait expires. The core supervisor still owns the job's
timeout. *Trade-off:* clients with shorter deadlines must request a smaller wait.

**D10: Report activity without inventing progress.**
Snapshots use the output files' sizes and latest nonempty modification time, alongside PID
and elapsed time. No sampler processes or unbounded output reads are needed. *Trade-off:*
buffered/silent tools may be working without observable output. These fields are not a
heartbeat or a completion percentage. They are observations of mutable local files, not
authenticated telemetry.

**D11: Jobs outlive the server's memory.**
A reconnect or crash used to hide every earlier job, even though its logs were still on disk.
Each job now writes `process.json` (PID, process start time, boot ID, and the same for the
server that owns it) and, when it ends, `result.json` before the audit `end` record. A new
server indexes unfinished jobs at startup and loads any other job by ID on demand. A recovered
group counts as alive only if the boot ID matches and the PID still has the recorded start
time (or has exited while its group lives on: Linux does not reuse a PID still serving as a
process group ID). Anything unverifiable is never signalled. A job whose server is gone and
that ended unobserved is closed as `lost` with no exit code or end time; an atomic exclusive
write of `result.json` lets exactly one server record it. Jobs of another live server are
shown, but that server records their end. `ARSENAL_KILL_ON_EXIT` applies only to jobs the
exiting server spawned, on every exit path: stdin EOF tears down the event loop, which cancels
the supervisors, and they kill (and record) their group only when the flag is on. *Trade-off:* Linux `/proc` only; the job ID format is validated
before touching the filesystem; output of adopted jobs has no exit code.

## Testing strategy

- `tests/test_jobs.py`: engine behaviour against real processes, including the regression
  tests for orphaned children (timeout, cancel, leftovers, session exit) and for jobs left
  behind by an earlier server (adoption, `lost`, PID reuse, reboot, a second live server).
- `tests/test_output.py`, `tests/test_catalog.py`: pure functions.
- `tests/test_server.py`: tool registration and an end-to-end `call_tool`.
- POSIX only. Process groups don't exist on Windows, so tests run on Linux.
