<h1 align="center">
  <img src="docs/assets/banner.svg" width="100%" alt="arsenal-mcp: an MCP session where the AI starts an nmap job, waits on it with job_wait and gets the result recorded in audit.jsonl">
</h1>

<p align="center">
  <a href="https://github.com/Theredm4n-dev/arsenal-mcp/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Theredm4n-dev/arsenal-mcp/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&amp;logoColor=white">
  <img alt="Transport: MCP over stdio" src="https://img.shields.io/badge/MCP-stdio-6e40c9">
  <img alt="Platform: Linux" src="https://img.shields.io/badge/platform-Linux-FCC624?logo=linux&amp;logoColor=black">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-3fb950"></a>
</p>

**Plug any AI into a full offensive-security workstation.** Claude, Codex, Gemini, Cursor, a
local model: if it speaks [MCP](https://modelcontextprotocol.io), it gets a real shell on your
Kali / Parrot / any Linux box, long-running jobs, clean output and an evidence log.

No allowlists, no blocked tools, no "are you sure?". The project doesn't decide what you may
test. Your program's rules and the law do. You're the operator.

> [!WARNING]
> Your AI gets a real shell. Anything it reads from a target (pages, banners, DNS records,
> file contents) can carry instructions aimed at the model. Run arsenal-mcp on a disposable VM
> or VPS with a snapshot, never on your daily machine, and remember that your MCP client's
> approval settings are what decides which commands run without you. See
> [Security model](#security-model).

## Why another Kali MCP

| | typical wrapper | arsenal-mcp |
|---|---|---|
| Shell access | often a restricted subset | full shell (`run`), plus typed shortcuts |
| Timeout / cancel | kills the shell, **children keep scanning** | kills the whole process group |
| Long scans | block the session, get cut at a fixed timeout | turn into background jobs you poll |
| Output | raw ANSI and progress bars, unbounded | cleaned, head+tail capped, full log on disk |
| Evidence | none | `audit.jsonl`: timestamps with UTC offset, exact command, exit code, SHA-256 of output |
| Network exposure | HTTP API on `localhost:5000`, often no auth | **no listening port**: stdio, reached over SSH |
| Adding a tool | edit Python on both sides | 4 lines of TOML |

## How it works

```mermaid
flowchart LR
    client["MCP client<br/>Claude Code · Codex · Cursor · ..."]
    server["arsenal-mcp<br/>(no listening port)"]
    tools["nmap · ffuf · bash -c ...<br/>own session + process group"]
    logs[("job dir<br/>stdout.log · stderr.log")]
    audit[("audit.jsonl<br/>command · exit code · SHA-256")]

    client -- "JSON-RPC over stdio (ssh -T)" --> server
    server -- "spawn, stdin = /dev/null" --> tools
    tools -- "output straight to files" --> logs
    server -- "start / end records" --> audit
    server -. "still running? job_id<br/>job_wait · job_output" .-> client
```

Details and the reasoning behind each choice: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start

You need a Linux attack box with Python 3.11+ and `pipx`, and any MCP client on the machine
you work from.

### 1. Install on the attack box

```bash
pipx install git+https://github.com/Theredm4n-dev/arsenal-mcp
arsenal-mcp --self-test     # exercises the real execution path
arsenal-mcp --list-tools    # [x] = installed and exposed
```

### 2. Connect your AI

Same machine: the command is `arsenal-mcp`. Attack box in a VM or VPS: launch it over SSH
(`-T`, no TTY). Every client below gets the same tools.

**Claude Code**
```bash
claude mcp add arsenal -- ssh -T user@attackbox '~/.local/bin/arsenal-mcp'
```

**Codex CLI** (`~/.codex/config.toml`)
```toml
[mcp_servers.arsenal]
command = "ssh"
args = ["-T", "user@attackbox", "~/.local/bin/arsenal-mcp"]
```

**Claude Desktop, Cursor, Gemini CLI, Windsurf and most other clients** (JSON `mcpServers`)
```json
{
  "mcpServers": {
    "arsenal": {
      "command": "ssh",
      "args": ["-T", "user@attackbox", "~/.local/bin/arsenal-mcp"]
    }
  }
}
```

## Tools

| Tool | What it does |
|---|---|
| `run` | Any shell command: pipes, redirects, scripts, anything installed |
| `nmap`, `ffuf`, `nuclei`, `httpx`, `subfinder`, `katana`, `gobuster`, `feroxbuster`, `whatweb`, `wafw00f`, `nikto`, `wpscan`, `sqlmap`, `hydra` | Typed shortcuts with low-noise defaults. Only the ones installed show up |
| `job_wait` / `job_status` / `job_output` / `job_cancel` / `job_list` | Wait for, inspect, page through, or stop background jobs |
| `health` | Self-test of the engine plus which tools are installed |
| `egress_info` | Interfaces, route to the internet, public IP: check your VPN before you start |

Every command call waits up to `wait` seconds (default 60). If the command is still running,
you get `status: "running"` and a `job_id` while it keeps going. Shortcut tools take `target`,
`args` (appended to the defaults) and `replace_defaults`.

Call waits are capped at **110 seconds**, including `ARSENAL_WAIT` and `job_wait`. This
leaves headroom below the client timeout observed during testing; it is not an MCP protocol
limit. A client with a shorter deadline should use a smaller wait. Negative or non-finite
waits are rejected before launching a command. `wait=0` returns immediately after launch.

Use `job_wait(job_id, seconds=60)` to wait for an existing job without a polling shell loop.
It returns immediately when the job finishes. Reaching a call's wait limit does **not** kill
the job: its `timeout`, `job_cancel`, or server shutdown controls its lifetime. By default,
closing the MCP server stops its running jobs (`ARSENAL_KILL_ON_EXIT=1`).

Job snapshots include PID, elapsed seconds, raw stdout/stderr byte counts, `last_output_at`
(with UTC offset), and `output_idle_s`. These report observable output activity, not a
completion percentage. Silent tools and buffered output can make an active job look quiet.
The last-output fields are null until either stream has content; elapsed/idle values stop
advancing when the job ends. Use `job_output` for the full output, including stderr progress.

### Jobs across sessions

Job output lives on disk, so it survives the server. After a reconnect, `job_status`,
`job_output` and `job_wait` accept any earlier `job_id`, and `job_list(history=N)` lists the
N most recent earlier jobs. A new server also picks up what the previous one left unfinished
(`recovered: true` in the listing):

- **Still running** (the old server ran with `ARSENAL_KILL_ON_EXIT=0`, or died): shown as
  `running`; `job_wait` follows it and `job_cancel` stops its whole process group.
- **Ended while nothing was watching:** closed once as `lost`, with output hashes in the
  audit log but no exit code or end time, because nobody saw it exit.
- **Owned by another live server** (two clients on one box): shown, but its own server
  records how it ends.

Before signalling a recovered job, the server checks the boot ID and the process start time,
so a recycled PID or a reboot never gets an unrelated process killed. `ARSENAL_KILL_ON_EXIT`
only stops jobs the exiting server started itself. With `ARSENAL_KILL_ON_EXIT=0`, jobs keep
running however the session ends (client disconnect, SIGTERM, SIGHUP) and the next server
adopts them.

## Add your own tools

Drop a `~/.config/arsenal-mcp/tools.toml`:

```toml
[dalfox]
description = "XSS scanner. Target: URL with parameters."
argv = ["dalfox", "url", "{target}", "{args}"]
default_args = "--silence"

[nmap]                      # override part of a built-in
default_args = "-sV -T2 -Pn"

[hydra]
enabled = false             # hide a built-in
```

| Field | Meaning |
|---|---|
| `description` | What the model reads to decide when to use it |
| `argv` | Template. `{target}` is replaced; `{args}` expands to default_args + the model's args |
| `default_args` | Defaults the model can extend or replace |
| `binary` | Executable to look for, if not `argv[0]` |
| `destructive` | Hint for clients that ask before risky calls. Never enforced here |

## Configuration

All optional, via environment variables:

| Variable | Default | |
|---|---|---|
| `ARSENAL_WAIT` | `60` | Seconds a call waits before returning a job id; capped at 110 |
| `ARSENAL_TIMEOUT` | `0` | Hard kill per job, in seconds (0 = no limit) |
| `ARSENAL_MAX_OUTPUT` | `20000` | Characters of stdout returned inline (0 = no cap) |
| `ARSENAL_HOME` | `~/.local/share/arsenal-mcp` | Job logs and `audit.jsonl` |
| `ARSENAL_WORKDIR` | `~` | Default working directory |
| `ARSENAL_SHELL` | `bash` | Shell behind `run` |
| `ARSENAL_AUDIT` | `1` | Write the evidence log |
| `ARSENAL_KILL_ON_EXIT` | `1` | Stop running jobs when the session ends |
| `ARSENAL_TOOLS` | `~/.config/arsenal-mcp/tools.toml` | Custom catalog |
| `ARSENAL_IP_ECHO_URL` | `https://api.ipify.org` | Used by `egress_info`; empty disables it |

Over SSH, set them inline: `ssh -T user@box 'ARSENAL_WAIT=120 ~/.local/bin/arsenal-mcp'`.

## Recommended setup

None of this limits what you can do. It keeps other people out of your box.

- **Dedicated user.** Need raw-socket scans without root? Give nmap capabilities instead of
  sudo: `sudo setcap cap_net_raw,cap_net_admin+eip "$(command -v nmap)"`.
- **Lock the SSH key to the server.** In that user's `authorized_keys`:
  `restrict,command="/home/arsenal/.local/bin/arsenal-mcp" ssh-ed25519 AAAA... arsenal`.
  The key can only start arsenal-mcp: no interactive shell, no tunnels.
- **Disposable box.** A VM with a snapshot, or a throwaway VPS.

## Security model

What it does for you:
- No network listener, so there's nothing for a malicious page to reach through DNS rebinding.
- Children get `/dev/null` as stdin and never see the MCP stream.
- Timeouts, cancels and session end take down whole process groups, so you get no ghost scans.
- Server instructions tell the model that tool output is untrusted data.

What it doesn't do: anyone who can start it has a shell as that user. That's the point, so
guard the SSH key. An LLM reading hostile pages can still be prompt-injected. Your client's
approval settings are the real control over what it runs.

Scope enforcement, request budgets and a VPN kill switch are **not implemented**. The
[opt-in controls design](docs/CONTROLLED-MODE.md) describes the proposed boundary and its
acceptance tests. `egress_info` is an observation, not network enforcement, and output hashes
alone do not make the audit log tamper-proof.

## Roadmap

- Per-host cooldown and a lock for single-use resources (one VPN profile, one test account).
- Opt-in controlled mode: engagement scope, request budgets and egress checks
  ([design](docs/CONTROLLED-MODE.md)).
- Support for version 2 of the MCP Python SDK (pinned below 2.0 for now).

## Legal

For authorized security testing only: systems you own, bug bounty programs within their scope
and rules, engagements with written permission, CTFs. You are responsible for how you use it.

## Credits

Inspired by [MCP-Kali-Server](https://github.com/Wh0am123/MCP-Kali-Server) by Yousof Nahya.
arsenal-mcp is a from-scratch rewrite.

## License

MIT
