# Opt-in operational controls: design proposal

Status: **design only**. No mode described here is enforced by the current release.
The existing operator-controlled mode remains the default. No new dependencies are proposed.

## Boundary

The operator loads a versioned engagement policy through configuration outside model-generated
content. It identifies the engagement and authorization reference, explicit assets and
exclusions, allowed execution adapters, request/concurrency budgets, egress requirements and
audit destination. Unknown fields, unresolved policy references and ambiguous assets fail
validation. Exclusions win. Policy activation is a deliberate operator action; ordinary
in-policy work does not add a new approval prompt for each request.

The policy must not be writable by the job identity. Merely checking a model-supplied target
is insufficient when a command can read target files, follow redirects, resolve other names,
load scripts or invoke a second program. An IP allowlist alone cannot separate tenants on a
shared service. Supported adapters must document what they validate and enforce.

## Execution paths

All controlled launches pass one policy decision before `JobManager.start`, including custom
catalog entries. The unrestricted `run` path cannot claim scope enforcement. In controlled
mode it must either be unavailable or run behind a separately provisioned boundary that
actually constrains its network and filesystem access. A shell parser or denylist is not that
boundary. Unsupported tools fail closed in this mode; existing default mode is unchanged.

The first implementation should be deliberately narrow: one typed request adapter with exact
origin validation, redirects checked on every hop, and a shared budget. Do not advertise
arbitrary-scanner compatibility until its request path has equivalent enforcement.

## Egress and budget

- Check public egress and route before launching network work. Probe failure or an unexpected
  result prevents launch. Record the observation and its age with the policy decision.
- An application watchdog can stop the affected job groups when egress changes. It has a
  detection interval and cannot guarantee zero leaked packets. A genuine network kill switch
  needs external network enforcement, including IPv6 and DNS paths, provisioned by an
  administrator. Do not change host routing or firewall rules as a side effect of a job.
- Rate, concurrency and total-request limits apply where requests are made, including
  redirects, retries and subprocess traffic. Limiting process count does not limit requests.
- Budgets must be shared across MCP sessions for the same engagement. Restarting a server
  must not silently reset them. Policy changes require an explicit new revision.

## Evidence

Record engagement ID, policy revision/hash, decision/reason, observed egress, job ID,
timestamps, exit reason and output hashes. Missing mandatory audit storage prevents a
controlled launch. Raw HTTP evidence is a separate capture artifact; command output is not
automatically a complete request/response record. Retain originals privately and produce
redacted exports. Output hashes alone do not prevent a writer from replacing both data and
hashes; stronger integrity claims require an independently trusted anchor.

## Acceptance tests before release

Use local fixtures and owned lab services, not third-party targets:

1. In-policy request succeeds; exact-host, port, scheme and exclusion mismatches fail.
2. Redirects, target files and custom shortcuts cannot escape the supported adapter boundary.
3. Missing/unexpected egress blocks launch. Mid-job loss stops the job group; tests distinguish
   watchdog detection from externally enforced network blocking.
4. Concurrent sessions, retries and restarts cannot exceed or reset the engagement budget.
5. Model/tool output cannot activate, replace or weaken the policy.
6. Audit storage failure blocks controlled execution with a useful error.
7. Default mode retains existing behavior; controlled mode clearly identifies unsupported paths.

Implement in independent steps: policy schema and validation, one enforcing adapter with
shared budget, audit integration, then optional network-boundary integration. Do not label a
partially implemented profile as enforcing every control above.
