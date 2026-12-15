# Run a worker application

`chio process run` launches a declared Linux worker application against an
initialized process host. It starts ready workers up to a concurrency ceiling,
waits for dependencies to complete, and restarts failed workers within a
persistent attempt budget. Each attempt uses the same Chio process and the
application's existing checkpoint and logical operation identities.

For isolated workers, the optional [native container profile](PROCESS_CONTAINERS.md)
adds Docker lifecycle recovery to the same plan and persistent attempt budget.

## Declare and run

First [initialize a process host](PROCESS_HOST.md) with its policy, tools,
mailboxes and capability tree. Save a plan selecting existing process IDs:

```json
{
  "schema": "chio.process.run.v1",
  "max_parallel": 2,
  "workers": [
    {
      "process": "researcher",
      "command": ["/absolute/path/to/python", "/absolute/path/to/research.py"],
      "cwd": "/absolute/path/to/application",
      "input": {"checkpoint": "/private/research.db"},
      "depends_on": [],
      "max_attempts": 3,
      "timeout_seconds": 300
    },
    {
      "process": "publisher",
      "command": ["/absolute/path/to/python", "/absolute/path/to/publish.py"],
      "cwd": "/absolute/path/to/application",
      "input": {"checkpoint": "/private/publisher.db"},
      "depends_on": ["researcher"],
      "max_attempts": 3,
      "timeout_seconds": 300
    }
  ]
}
```

```bash
chio process run --state /private/host --plan worker-plan.json
```

State paths can exceed the Unix socket address limit. Each run uses a short,
exclusive, operator-owned `0700` directory at `/tmp/chio-worker-<random-id>`
with a `0600` `process.sock`. The Linux runner validates `/tmp` as a root-owned
sticky directory and ignores `TMPDIR` for this endpoint. Local workers receive
the endpoint path; container workers receive only the socket inode at their
fixed `/run/chio/process.sock` mount. Host keys and journals remain in the
private state directory.

A host admits one immutable run plan. There may be 1-128 distinct workers, 1-32
concurrent workers, 1-16 failed attempts per worker, 1-1024 cooperative
suspensions per worker and a 1-3600 second deadline per attempt. Initially
declared process IDs must already exist. Dependencies can be
listed in any order; unknown, duplicate and cyclic dependencies are rejected.
Commands use an absolute executable and literal argument vector, with no
shell expansion. Direct executables must be executable files and working
directories must be searchable directories. These immutable inputs and required
Linux pidfd support are checked before opening the run journal. A later definite
pre-exec refusal releases its unexecuted reservation and reports the original
error. A failure after execution may have begun remains charged and does not
automatically restart the worker. Plan JSON is limited to
one MiB. `input` defaults to null, `depends_on` defaults to an empty list,
`max_suspensions` defaults to 64 and `resources` is optional; see
[Resource ceilings](#resource-ceilings).

`failure_policy` is optional and defaults to `"stop"`. Set it to
`"continue_independent"` when workers can produce useful independent results
after another worker exhausts its failure or suspension ceiling. The policy
is bound into the immutable run plan; it cannot be changed to resume an
existing stopped run. Unknown policy values are refused. Omitting the field
or explicitly selecting `"stop"` preserves the existing plan binding.
Use `"supervised"` with the host's explicit `supervised_children` option when
a parent should observe a failed child and choose how to recover.

## Resource ceilings

A worker or template may declare per-attempt ceilings:

```json
"resources": {
  "max_cpu_seconds": 300,
  "max_open_files": 1024,
  "max_file_bytes": 1073741824,
  "max_address_space_bytes": 4294967296,
  "max_resident_bytes": 1073741824
}
```

The runner applies each declared OS ceiling as a hard resource limit in the
child between fork and exec, so the worker and every process it starts
inherit them. At least one ceiling must be set. CPU time is 1-86400 seconds,
open files 16-1048576, file size 1 byte to 1 TiB, address space 64 MiB to
256 TiB and resident memory 16 MiB to 256 TiB. Exhausting CPU time terminates
the attempt by signal and consumes an attempt like any other failure; an
attempt that cannot apply its ceilings does not start. Ceilings bound one
attempt, not the subtree or the host, and are omitted from the plan binding
when absent, so existing plans keep their hash. Address space bounds virtual
reservations rather than resident memory: runtimes that reserve large virtual
ranges, including Node, need a generous value or none.

The resident-memory ceiling is enforced by the runner rather than the OS. It
samples the worker process's peak resident set every 50 ms and terminates
the attempt with the outcome `resident_memory_ceiling` once the peak exceeds
the ceiling, so an attempt can hold more than the ceiling for up to one
interval, and descendants the worker starts are not sampled. Every reaped
attempt is accounted exactly from the kernel: its peak resident set and CPU
time, covering the worker process and the descendants it waited for. A final
measured peak above the ceiling fails the attempt even if it exited successfully
between samples. Sampling uses a proc-directory descriptor pinned before
reaping, so PID reuse cannot charge another process's memory to the attempt. Status
and the run report carry `peak_resident_bytes`, the most any attempt of the
worker held, and `cpu_ms`, the CPU time all its attempts consumed. An attempt
the host never observed exiting is accounted as zero. Cgroup placement and
multi-host fairness remain deployment responsibilities.

## Worker bootstrap

The runner writes one JSON object to the worker's private stdin, then closes
stdin. It contains `schema: "chio.process.worker-bootstrap.v1"`, the ordinary
private `connection` descriptor, a one-based `attempt`, and the plan's `input`.
Descriptors do not need to be written to files.
Bootstrap writes, process exit and resource sampling share the configured
attempt deadline. A slow reader may use that deadline; no separate five-second
startup budget shortens or extends it.

```python
import json
import sys
from chio_process import ProcessClient

bootstrap = json.load(sys.stdin)
assert bootstrap["schema"] == "chio.process.worker-bootstrap.v1"
connection = bootstrap["connection"]
client = ProcessClient(connection["socket_path"], connection["credential"])
# Resume your existing application checkpoint, retaining original operation keys.
result = client.invoke("handoff-result", "chio-ipc", "send_reviews", {
    "message_key": "review", "payload": {"text": "Ready"},
})
```

Retain the application's durable planning checkpoints. Attempt numbers are
diagnostic information and must never enter logical tool-operation keys,
message keys, graph thread IDs or external idempotency keys. Restarting a
process does not authorize a new tool effect. The runner does not rewrite
application planning or implement tool dispatch/replay.

Workers inherit the host environment. The application owns provider setup,
module paths and model configuration. Keep connection credentials outside
model messages, graph checkpoints and tracing configuration. Provider API
calls outside the worker protocol remain outside Chio's tool-call budgets.

## Completion and recovery

Exit zero completes a worker and releases its dependents. Exit 75 after a
successful `wait_children` call suspends a worker until its recorded children
complete. A suspension spends the worker's `max_suspensions` ceiling and
leaves its `max_attempts` failure budget intact; the launch still counts in
`attempts`, which numbers logs and bootstrap input. Other observed exits, signals
and enforced deadlines consume a failed attempt. Failed attempts
retry after one second while budget remains. Under the default failure policy,
the runner stops when a worker exhausts either ceiling; pending dependents do
not launch. Exit zero establishes process
completion, not correct model findings or verified external effects. An
application should verify its outputs and original receipts before claiming
its own task complete.

An unconfirmed launch/wait failure or lost container attachment stops automatic
worker retry and requires reconciliation. Definite pre-exec refusal releases
only its unexecuted reservation. These distinctions do not change the kernel's
authority over tool effects or the stable operation keys used during recovery.

Observed completions are committed before log retention, derived status
publication and container cleanup. Already-ready completions take precedence
over interruption; only unfinished workers receive interruption outcomes.

With `failure_policy: "continue_independent"`, exhausted workers remain
terminal failures while ready independent workers run to completion. Already
running independent workers keep their attempt and credential. Pending work
that depends on a failed worker becomes `failed` with outcome
`dependency_failed`, without spending another attempt. This propagates through
declared dependencies and recorded child joins. A parent suspended on a failed
child is therefore failed, and its pending dependents cannot launch. Completed
and active workers are not reclassified by dependency propagation. A child's
submission parent alone is not a completion dependency.

A live parent calling `wait_children` for an already failed child records the
join before receiving its denial. If that parent then
exits 75, the runner records one suspension and terminalizes it as
`failed`/`dependency_failed` on the next dependency pass. It is not relaunched,
and its unstarted dependents spend no attempt. A parent that handles the denial
and continues remains active until its own observed exit.

The run still exits unsuccessfully and reports `complete: false` if any worker
failed, even when every independent worker completed. Status and the report
retain individual outcomes and attempt counts. Restarting the same plan keeps
failed and completed workers terminal and resumes only eligible unfinished
work. Known tool outcomes retain their original operation keys and receipts.
The policy does not retry uncertain effects, expand budgets or reinterpret a
failed prerequisite as success.

### Supervised child outcomes

For a new host with spawn templates, set `"supervised_children": true` in its
configuration and `"failure_policy": "supervised"` in its run plan. Both
must be enabled together. This adds the guarded `chio-process/settle_children`
tool to that host's manifest. Grant it to the intended supervisors. Hosts with
the option absent or false keep their previous manifest and serialized binding;
older binaries reject opening a supervised host for execution, while retained
status diagnostics remain readable. Existing host and run
bindings cannot be changed to turn a stopped run into a supervised run.

Call `settle_children` with `{"children": ["dyn_1"]}`. Targets must be the
caller's direct dynamically spawned children. Declared workers, siblings,
grandchildren, unknown IDs and duplicate IDs are refused. A pending response
has `complete: false`; checkpoint its poll advancement and exit 75 just as
for `wait_children`. The runner resumes a settled join when every target is
terminal, including failed targets. The complete response includes:

```json
{
  "complete": true,
  "successful": false,
  "children": ["dyn_1"],
  "outcomes": [{"process": "dyn_1", "state": "failed", "attempts": 1, "outcome": "exit_1"}]
}
```

The parent can then choose a fallback template within its remaining authority,
call quota, child allocation and worker ceilings. Child failures do not return
allocated budget shares. `wait_children` retains strict success-only behavior,
including failure propagation, even inside a supervised run. Declared
dependencies also remain strict.

An exit outcome describes the worker, not the state of every tool effect it
admitted. A failed worker may already have published output, and an interrupted
call may still have an unknown outcome. A fallback is a new process with its
own operation identities. Settlement does not authorize repeating the failed
child's operations under those new identities. Use application checkpoints and
original receipts to decide what work remains; recover an uncertain operation
under its original process and key.

A complete settlement durably records responsibility for each failed target
with the caller, child and kernel request identity. This is a stateful tool
effect, committed before the guarded response is delivered. Transport loss or
a later output-guard denial cannot undo that commitment. It does not prove the
worker received, understood or repaired the failure. Known outcomes replay with
their original receipt; an unknown invocation remains unknown and must not be
re-keyed as a new effect. A later join does not erase earlier settlements.

The run succeeds only when every declared worker completes, all dynamic work
is terminal, and every failed dynamic worker is covered by a completed
supervisor's explicit settlement. Settling a failed direct child also covers
failed descendants beneath that child. A failed supervisor cannot handle its
own child failures; a completed ancestor must explicitly settle that failed
supervisor. Settling a successful child does not hide an unobserved failure
below it. Merely exiting zero or registering a pending join cannot handle a
failure. Every failed worker retains its original state, attempts and outcome.

Supervised runs emit `chio.process.supervised-run-report.v1` with `failure_policy`,
`handled_failures` and `unhandled_failures`. Each handled entry names the failed
process, completed supervisor, settled child and settlement request ID. Thus
`complete: true` may coexist with explicitly handled failed workers. Status and
logs continue to expose those workers as failed. Cleanup, drain and authority
requirements still apply before the command can exit zero.

Signals sent to the runner, kernel or storage failures, listener failures and
container ownership or reconciliation errors still stop the entire run. The
policy isolates ordinary worker failures, not a failure of the host's execution
or authority boundary. Cancellation ends the run under both policies: the
runner launches no further workers, terminates the cancelled subtree's workers
and lets unrelated running workers finish, then exits incomplete.

Run the same command after a host interruption. `runner.db` binds the plan,
version, qualified authority and signing key. It reserves attempts before
launching workers and records completion only after observing their exit.
An interrupted attempt counts even if the host died before spawning its
worker. Previously completed workers remain completed. A worker whose exit
was not recorded resumes from its application checkpoint. Attempt and
suspension counts never reset on restart, and changing the plan is rejected. An exhausted run is
terminal under this plan; creating fresh state or changing operation keys is
not a safe way to recover an uncertain tool effect.

The exclusive host lock covers startup reconciliation, serving and worker
lifecycle. Each host run uses a fresh socket. Worker credentials rotate on
startup and each attempt, and are revoked after completion and shutdown.
`runner.db` records the endpoint name before exclusive directory creation,
then records directory and socket device/inode identities before delivering
worker credentials. Normal shutdown removes the endpoint. On restart, the
runner reconciles owned containers before removing the exact old socket and
empty directory. Replaced objects, links, broad permissions and unexpected
siblings are preserved and refuse automatic cleanup.

If a crash interrupts either creation-to-identity commit, the unconfirmed
object is preserved as an abandoned intent in `run_socket_leases` and the
run continues with a new random endpoint. At most eight abandoned intents are
retained before another ambiguous creation stops the run. These rows are
ownership evidence, not permission to delete the named object. Preserve the
original host, directory and journal for operator investigation. The run report
exposes their count as `abandoned_socket_intents`, even when workers complete.
Export cleans
identity-confirmed endpoints under the host lock, but refuses abandoned
ownership records before retiring the authority. This allows interrupted local
work to move normally while unresolved filesystem ownership stays on its host.

Previously admitted kernel calls can still finish. SIGINT/SIGTERM stop workers
and drain admitted kernel calls. A tool that never returns can keep that drain
open; forced host death leaves durable admission to classify the outcome.
Cancelled Chio processes lose their credentials and their active workers are
terminated; no further workers launch, and unrelated running workers keep
their authority until they finish. Host interruption does not permanently cancel Chio identities.

Native mailbox and external tool effects still use the kernel's existing
durable outcome rules. If the host dies after an effect but before recording
its outcome, resumed workers cannot automatically redispatch it. A bounded
restart loop can end incomplete while preserving the original effect identity.

## Adaptive child work

Add `spawn_templates` to a new host configuration. Each template gives a
concrete set of tool routes, a maximum budget share and a pool of existing
`subject` role seed files for its children. For example, a template named
`reader` can select only `reports/read`:

```json
"spawn_templates": [{
  "id": "reader",
  "tools": [{"server_id": "reports", "tool_name": "read"}],
  "max_budget_share_bps": 3000,
  "subject_seed_files": [
    "/private/operator/reader-1.subject.seed",
    "/private/operator/reader-2.subject.seed"
  ]
}]
```

Each dynamic child consumes one pool file as its identity for life. The host
records the consumed key id durably before signing and never offers that file
again, including after a restart. When every file is consumed, the next spawn
refuses with `SPAWN_IDENTITY_POOL_EXHAUSTED`; provision a larger pool in a new
host. Pools hold 1 to 128 distinct absolute paths, created with
`chio key generate --role subject`.

The host advertises `chio-process/spawn_reader` and
`chio-process/wait_children`. Grant these routes in the policy and select
them for initial parent processes as needed. The parent must also hold every
route delegated by the chosen template, with delegation authority. A template
cannot grant rights that its caller lacks. Template IDs are unique, at most
48 ASCII letters, digits, underscores or hyphens, with at most 32 templates.
The `chio-process` server ID and process IDs beginning with `dyn_` are reserved
when this profile is enabled.

Add matching `templates` to the run plan. All host templates must have exactly
one runnable definition, including templates a worker may never choose:

```json
"templates": [{
  "id": "reader",
  "command": ["/absolute/path/to/python", "/absolute/path/to/reader.py"],
  "cwd": "/absolute/path/to/application",
  "input": {"repository": "/operator-selected/repository"},
  "max_attempts": 3,
  "timeout_seconds": 300
}]
```

A running worker invokes the template through its ordinary client:

```python
response = client.invoke("review-module-a", "chio-process", "spawn_reader", {
    "input": {"module": "a"}, "budget_share_bps": 2000,
})
assert response["verdict"] == "allow"
child = response["output"]["value"]["process"]
joined = client.invoke("join-module-a-initial", "chio-process", "wait_children", {
    "children": [child],
})
assert joined["verdict"] == "allow"
if not joined["output"]["value"]["complete"]:
    snapshot = client.inspect()["checkpoint"]
    client.checkpoint(snapshot["revision"], {"phase": "waiting", "child": child})
    sys.exit(75)
```

On resumption, read the checkpoint and use a new join poll key to observe
completion. Reusing the initial poll key returns its original pending result
and signed receipt. Preserve spawn keys and arguments across interruption;
an attempt number must not become a new spawn key. Checkpoint continuations
before suspension. Exit 75 without a recorded join is an ordinary failed
attempt. Repeated suspensions are bounded by `max_suspensions`, not by the
failure budget; a worker that suspends past that ceiling fails with the
outcome `suspended`.

Child bootstrap `input` is `{"configuration": <template input>, "task":
<guarded submission input>}`. The task is limited to 64 KiB canonical JSON.
Commands, directories, configuration and attempt limits come from the pinned
plan. The child can create grandchildren only if its narrowed grants permit
both the spawn route and the routes it delegates. Children start without a
dependency on their parent's exit, so a failed parent attempt can leave
already committed children eligible to run before its retry.

When more workers are ready than slots remain, the runner shares slots across
declared workers and their subtrees. The next launch goes to the ready worker
whose root subtree has the fewest active workers, then the fewest recorded
attempts, then the earliest plan position, so a parent that submits many
children cannot starve another subtree's children, and the balance survives a
host restart because it is computed from recorded attempts.

Joins accept 1-128 unique direct children scheduled by this plan. The host
rejects cycles across declared dependencies and recorded joins before
committing a wait. Waiting parents release their OS slot on exit, allowing
fork/join to complete even at `max_parallel: 1`. Joins remain recorded across
host interruption; pending parents wait for those children before relaunch.
Child failure follows the selected run failure policy. Cancellation ends the
run under both policies without stopping unrelated running workers. There are at most 128 total declared and dynamic workers;
process-tree depth, count, shared logical-call limits and sibling budget
shares can impose lower ceilings. Cancelled slots and shares remain allocated.

The host derives parent identity from kernel-selected invocation context.
Workers cannot supply a parent selector or signing key. Opting into templates
retains private subject signing seeds in `process.db`; preserve and isolate
that complete state along with the host authority. Subject seeds and signed
capability tokens never enter bootstrap input, model tool schemas or status.
Template configuration remains an operator trust decision. `serve` does not
activate these tools; an authenticated attempt must be running under the
bound native runner plan.

Child identity, its signing seed, task/template binding and submission identity
commit in one process-store transaction. The scheduler discovers that durable
work and journals attempts. A spawn may commit before its kernel outcome is
recorded. Host death in that gap leaves the original call unknown and denied
on recovery, while the already committed child can still be scheduled.
Preserve state and inspect it; a new key would request another child. The
process registry does not repair an unknown kernel outcome or redispatch it.

## Persistence and operating boundary

Inspect the application from another terminal while the host is running:

```bash
chio process status --state /private/host
chio process logs --state /private/host --process researcher --attempt 1
```

`status` returns `chio.process.status.v1` JSON. Its `run` snapshot lists each
worker's recorded state, attempts, maximum attempts, most recent outcome,
accounted peak resident memory and CPU time, and unfinished dependencies in
`waiting_on`. `observed_at_ms` is the snapshot's
Unix timestamp in milliseconds; `run_id` changes when the runner opens a new
run, while `plan_binding` identifies the original plan/authority binding.
The snapshot excludes commands, worker input, environment and credentials.

`host_lock_held` reports whether another process held the exclusive host lock
when sampled. It is not a health check: serving, administration and another
brief status read can hold that lock. Worker states are recorded journal
states, not live OS-process probes. After abrupt host death, a snapshot can
still say `running` with the lock free. Reading status preserves that evidence
and never performs startup reconciliation or changes attempt counts. A null
`run` means no snapshot is available, including hosts created by older builds.

`logs` returns both retained streams in `chio.process.logs.v1` JSON, with each
stream limited to 64 KiB. Logs become available after an attempt finishes;
an interrupted host or an early startup failure may leave no retained logs.
The command does not fall back to a different attempt. JSON escapes terminal
control characters, and the runner's exact credential redaction is preserved.
These remain private application diagnostics, not signed evidence. No worker
credential or running host connection is needed for either local command.

The runner atomically replaces `run-status.json` after journal transitions.
This file is a derived observation, not a recovery input. It may lag a
transition if publication fails; diagnostics never authorize execution or
override `runner.db`. Initial journal/readiness publication must succeed before
launch. Later publication failures do not undo committed starts or completions;
the command reports the diagnostic failure after bounded supervision. Log or
cleanup failure also cannot turn a known completed worker into a retry.
The blocking reaper publishes direct-worker exit status and final usage to an
observation owned independently of async supervision. Bounded log draining then
occupies the original scheduler slot. On interruption, descriptor cancellation
and one shared one-second reconciliation grace precede classification of
unfinished workers. An available exit is retained; unavailable exit evidence
remains terminally uncertain. A descendant holding stdout open cannot erase an
already reaped successful exit. Late output diagnostics do not rewrite actual
exit or forced-stop/resource-accounting evidence.
Both readers require existing private state, reject
linked or broadly readable files and bound their reads. They do not construct
a kernel, read signing keys or connect to tool servers.

The host keeps private `runner.db` and `run-logs/` state. Short worker endpoints
live outside it and retain their ownership records in `runner.db`.
Command output uses `chio.process.run-report.v1` by default, or the explicit
supervised `chio.process.supervised-run-report.v1` described above, as one JSON object
with completion state and each worker's attempt count, outcome and accounted
resource use. A failed run
can also emit this report before exiting nonzero. Per-attempt stdout/stderr
logs retain at most 64 KiB each and replace that attempt's exact bearer token
with `[REDACTED]`. Excess bytes are drained and discarded. Logs are private
diagnostics, can contain application data, and are not signed receipt evidence.
An abrupt host death may lose captured logs. Preserve the complete host and
application checkpoint state for recovery.

The runner tracks direct worker processes. Before exec it configures Linux
[parent-death signaling](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html)
and checks for a parent-exit race. It addresses each worker through a
[process descriptor](https://man7.org/linux/man-pages/man2/pidfd_open.2.html),
so a deadline, a ceiling or an interrupted run signals exactly the worker it
started and never a process that reused its id; the runner requires Linux 5.3
or later. Use ordinary unprivileged worker programs;
privilege-changing execs can clear that signal. Descendants created by worker
code and MCP server isolation remain deployment responsibilities. The runner
does not provide an OS sandbox, resource cgroups, distributed placement or a
multi-host lease. Same-user processes can access each other's files. Code,
dependencies and inherited environment remain trusted deployment inputs; the
plan hash does not attest executable bytes. Capabilities still expire under
the host's original policy and are not renewed by worker restarts.

## Qualification

`cargo test -p chio-cli --test process_host` uses real Python workers and MCP
subprocesses. Runner cases cover automatic retry, a killed host and direct
worker termination, stale credential rejection, original receipt recovery,
dependency ordering, concurrent-worker ceilings, deadlines, persistent attempt
exhaustion, cancelled workers, CPU-time, open-file and resident-memory
ceilings, rejected ceiling values, accounted resource use, bounded logs, plan
drift and uncertain effects.
The independent-failure qualification checks both run policies with real Python
workers and native mailbox effects. It covers queued and active independent
workers, transitive dependency failure, a suspended parent's failed adaptive
child, host death after independent publication, original receipt recovery,
terminal replay without new attempts, policy drift, invalid values and the
unchanged cancellation boundary.
Live and stopped diagnostics tests cover dependency waiting, retry generations,
stale crash snapshots without reconciliation, failed-worker outcomes, credential
redaction, malformed or oversized input and linked/FIFO log rejection.
The [repository review](../../../examples/repository-review/README.md) also
runs its existing LangGraph workers through this native runner and verifies
handoff and publication recovery in inventory and scripted-model profiles.
Its [adaptive application](../../../examples/repository-review/ADAPTIVE.md)
starts with a coordinator and publisher, lets the coordinator choose review
assignments from the captured change inventory, and submits native reviewer
children at runtime. It qualifies durable LangGraph joins with one worker slot,
known spawn/handoff/publication recovery, and bounded invalid-plan failure.

The adaptive cases run a Python parent, a Python branch and Node leaves with
one worker slot. Four children are absent from the initial plan. Tests cover
cooperative joins, grandchildren's narrowed rights, worker and host death,
original spawn/send receipt recovery, initialization-pinned receipt
verification, cycle rejection, conflicting submissions, forged parent input,
unknown or broader templates, shared quotas, cancellation, template drift and
fair slot sharing between two parents' leaves under two slots.
The process crate separately kills a host immediately after child commit and
checks that the unknown kernel operation is denied without creating another
child. These checks establish local execution behavior; they do not measure
model quality, independent adoption or OS isolation.
