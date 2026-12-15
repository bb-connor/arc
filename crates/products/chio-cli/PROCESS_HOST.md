# Host agent processes with existing MCP tools

`chio process` runs the Rust process runtime as a local host. Python and
JavaScript applications connect through the authenticated worker protocol;
tool execution uses existing MCP subprocesses, native mailbox tools, native
Chio policy and the durable kernel admission journal. No Rust application
code is required.

This is an experimental Unix deployment profile with one active host per
state directory and an initial process tree declared at initialization. On Linux,
[`chio process run`](PROCESS_RUNNER.md) also launches a worker application
with bounded concurrency, dependencies and persistent restart attempts.
An optional [adaptive profile](PROCESS_RUNNER.md#adaptive-child-work) lets
workers create narrower children from operator-defined templates through
kernel tools. `serve` remains available for externally managed workers; it
keeps adaptive tools disabled. Neither command
installs a worker sandbox.

The [packaged Python and Node starter](../../../examples/process-starter/README.md)
builds an offline application kit with this host and both installed SDKs.
It demonstrates scoped mailbox communication, automatic worker recovery and
independent receipt verification outside the repository checkout.

## Configure and initialize

Build the CLI from this checkout:

```bash
cargo build --locked -p chio-cli --bin chio
```

Create a policy with concrete grants or whole-name `*` grants. All root grants
must use one TTL group. Children select concrete tools from their parent's
scope; constraints and invocation budgets remain on those grants. Parents
need the `delegate` operation to authorize children.

```yaml
kernel:
  max_capability_ttl: 3600
  delegation_depth_limit: 8
  durable_admission_mode: all
capabilities:
  default:
    tools:
      - server: reports
        tool: '*'
        operations: [invoke, delegate]
        ttl: 3600
```

Save the following as `host-config.json` beside `policy.yaml`. Replace the
command with the absolute executable and literal arguments for your existing
MCP server. No shell interprets this command. The server must advertise the
configured `read` and `publish` tools. Every MCP server also requires a signed
native launch policy and its pinned signer. The policy binds the executable,
arguments, signed tool manifest and migration authorization; discovery must
match the signed manifest. Missing policies and manifests requiring an
information-flow runtime are refused by this process-host profile.

```json
{
  "schema": "chio.process.host.v1",
  "policy": "policy.yaml",
  "servers": [
    {
      "id": "reports",
      "command": ["/absolute/path/to/python", "/absolute/path/to/report_server.py"],
      "launch_policy": "/private/operator/cage-launch-policy.json",
      "launch_policy_signer": "<hex public key of the launch policy signer>"
    }
  ],
  "limits": {"max_processes": 4, "max_depth": 2, "max_calls": 100},
  "root_subject_seed_file": "/private/operator/root.subject.seed",
  "children": [
    {
      "id": "researcher",
      "parent": "root",
      "subject_seed_file": "/private/operator/researcher.subject.seed",
      "tools": [{"server_id": "reports", "tool_name": "read"}],
      "budget_share_bps": 3000
    },
    {
      "id": "editor",
      "parent": "root",
      "subject_seed_file": "/private/operator/editor.subject.seed",
      "tools": [
        {"server_id": "reports", "tool_name": "read"},
        {"server_id": "reports", "tool_name": "publish"}
      ],
      "budget_share_bps": 3000
    }
  ]
}
```

Parents precede children. The automatically created `root` has the policy's
default scope. Child capabilities carry the original signed ancestor evidence
and are checked by the process runtime and kernel. Budget shares are basis
points of the root allocation; a child's share cannot exceed its parent's, and
sibling shares cannot overallocate their parent. A child that omits
`budget_share_bps` takes its parent's whole budget. Cancelled processes retain
their shares and consume their process slots.

Only a child of `root` may narrow its parent's tools or set a budget share.
Below that depth a child must be a plain delegation: its tools equal its
parent's scope, it sets no budget share, and its parent is itself plain and
outside an aggregate invocation family. Anything else is refused at
initialization or spawn with `PROCESS_ATTENUATED_CHILD_TOO_DEEP`, which names
the reason. Spawned children always carry a share, so only children of `root`
can spawn. A narrowing hop below `root` needs per-hop scope witnesses that the
capability format does not carry yet.

Each process identity is an operator-provisioned `subject` role seed file
named in the host config. The kernel signs with three role seed files:
Receipt, Dispatch and Capability. The host never creates a key; a missing
identity file refuses with `PROCESS_SUBJECT_SEED_MISSING`. Provision every
file once, with owner-only permissions, before initialization:

```bash
mkdir -m 700 /private/operator
for id in root researcher editor publisher; do
  target/debug/chio key generate --role subject --out /private/operator/$id.subject.seed
done
for role in receipt dispatch capability; do
  target/debug/chio key generate --role $role --out /private/operator/kernel-$role.seed
done
target/debug/chio key show --seed-file /private/operator/kernel-receipt.seed
```

`chio key show` prints each file's pk1 public key. Pass each role file with
its enrolled key to `init` and `serve`. `--trusted-receipt-key` names the
Receipt keys stored receipts verify under:

```bash
KERNEL_ROLES=(
  --kernel-receipt-seed-file /private/operator/kernel-receipt.seed
  --kernel-receipt-key "$RECEIPT_PK1"
  --kernel-dispatch-seed-file /private/operator/kernel-dispatch.seed
  --kernel-dispatch-key "$DISPATCH_PK1"
  --kernel-capability-seed-file /private/operator/kernel-capability.seed
  --kernel-capability-key "$CAPABILITY_PK1"
)
target/debug/chio process init "${KERNEL_ROLES[@]}" --trusted-receipt-key "$RECEIPT_PK1" \
  --config host-config.json --state ./host-state
mkdir -m 700 worker-sockets worker-connections
target/debug/chio process credential --state ./host-state --process publisher \
  --socket ./worker-sockets/host.sock --out ./worker-connections/publisher.json
target/debug/chio process serve "${KERNEL_ROLES[@]}" --trusted-receipt-key "$RECEIPT_PK1" \
  --state ./host-state --socket ./worker-sockets/host.sock
```

A host that writes checkpoints also takes `--kernel-checkpoint-seed-file`
and `--kernel-checkpoint-key`; without them a checkpointing host refuses with
`KERNEL_CHECKPOINT_ROLE_REQUIRED`. Offline `stop`, `resume` and `stop-status`
take only `--kernel-receipt-key`, which binds the authority database they
open.

Initialization requires an empty private directory. It creates qualified
durable admission state and receipts, and signs each process capability with
the identities above. The process journal stores key ids only, never seeds.
It queries MCP tool definitions and binds those definitions and the policy
hashes to the host record. An interrupted or failed initialization does not produce
a serving host; preserve any partial state for diagnosis and initialize a new
empty directory. Existing state is never overwritten by `init`.

The state and descriptor directories require mode `0700`, and connection files
are created with mode `0600`. The CLI never prints the bearer credential. A
connection descriptor contains that worker's credential, socket path, expiry,
kernel public key and configured tool definitions. It contains no capability
token or host signing key. Protect it as a secret.

## Read retained application data

The trusted operator can read a process checkpoint or one immutable blob
without starting the kernel or tool servers:

```sh
chio process state --state /private/host --process coder
chio process state --state /private/host --process coder --blob <sha256>
```

The response schema is `chio.process.application-state.v1`, with the selected
`process` and `data`. Checkpoint data contains `checkpoint.revision` as a decimal
string and `checkpoint.value`. Blob data contains `sha256`, `bytes` and canonical
`data_base64`. The reader checks checkpoint/blob byte limits and blob digests,
and refuses missing, corrupt or incompatible state. It never returns stored
capabilities, credentials or signing keys.

This is an administrative filesystem interface, not a worker RPC. It remains
available after process cancellation or capability expiry and does not renew
authority, dispatch tools, reconcile admission, or migrate a journal. Each read
observes its own SQLite snapshot; immutable blob references from a checkpoint
remain stable across later checkpoint writes. SQLite may maintain WAL reader
bookkeeping. Protect the output as application data; it can contain prompts and
private tool results. Signed receipts still need independent verification.

## Move or restore host state

The state directory path must contain no symlinked components; relocation refuses directory nesting deeper than 64 levels below that root.

The authority store binds itself to its path and to the inodes of its
database and serving lock, so a copied or restored state directory refuses
to serve. Relocation is the supported way to move that binding. With the host
stopped:

```bash
chio process export --state /private/host
cp -a /private/host /new/private/host
chio process import --state /new/private/host
```

`export` folds every application database's write-ahead log into its main
file, retires the authority where it is, and writes `relocation.json`: the
sealed commit chain heads and a SHA-256 digest of every file that must travel.
From that moment the original directory refuses to serve or run until it is
imported in place. Repeating export verifies and returns the same seal, so a
failed manifest write can be resumed without retiring a second lineage.
Export rejects an unsupported host ABI and unreadable files before retirement.
Copy the directory with any tool that preserves
regular files and their modes; the host lock and live sockets are excluded.
`import` verifies the application and authority files against the manifest,
proves the copied authority reproduces the sealed heads exactly, replaces the lock artifacts
with fresh ones bound to the new location, records the import, and removes
the manifest. `serve`, `run`, `status` and the offline commands then work at
the new path, and interrupted workers resume their original operations with
their original receipts.

Copied lock artifacts are replaced before the database commit and may be
partially replaced when an import fails. They do not authenticate the new
location; the verified authority database and seal do. Repeating import
rebuilds them while that database still matches the export.

If import stops after its database commit, repeating it with the retained
manifest finishes the anchor, path marker and manifest removal at that same
location. Application files are verified on every attempt. A retry cannot
re-anchor an imported copy elsewhere or reuse a seal after the host has served.

Keep the policy file, worker programs and application directories reachable
at the paths recorded in the host and its run plan; the plan binding is
unchanged by relocation. A copy taken before the export, or one that drifted
from the manifest, is refused. Importing the same copy twice creates two
lineages that share history only up to the seal; destroy the source copy
after a successful import. Relocation moves state within one process ABI
only: `export` records the ABI and `import` refuses another, and the schema
version checks still apply at the new location.

## Process ABI

Every surface an application or operator depends on is covered by one
declared compatibility contract, `chio.process.abi.v1`, exported by the
`chio-process` crate as `PROCESS_ABI`: the process journal schema with its
checkpoint and blob bounds, the worker protocol `chio.process.v1` with its
bootstrap and connection descriptors, the host configuration, the run plan,
the status, log and report documents, and the relocation manifest. `init`
records the ABI and the build that wrote the state in `host.json`; `serve`,
`run`, `credential`, `revoke`, `cancel`, `export` and `import` refuse state
recorded under another ABI, `status` reports the recorded and the serving
ABI, and every connection descriptor names the ABI its worker is speaking.
An incompatible change to any covered surface is a new ABI; state never
migrates across ABIs, and state without a recorded ABI is refused.

The worker wire protocol is `chio.process.v1`.

## Configure worker mailboxes

Add `"mailboxes": [{"id": "reviews"}]` to a new host configuration to expose
`send_reviews`, `receive_reviews`, `ack_reviews`, `claim_reviews` and
`complete_reviews` on native server `chio-ipc`. Grant those tools in policy
with the usual `invoke` and `delegate` operations, then select each child's
concrete routes. A producer can have only send authority, a consumer can
receive and acknowledge, and a worker-pool member can claim and complete. The host records the
kernel-selected sending process on every message, so a consumer reads an
attested `sender` next to each payload and a message key stays with the
process that committed it. The reserved `chio-ipc` server ID cannot also name
an MCP server when mailboxes are enabled. A mailbox-only host may omit
`servers`.

Channels, quotas and native tool definitions are pinned at initialization.
The private `mailboxes.db` belongs to the same qualified authority and signing
key as the rest of the host. Preserve the complete state directory on recovery.
Set `renewable_leases: true` on a new mailbox to expose a separately granted
`renew_<id>` endpoint for tasks that outlast a delivery lease. Successful
renewal retains the current owner and claim generation; it cannot revive an
expired claim. See the [mailbox contract](../../kernel/chio-process/MAILBOXES.md) for limits,
message-key deduplication, polling identities, acknowledgement rights and
uncertain outcomes. The existing worker `invoke` method handles all operations.

## Connect an application

Use the process client from the checkout (`PYTHONPATH=sdks/python/chio-process/src`)
or install the local package. Deliver the descriptor privately to its worker.

```python
import json
from chio_process import ProcessClient

with open("worker-connections/publisher.json") as source:
    connection = json.load(source)
client = ProcessClient(connection["socket_path"], connection["credential"])
result = client.invoke("publish-report-42", "reports", "publish", {"report": report})
```

For LangGraph, construct the existing process node directly from the descriptor:

```python
from chio_langgraph import ChioProcessToolNode, ProcessTool

tools = ChioProcessToolNode(client, [ProcessTool(**tool) for tool in connection["tools"]],
                           namespace="research-workflow-v1")
model_with_tools = model.bind_tools(tools.model_schemas())
builder.add_node("tools", tools)
```

Keep the connection and client outside graph state, model messages and tracing
configuration. Retain the graph's persistent checkpointer, original thread id,
assistant message ids and tool-call ids. See the
[LangGraph recovery contract](../../../sdks/python/chio-langgraph/README.md).
The Node client accepts the same descriptor's `socket_path` and `credential`.
Both descriptors also carry `abi`, the [process ABI](#process-abi) the host
speaks; a worker built against another ABI must not connect.
SDKs preserve signed receipt text; independent signature verification remains
the consumer's responsibility.

The [repository review application](../../../examples/repository-review/README.md)
runs concurrent readers and a publisher through this host. It also exports
original receipts for `chio receipt verify --input receipts.ndjson
--trusted-receipt-key kernel.pub`, which checks signatures and action hashes
without requiring a live service or claiming policy replay.

## Recovery and administration

`chio process status --state ./host-state` reads the latest native runner
snapshot while the host is live or stopped. `chio process logs --state
./host-state --process publisher --attempt 1` reads that attempt's retained
stdout/stderr. These local diagnostics do not open a kernel or reconcile
admissions. See the [runner diagnostic contract](PROCESS_RUNNER.md#persistence-and-operating-boundary)
for stale observations, lock sampling and private log handling.

SIGINT and SIGTERM stop acceptance and drain admitted calls before removing
the host's own socket. After abrupt host death, choose a fresh socket path;
the host never deletes an existing path to make startup succeed. Stop the host
before issuing a new connection descriptor with the new socket path. Keep the
same state directory, process id and logical operation keys when recovering.
Issuing a credential adds a descriptor and leaves existing credentials valid.
To rotate credentials, stop the host, revoke the process's old credentials,
then issue a replacement with `process credential`. Both issuance and rotation
preserve operation identity; revocation does not erase retained tool outcomes.

Successful durable operations recover their original signed receipts and
outputs. If the host dies after an external effect but before recording its
outcome, recovery remains incomplete and does not authorize redispatch.
Starting a new host state directory or generating a new operation key creates
a new operation and cannot be used as a safe retry of an uncertain effect.

Administrative operations acquire the same exclusive lock as serving. This
prevents a second kernel from reconciling a live host's calls. While stopped:

```bash
target/debug/chio process revoke --state ./host-state --process publisher
target/debug/chio process cancel --state ./host-state --process editor
```

Revocation removes all bearer credentials for the exact process. Cancellation
permanently stops admissions and withholds outputs for the process subtree.
Neither operation undoes external effects. A new credential cannot extend the
underlying capability's expiry or restore a cancelled process. This profile
does not renew expired capabilities or rebind existing process identities.

The host rejects changed policy hashes or MCP tool definitions on restart.
These checks bind declared configuration, not executable bytes or external
service state. Operators remain responsible for deployed code identity and
compatible service behavior. Global CLI store and control URL overrides are
rejected; all persistence belongs to the selected host state directory.

## Execution boundary and verification

Keep signing keys, databases, tool credentials and other workers' descriptors
outside each worker's OS isolation boundary. Expose only its own connection
descriptor and the worker socket. Ordinary same-user processes can read each
other's private files; the protocol does not establish OS isolation. MCP
servers also require host-managed isolation and least privilege.

The worker protocol exposes tool invocation, inspection, checkpoints and
subtree cancellation. It does not carry DPoP, governed authorization or human
approval responses. Kernel policies requiring those inputs still deny calls.
Nested sampling, resource and prompt operations and distributed migration are
outside this host profile. The Linux runner supplies local direct-worker
lifecycle and dependency scheduling. Adaptive children select from the pinned
run plan's templates and retain the same process-tree and admission bounds.

The integration test uses a real CLI process, an MCP subprocess and the Python
worker client. It covers narrowed grandchild execution, denied publication,
abrupt host death, credential rotation, original receipt recovery, exclusive
administration, revocation, cancellation, a shared call ceiling and
policy/tool-definition drift. Recovery of completed calls remains possible
after that ceiling is exhausted.

```bash
cargo test --locked -p chio-cli --test process_host
```


## Native broker route preparation

Interpreter targets need an explicit runtime closure. The
[CPython packager](../../../scripts/prepare-native-python-runtime.py) emits a
bounded stdlib archive, selected extensions, exact runtime files and read grants.
For the Python launch helper, select its outputs with `CHIO_DEMO_PYTHON`,
`CHIO_CAGE_READ_PATHS_FILE`, `CHIO_CAGE_RUNTIME_FILES_FILE` and
`CHIO_CAGE_SYSCALL_PROFILE=native-standard-v1`. Application imports and mutable
data still require their own exact resources. Packaging the interpreter alone
does not qualify an application's filesystem behavior or recovery campaign.

The native host configuration installs `native_broker.routes`, a bounded list of
1 to 16 exact server/tool routes. Each route pins its issuer, broker audience,
provider adapter, receipt signer, authenticated process peer and authority socket.
Duplicate servers, audiences and socket identities are rejected. The entire set
belongs to one retained authority generation. Reordering routes preserves broker
verification identity; changing any member invalidates old admission authority.

A route can install an explicit host-owned `preparation` policy. The authenticated
worker `prepare_invocation` operation accepts an operation key, original server,
tool and application arguments. It cannot select keys, credentials, destinations,
provider options or retries. The host signs a one-use, body-bound request under
that route, capped by the live parent expiry, and commits the exact envelope in
the process journal before returning it. Repeating the same preparation returns
the original bytes. Changed arguments or host configuration conflict; expired
requests are never renewed during recovery. Preparation charges immutable storage
and the per-process preparation count. It performs no provider action.

Python workers use `chio_process.broker.BrokerProcessClient` to prepare, then
invoke the original envelope. Receipts and completion evidence retain their
original broker identities. `decode_broker_output` is an application decoder,
not a receipt verifier. ABI v3 and process journal version 1 are required; any other
journal version or ABI record is refused without migration fallback.
