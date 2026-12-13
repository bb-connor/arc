# chio-workflow architecture

## Responsibility and boundary

`SkillManifest` declares a sequence of `SkillStep` values and optional
workflow budgets and time limits. `SkillGrant` names the authorized skill,
version and server/tool pairs. The caller supplies authenticated grants,
capability IDs, agent and session bindings, actual tool results, costs and
underlying receipt IDs.

`WorkflowAuthority` checks local scope and accounting. It has no signing
key or tool invocation API. The kernel enforces authorization when a tool
runs. Consumers independently verify the reported outputs. The `preflight`
module re-exports a separate planning verifier.

## Execution and accounting

`begin` compares skill identity and version, checks all declared tool pairs
and reserves capacity under the capability ID when `max_executions` is set.
Grant budget and duration options take precedence over manifest options.
IDs combine current Unix seconds, an authority-local counter and agent
identity.

`validate_step` checks membership and index order against the number of
successful records. It also checks elapsed time. `record_step` accounts for
supplied costs and appends a record before returning budget or time errors.
Currency mismatches and exceeded limits mark the execution inactive.
Callers must validate each step before recording it and separately verify
the manifest's I/O contracts, grant schema and capability.

`finalize` consumes execution state and returns a `WorkflowExecutionResult`.
The trace retains step records, costs and timing. Recorded failure or denial
takes precedence over a later timeout. Finalization has no retained manifest
step count. An execution with no failure records or terminal error can
become `Completed` even when the declared sequence is incomplete.

Limited executions carry a private reservation for the original authority
and capability. Finalization moves it from in-flight to completed exactly
once, even for failed outcomes. A changed capability ID or a different
authority causes finalization to reject the result and charge only the
original counter. An unlimited execution has no reservation to release.
Counters are process-local. Dropping an execution leaves its reservation
in flight. Unix wall time, with zero fallback on clock failure, governs
elapsed time.

## Evidence boundary

The serializable local result has no signed schema, kernel key or signature.
It cannot satisfy a vendor requirement. The existing buyer path in
`receipt.rs` retains the signed workflow body and detached vendor signatures.
Consumers must pin the relevant identities independently. Replacing this
path requires a separate buyer verification proof and coordinated consumer
migration.

## Work contracts

Only trusted configuration may create a root. `WorkSlot` uses a typed
`KeyId` and requires its canonical lowercase text in the reader set.
Ordinary observer identifiers remain case-sensitive names. Neither kind of
identifier supplies verification material.

`SlotState::validate_child_bounds` evaluates a consistent snapshot without
modifying it. It checks the child's holder, effects, readers, depth, expiry,
currency and budget against the parent and remaining capacity.
`allocation_digest` binds the immutable root and slot to the allocator
namespace. `Acceptance` evaluates only the declared predicates. These checks
cannot authorize selection, dispatch or payment. Runtime command handling
and persistent storage require separate integration.

## Verification

Unit tests cover scope, ordering, I/O dependencies, limited execution
accounting, failures, timeouts and local trace serialization. Work contract
tests exercise reader and budget limits, root replay, expiry, acceptance
and refusal of the retired work schemas for every authority role.
`tests/preflight.rs` exercises the planning re-export. The README example
uses a synthetic result and opens no service.
