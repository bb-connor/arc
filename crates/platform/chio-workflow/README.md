# chio-workflow

Coordinates declared skill steps and returns a local execution trace. The
authority checks step authorization, ordering, supplied costs and execution
limits above individual Chio tool calls.

## Usage

Record a synthetic one-step result. In a runtime, the caller invokes the
tool through the kernel between validation and recording, then supplies its
receipt ID and measured result.

```rust
use chio_workflow::{SkillGrant, SkillManifest, SkillStep, WorkflowAuthority};
use chio_workflow::authority::StepExecutionRecordInput;
use chio_workflow::receipt::{StepOutcome, WorkflowOutcome};

let step = SkillStep {
    index: 0, server_id: "catalog".into(), tool_name: "lookup".into(),
    label: None, input_contract: None, output_contract: None,
    budget_limit: None, retryable: false, max_retries: None,
};
let manifest = SkillManifest::new("lookup".into(), "1".into(),
    "Lookup".into(), vec![step.clone()]);
let grant = SkillGrant::new("lookup".into(), "1".into(),
    vec!["catalog:lookup".into()]);
let authority = WorkflowAuthority::new();
let mut execution = authority.begin(&manifest, &grant,
    "agent-demo".into(), "cap-demo".into(), None)?;
authority.validate_step(&execution, &step, &grant)?;
authority.record_step(&mut execution, &step, StepExecutionRecordInput {
    outcome: StepOutcome::Success, duration_ms: 1, cost: None,
    tool_receipt_id: None, output_hash: None,
})?;
let result = authority.finalize(execution)?;
assert_eq!(result.outcome, WorkflowOutcome::Completed);
assert_eq!(result.successful_steps(), 1);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Guarantees

`begin` checks skill ID/version and authorized tool pairs, then reserves
limited execution capacity per capability ID. `validate_step` checks active
state, authorized pair, ordering, and elapsed time.

`record_step` records the supplied result before reporting budget or time
failure, preserving the offending step. `finalize` consumes a limited
execution's reservation once, including on failure, and returns a
`WorkflowExecutionResult` with the trace, outcome, costs and timing.
Callers authenticate grants, validate capability tokens and run manifest
I/O validation separately.

Local results provide no signature, vendor attestation or dispatch grant.
The separate `WorkflowReceipt` path remains in place until its buyer
verification requirements are met. Never substitute a local trace for
buyer evidence.

## Status

Execution counters live with the authority object. Finalization derives an outcome
from recorded results without comparing them against the original manifest
step count. Callers ensure every intended step is recorded and enforce real
tool dispatch through the kernel.

The `delegation` module retains trusted root creation, contract bounds and
local result predicates. A holder is a typed `KeyId`. An observer name
cannot be used as a key. No local delegation API selects a worker,
issues a dispatch permit or accepts one.

## Related

- [Architecture](ARCHITECTURE.md)
- [Protocol](../../../spec/PROTOCOL.md#3-components-and-trust-boundaries)
- [chio-workflow-preflight](../chio-workflow-preflight/README.md)
- [License](../../../LICENSE)
