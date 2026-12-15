# Design: making the recurring defect class unrepresentable

Pass 5 of the September 26 review lineage. Unlike passes 1 to 4, this is a design
document, not a hunt. Reviewed candidate: `3cd73631a18a6ec169b1e1a5bbd3ebe8bcb00130`
on draft [PR #1160](https://github.com/bb-connor/arc/pull/1160).

Companions: the [security engineering standard](../../security/engineering-standard.md),
the [engineering excellence addendum](../plans/2026-09-26-security-engineering-excellence.md),
and the four prior reviews
([Q](../../history/reviews/2026-09-26-security-code-quality-review.md),
[R](../../history/reviews/2026-09-26-security-code-quality-review-pass-2.md),
[P](../../history/reviews/2026-09-26-security-performance-review-pass-3.md),
[S](../../history/reviews/2026-09-26-security-review-pass-4.md)). The
[pass 6 validation](../../history/reviews/2026-09-26-review-validation-pass-6.md) re-verified
the numbers this document relies on.

## The one defect, stated once

Eight findings across four passes have the same shape:

> A correct primitive exists. Correctness depends on a convention about where it is
> called. The convention is enforced by memory.

| Finding | Primitive | Convention |
| --- | --- | --- |
| Q2 | `ResponseExecutionBinding::validate()` | remember to call it after deserializing |
| Q3 | `require_execution_mode(Live)` | remember to call it on every live path (5 sites today) |
| Q4 | signature coverage of `execution` | remember that this is what blocks strip-to-legacy |
| R1 | eight guard comparisons before `u64` subtraction | remember to guard the ninth |
| R2 | `StateMachineError::Shape(#[from] ResponseShapeError)` | remember to use `?` instead of `map_err(\|_\| InvalidDispatch)` |
| R4 | `pub const RESPONSE_AFFECTED_SET_DOMAIN` | remember to import it rather than redeclare the bytes |
| S2 | `canonical_json_bytes_from_str` (strict) | remember which entry point untrusted text requires |
| S3 | tenant classification | remember which principal enforces each table's boundary, and that possession of an identifier is authority only under a stated bearer contract |

Hunting instances has diminishing returns. The design below makes each row a
compile error or a gate failure instead of a review comment.

## Two new findings from this pass

Designing the types required measuring how the codebase already uses them.

### T1. The `Verified*` prefix is a type guarantee in 116 places and a naming convention in 45

169 named-field structs are called `Verified*`, `Authorized*`, `Admitted*` or
`Validated*` in production code. Field visibility:

| Fields | Count | Meaning |
| --- | --- | --- |
| all private | 116 | constructible only through the module's constructor: a real token |
| all `pub(crate)` or crate-mixed | 4 | constructible by literal anywhere in the crate |
| all `pub` | **45** | constructible by literal anywhere in the workspace |
| mixed | 3 | |

**18 of the 45 all-`pub` types live in TCB crates**, including `VerifiedCapability`
(`chio-kernel-core/src/capability_verify.rs`, 7 fields, the result of capability
verification), `VerifiedPassport`, `VerifiedSecurityEvent`,
`VerifiedActiveResponseOperatorCapability`, `VerifiedApprovalSetBody` (12 fields),
`VerifiedSupplementalQuotaClaim` (18 fields) and `AuthorizedBudgetHold`.

**Four of those also derive `Deserialize`:** `VerifiedCapabilityJson`,
`VerifiedSecurityEvent`, `VerifiedApprovalSetBody`, `VerifiedIsolationEvidence`. A
wire payload can therefore *assert* that it is verified, and the type system will
agree.

A nuance that keeps this honest: an all-`pub` `Verified*` struct is a hole only if a
downstream consumer accepts the type as proof. Where it is a plain data carrier
returned from a verifier and every consumer re-checks, it is a naming smell. That
distinction cannot be settled by inspection for 45 types, which is the point; the
four `Deserialize` cases are the sharp edge regardless, because deserialization is
a constructor the module does not control.

Standard rule 2.2 called this pattern "used well across the reviewed paths and the
single strongest thing about the current design." That was 70 percent true. The
rule has been qualified.

### T2. Two error-code registries, and the security TCB uses the unregistered one

`crates/core/chio-errors` is a spec-driven URN registry: 114 `ErrorCodeSpec`
constants generated from `spec/`, with `Domain`, `Severity` and `Code`. The security
port layer does not use it. `chio-security-types` declares its own
`ErrorCode(String)` with five ad-hoc values (`store.unavailable`, `store.conflict`,
`store.invalid_data`, `store.integrity_failure`, `invalid.identifier`) and has no
dependency on `chio-errors`. `PortError { kind, code }` therefore carries a code that
exists in no registry, and the response path's `StateMachineError` carries none at
all.

This matters for mechanism C: a structured rejection is only as useful as the
registry it maps onto.

## The three mechanisms

Each mechanism is a contract plus a sketch in the house idiom already present in
`Digest32` and `CanonicalBody` (private field, `#[must_use]` constructor,
`#[serde(transparent)]` or `try_from`, accessors only). Nothing here introduces a
new idiom; it applies the existing one where it was skipped.

### Mechanism A: evidence tokens

**Contract.** A check produces a value; the operation consumes the value. The
value has private fields, no `Default`, no `From<Unverified>`, no `Deserialize`, and
exactly one constructor, which *is* the check. Accessors are read-only. The
compiler then rejects the operation without the check.

**Sketch: the five mode-check sites become three types, none of them constructible
from a caller's assertion.** The first
version of this sketch had a single `LiveAuthorizedPlan::authorize(plan,
commit_mode)`. The external review's finding R1 showed why that is wrong: a caller
supplying a resume mode obtained a token for a legacy plan with no durable proof,
and private fields do not repair a public constructor that accepts the caller's
assertion of recovery provenance. The existing code keeps fresh admission and
committed recovery apart (`active_response_committed_recovery.rs:408` verifies the
durable operation, exact binding, committed approval and executor identity), and
the types must too.

```rust
/// A plan admitted fresh. The only path to a value is this constructor, which
/// requires provenance bound to the live mode; fresh kernel admission and fresh
/// dispatch accept this type and nothing else.
#[derive(Debug)]
pub struct FreshLiveAdmission {
    plan: ResponsePlan,
}

impl FreshLiveAdmission {
    pub fn admit(plan: ResponsePlan) -> Result<Self, DispatchRejection> {
        match &plan.provenance {
            PlanProvenance::Bound(binding) if binding.mode() == ResponseExecutionMode::Live => {
                Ok(Self { plan })
            }
            PlanProvenance::Bound(binding) => {
                Err(DispatchRejection::ExecutionMode { observed: binding.mode() })
            }
            PlanProvenance::Legacy => Err(DispatchRejection::LegacyPlanFreshDispatch),
        }
    }

    #[must_use]
    pub fn plan(&self) -> &ResponsePlan {
        &self.plan
    }
}

/// Approval evidence recovered with a committed dispatch, as durable readback
/// found it. Automatic execution has no admission operation; governed execution
/// binds the operation and approval set that authorized it.
#[derive(Debug)]
pub enum CommittedApproval {
    Automatic,
    Governed(ActiveResponseDispatchPermit),
}

/// Authority to resume one exact dispatch the installed executor durably
/// committed. Constructible only inside the recovery module, from the record
/// it verified against the store: tenant, dispatch, plan body hash, executor
/// identity and generation, commit mode, and the approval as recovered.
#[derive(Debug)]
pub struct CommittedDispatchAuthority {
    tenant_id: TenantId,
    dispatch_id: DispatchId,
    plan_body_hash: Digest32,
    executor_generation: NonZeroU64,
    commit_mode: CommittedResumeMode,
    approval: CommittedApproval,
}

impl CommittedDispatchAuthority {
    /// Module-private: only the durable dispatch verification calls it.
    fn from_verified(verified: &VerifiedCommittedDispatch) -> Self {
        /* copy the bound identities out of the verified record */
    }
}

/// Authority to resume a governed admission commitment that is durable but has
/// no dispatch row: the crash landed after the admission commit and before the
/// executor's commit. It authorizes no execution. It authorizes re-entering
/// the ordinary live admission path with the committed operation bound, so a
/// second admission cannot be minted for the same commitment.
#[derive(Debug)]
pub struct CommittedAdmissionAuthority {
    tenant_id: TenantId,
    operation_id: AdmissionOperationId,
    operation_version: u64,
    plan_body_hash: Digest32,
    governed_intent_hash: Digest32,
    approval_set_hash: Digest32,
}

impl CommittedAdmissionAuthority {
    /// Module-private: only the governed commitment verification calls it.
    fn from_verified(verified: &VerifiedCommittedAdmission) -> Self {
        /* copy the bound identities out of the verified record */
    }
}
```

`prepare_response_dispatch` for fresh dispatch and both kernel admission entry
points take `FreshLiveAdmission`. The two recovery entry points map onto the two
recovery authorities: `recover_committed_active_response`
(`active_response_committed_recovery.rs:320`) verifies an exact executor-committed
dispatch and yields `CommittedDispatchAuthority`, whose approval is `Automatic`
where `validate_committed_governed_operation` (`:828`) finds no admission
operation and `Governed(permit)` where it does; `reconstruct_pre_dispatch_active_response_admission`
(`:164`) and `resume_dispatch_committed_active_response` verify a governed
commitment with no executor commit and yield `CommittedAdmissionAuthority`, which
re-enters the live admission path with the operation bound. Fresh admission
accepts neither recovery type, by signature. Both recovery authorities are
declared in the kernel's recovery module beside the verified records they are
built from, with module-private constructors: `pub(in path)` cannot cross the
crate boundary from `chio-security-types`, where `FreshLiveAdmission` lives with
the plan type. The inverse rule at `state_machine.rs:686-687` disappears because
each type carries its own rule. A live path that forgets the check does not
compile, and a caller cannot reach a resume rule by naming a mode.

The first correction of this sketch had one `CommittedResumeAuthority` with a
mandatory `operation_id: AdmissionOperationId`. The follow-up review's finding F2
showed that a universal resume token with a mandatory governed operation either
strands automatic recovery, which has no admission operation, or invites an
untyped exception; the approval enum and the second authority are that
correction. The negative tests include: a legacy plan plus a caller-selected
resume mode with no durable commitment, rejected with its own variant; an
automatic committed dispatch resuming with no admission operation; a governed
commitment with no dispatch row that cannot be executed as a dispatch.

**Sketch: retrofitting a hollow `Verified*` type.** For a type that must cross the
wire, the wire form is by definition unverified, so it gets a different name:

```rust
/// Signed security event as received. Not yet verified.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSecurityEvent { /* pub fields are fine here: nothing trusts them */ }

/// A security event whose signature, schema and binding have been verified.
/// Not `Deserialize`: the only way to obtain one is `SignedSecurityEvent::verify`.
#[derive(Debug, Clone)]
pub struct VerifiedSecurityEvent {
    event: SecurityEventBody,
    verifier: VerifierId,
}

impl SignedSecurityEvent {
    pub fn verify(self, trust: &TrustRoots) -> Result<VerifiedSecurityEvent, EventRejection> { /* ... */ }
}
```

The 45 all-`pub` types are migrated on this shape when touched, the 4 `Deserialize`
ones first.

### Mechanism B: constrained values

**Contract.** The value cannot exist in an invalid state. Validating constructor;
`#[serde(try_from = "...Wire")]` so deserialization is the validation; no `Deref`
to the raw representation; at most one named exit to the raw form, for storage or
wire, and that exit is greppable.

**Sketch: untrusted text (S2).**

Implementation checkpoint (2026-09-27): the implemented type borrows the owner's
bounded buffer as `UntrustedJsonText<'a>` and has no raw-storage escape hatch.
Its distinct methods preserve strict external I-JSON, lossless native signed
JSON (including full-width `u64`) and exact canonical-byte contracts. This
refines the ownership and numeric-domain assumptions in the original sketch
below. See [signed JSON boundaries](../../security/signed-json-boundaries.md).

```rust
/// JSON text whose bytes originated outside this process. The only path from
/// here to canonical bytes is the strict parser; the permissive typed-value
/// canonicalizer is unreachable without `into_raw_for_storage`, which is gated.
#[derive(Debug)]
pub struct UntrustedJsonText(Box<str>);

impl UntrustedJsonText {
    pub fn from_wire(bytes: &[u8], bound: usize) -> Result<Self, WireError> {
        if bytes.len() > bound { return Err(WireError::TooLarge { bytes: bytes.len(), bound }); }
        let text = core::str::from_utf8(bytes).map_err(|_| WireError::NotUtf8)?;
        Ok(Self(text.into()))
    }

    pub fn canonicalize(&self) -> Result<CanonicalBody, CanonicalError> {
        canonical_json_bytes_from_str(&self.0).and_then(CanonicalBody::new)
    }

    /// Named exit. Listed in the escape-hatch gate.
    #[must_use]
    pub fn into_raw_for_storage(self) -> Box<str> {
        self.0
    }
}
// Deliberately absent: Deref<Target = str>, AsRef<str>, Display, From<String>.
```

**Sketch: an accounting quantity (R1).**

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct ExposureUnits(u64);

impl ExposureUnits {
    pub const ZERO: Self = Self(0);
    pub const MAX: Self = Self(MAX_EXPOSURE_UNITS);

    pub fn new(units: u64) -> Result<Self, BudgetStoreError> {
        (units <= MAX_EXPOSURE_UNITS).then_some(Self(units))
            .ok_or(BudgetStoreError::ExposureOutOfRange { units })
    }

    pub fn try_sub(self, other: Self) -> Result<Self, BudgetStoreError> {
        self.0.checked_sub(other.0).map(Self)
            .ok_or(BudgetStoreError::ExposureUnderflow { have: self, take: other })
    }

    pub fn try_add(self, other: Self) -> Result<Self, BudgetStoreError> {
        self.0.checked_add(other.0).filter(|v| *v <= MAX_EXPOSURE_UNITS).map(Self)
            .ok_or(BudgetStoreError::ExposureOverflow { have: self, add: other })
    }

    /// Named exit for SQL binding. Listed in the escape-hatch gate.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}
// Deliberately absent: impl Sub, impl Add, Deref<Target = u64>.
```

The four implementations of the release invariant (in-memory store, SQLite store,
composite transitions, formal models) collapse into calls to `try_sub`, and the
`overflow-checks` backstop from Packet 0.2 becomes the second line rather than the
first. The SQL `>= ?` predicate stays as the third.

**Sketch: domain separation as a closed enum (R4).**

```rust
/// Every signature and hash domain in the workspace. One declaration per
/// payload type; the byte string appears exactly once, here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Domain {
    ResponseEffect,
    ResponseRequest,
    ResponseTransition,
    ResponseAffectedSet,
    KeyLogArtifactTimeAnchor,
    // ... 232 variants after deduplication
}

impl Domain {
    #[must_use]
    pub const fn bytes(self) -> &'static [u8] {
        match self {
            Self::ResponseEffect => b"chio.response-effect.v1\0",
            Self::ResponseRequest => b"chio.response-request.v1\0",
            // ...
        }
    }
}

#[cfg(test)]
mod domain_registry_tests {
    // Every `bytes()` value is distinct and matches `chio.<area>.<payload>.v<N>\0`.
    // A duplicate or a malformed shape is a test failure, not a grep.
}
```

The eight duplicated declarations become one variant each. Producer and verifier
cannot disagree about a domain because there is nothing to disagree with. The
`PLACEHOLDER-SIGNATURE-OVERRIDE-IN-PRODUCTION` value becomes a `#[cfg(test)]`
variant or is deleted.

### Mechanism C: structured rejection

**Contract.** Every denial names the rule that fired and keeps its cause. One
variant per rule, or one variant carrying a closed discriminant. Inner errors are
preserved through `#[source]` (`thiserror`'s `#[from]`), never `map_err(|_| ...)`.
Every variant maps to a registered code.

**Sketch.**

```rust
/// Why a response dispatch was refused. One variant per rule, so a test, a
/// receipt and an operator can each tell which rule fired.
#[derive(Debug, thiserror::Error)]
pub enum DispatchRejection {
    #[error("plan execution mode is {observed:?}; live dispatch requires Live")]
    ExecutionMode { observed: ResponseExecutionMode },
    #[error("legacy plan cannot acquire fresh dispatch authority")]
    LegacyPlanFreshDispatch,
    #[error("authorization capability digest does not match the plan")]
    CapabilityDigestMismatch,
    #[error("executor authority generation must be nonzero")]
    ZeroExecutorGeneration,
    #[error("authorized at {authorized_at:?}, outside plan window [{created_at:?}, {expires_at:?})")]
    AuthorizationOutsideWindow { authorized_at: UnixMillis, created_at: UnixMillis, expires_at: UnixMillis },
    #[error("initial lease is outside the plan window")]
    LeaseOutsideWindow,
    #[error("approval requirement does not match the commit mode")]
    ApprovalCommitModeMismatch,
    #[error("resume requires a governed approval")]
    ResumeRequiresGovernedApproval,
    #[error("snapshot has no execution dispatch or already carries an authorization hash")]
    SnapshotNotDispatchable,
    #[error(transparent)]
    Binding(#[from] ResponseShapeError),
}

impl DispatchRejection {
    /// The registered code, so receipts and logs carry a stable identifier.
    #[must_use]
    pub const fn code(&self) -> &'static chio_errors::ErrorCodeSpec { /* ... */ }
}

// In StateMachineError:
//     #[error(transparent)]
//     InvalidDispatch(#[from] DispatchRejection),
```

The response path is the first application, not the whole program: across the
security TCB there are up to 2,102 `map_err(|_| ...)` discards in production
files (`chio-store-sqlite` 833, `chio-control-plane` 359, `chio-kernel` 324,
`chio-secret-broker` 164, `chio-quarantine` 105, `chio-cage` 104), 291 error-enum
variants whose only payload is a `String` or `&str` (`chio-kernel` 133,
`chio-store-sqlite` 67, `chio-core-types` 40), and 82 variants that preserve a
cause through `#[source]` or `#[from]`. Mechanism C is a TCB-wide migration that
starts where Packet 1 needs it. The six `InvalidDispatch` return sites in
`state_machine.rs` (`:685`, `:687`, `:696`, `:707`, `:715`, `:878`) map onto these
variants; the `||` at `:689-696`
splits into its six conditions. `StateMachineError::Shape(#[from]
ResponseShapeError)` already exists, which means the new mode check could have
written `?` and kept the cause; it wrote `.map_err(|_| InvalidDispatch)` and lost
it. The mechanism makes the lossy form the harder one to type.

Negative tests then assert
`matches!(err, StateMachineError::InvalidDispatch(DispatchRejection::ExecutionMode { .. }))`
and mean something. Packet 4's fuzz oracles assert which boundary refused.

**Registry.** `PortError` should carry `chio_errors::Code` and the five ad-hoc
`chio_security_types::ErrorCode` strings should be registered in `spec/` and
generated like the other 114. Two registries will drift; one cannot.

## Mechanism D, cross-cutting: the escape-hatch gate

Every type above needs at most one unchecked path, for tests, migration or storage
readback: `for_test`, `from_stored`, `into_raw_for_storage`, `get`. Today the
workspace has seven such functions in `core`, `security` and `kernel`
(`for_test` x2, `from_raw`, `from_trusted_selection`, `from_trusted_context`, and
two Kani `assume_*` helpers). That surface is small enough to enumerate.

A gate, shaped like the hygiene gate with its ratchet and self-test, lists the
allowed escape hatches by path and name and fails on a new one. The mechanisms
above convert "remember to call X" into "the compiler rejects, and the one escape
is greppable and reviewed."

## What this design does not cover, on purpose

- **OS boundaries.** Fork safety in `pre_exec`, seccomp argument constraints and
  Landlock rules are correct by careful construction and cannot be typed. The
  standard protects them with comments (rules 9.4, 9.5) and native probes
  (correction 2A). The pass 6 validation found the seccomp helper already rejects
  an unknown constraint key at launch, which is the right place for that check.
- **Gates and profiles.** Q1 (`include!` blind spot) and R1's profile half are
  tooling, not types. Packet 0 owns them.
- **Measurement.** P2 is a benchmark gap. No type fixes it.
- **Lock policy.** S1 is a decision about panic containment, applied uniformly.
  Packet 10.1 owns it and it is coupled to Packet 0.2.

## Migration order

Ordered by what unblocks what, then by blast radius.

1. **Mechanism C for the response path** (correction 1D). Prerequisite for testing
   A and B strongly. Also register the five ad-hoc port codes.
2. **Mechanism A for the five mode-check sites** (correction 1B), then for the four
   `Deserialize` hollow `Verified*` types in `chio-security-types` and
   `chio-core-types`, which are the forgeable-from-wire cases.
3. **Mechanism B, `Domain` enum** (correction 1E generalized). Zero behavior
   change, provably byte-identical, removes the eight duplicates and the
   placeholder in one commit.
4. **Mechanism B, `ExposureUnits`** (Packet 8). Money path; sequenced after
   Packet 0.2's `overflow-checks` backstop is in place.
5. **Mechanism B, `UntrustedJsonText`** (Packet 10.2), one boundary at a time,
   starting with the signed simulation report because it is new.
6. **Mechanism D gate** as soon as the first A/B type lands, so escape hatches are
   counted from the start.
7. **Remaining 14 TCB hollow `Verified*` types** as their modules are touched by
   Packet 7.

## Acceptance

- A `compile_fail` test per mechanism A type proving the literal does not compile
  and the operation does not accept the unverified form.
- A `try_from` rejection test per mechanism B type proving an invalid payload does
  not deserialize.
- Negative tests on the response path assert a `DispatchRejection` variant, and
  the mutation check from standard rule 10.2 confirms each fails for the named
  reason.
- The escape-hatch gate passes on its allowlist and fails on its violating
  fixture.
- Count of all-`pub` `Verified*`/`Authorized*` types in TCB crates: 18 today, 0 at
  exit. Count of all-`pub` types that also derive `Deserialize`: 4 today, 0 at
  exit.
- One error-code registry.

## Execution review (October 1, 2026)

Reviewed at `a2630c20a1` in the [response path review](../../history/reviews/2026-10-01-execution-review-response-path.md), [signed input and FROST review](../../history/reviews/2026-10-01-execution-review-signed-input-frost.md), [campaign audit](../../history/reviews/2026-10-01-execution-review-campaign-audit.md). The cross-cutting verdict is in the [pass 9 execution review](../../history/reviews/2026-10-01-execution-review.md).

**Verdict:** Partly met. Mechanism A landed for the response path and the sealed proofs; mechanism B landed as a borrowed wrapper whose permissive method sits on the same type as the strictest one; mechanism C regressed at the kernel seam; mechanism D was never started.

Open findings against this plan:

- **CA5 and RP8, Medium.** The `Verified*`/`Authorized*` acceptance count was met partly by renaming; under the campaign's census all-pub types went 29 to 18 and the `Deserialize` subset 11 to 7, against a target of 0 and 0.
- **CA12, Low.** Compile-fail tests cover 8 of 17 sealed types, none pins its failure reason, and `ActiveResponseExecutionRequest` has none (RP6).
- **RP2, Medium.** `DispatchRejection` becomes a plain string on the kernel path production dispatch uses.
- **SF1 and SF8, Medium.** `UntrustedJsonText` names the parsing choice but does not make a wrong choice impossible, and the gate cannot see the choice.
- **CA7, Low.** One error registry is not achieved; two unregistered URNs were added.
- **RP6, Low.** No escape-hatch gate exists; escape hatches went from seven to eight.

**Next:** Split the decode contracts into distinct types (SF8), carry `DispatchRejection` through the kernel seam (RP2), and build the escape-hatch gate before adding more sealed types.

## Compliance and product-truth review (October 1, 2026)

The [compliance and product-truth review](../../history/reviews/2026-10-01-compliance-product-truth-review.md) re-verified at `122414b48e` the product defects behind the repository's compliance, security and supply-chain claims: 69 findings, 3 High. Two findings fit this design's aim of making defects unrepresentable:

- **KG4, Medium.** Capability constraints that nothing enforces are accepted at issuance:
  `TableAllowlist` is read by no guard, `OperationClass` only by the vector guard, and
  `ensure_capability_issuance_supported` is a no-op. A constraint should be unrepresentable unless an
  installed enforcer claims it.
- **KG5, Medium.** A HushSpec policy without tool rules compiles to a `*/*` grant.
