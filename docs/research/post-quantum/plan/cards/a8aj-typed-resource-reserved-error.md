# a8aj: a typed refusal for a reused runtime participant resource

Phase A, MEDIUM priority, on main. Size **S**. Owner WS3 (kernel). Steward-written, 2026-12-12, from main-green-xs's stop on PS-TH-15.

## 1. Why
Reusing a treaty continuation or a destructive lease IS refused on main. The store check is `chio-store-sqlite` `admission_operation_store/runtime_participant.rs:189-203`, and a resource consumed at dispatch commit is never released (about line 297). But the refusal is `AdmissionOperationStoreError::Invariant("runtime participant resource is already reserved")`. That is a generic string error:
- `contention.rs:70` and `crash.rs:240` match on the string;
- on `2949907fc5`, the PS-TH-15 fixture names `treaty_runtime_hook_denies_replayed_continuation`, absent from `chio-runtime-core`. The destructive lease comment in `post_dispatch_retention.rs:454` describes a retry, while its assertion measures retention.

The missing test filter blocks PS-TH-15 on this baseline. This is a static finding, with the live run required below.

## 2. Change
- **Store.** Add `AdmissionOperationStoreError::ResourceReserved { kind: RuntimeParticipantKind }` in `chio-kernel/src/admission_operation/store.rs`, propagating `resource.kind()`, returned by the check at `runtime_participant.rs:189-203` in place of the `Invariant` string. `Invariant(String)` stays for real invariant breaks only.
- **Kernel.** `chio-kernel/src/admission_operation.rs` (the operation enum, distinct from the same-named security-admission type) `AdmissionOperationError` gains a matching `ResourceReserved { kind }` variant. It maps to one stable failure code per kind, including `TreatyContinuation` (`chio_treaty_continuation_replay`, pinned by PS-TH-15), `DestructiveLease` (`destructive_lease_replay`) and `SwarmContinuation` (third kind in `admission_operation/runtime_resource.rs`). Codes are added to the chio-errors code list, and the mapping is exhaustive (no `_ =>` arm).
- **Callers.** Exercise the variant at the store boundary. The integration tests in `chio-runtime-core/tests/runtime_admission/operation_owned/combined/{contention,crash}.rs` receive a denied response. Propagate the typed discriminator through the error mapping, assert its stable code at this boundary and preserve the invocation, history and integrity checks. A scoped grep must find zero substring matches for the old resource-specific reason. Other invariant errors retain their own messages.

## 3. Tests (negative, by name)
The first two use fresh requests against a consumed resource, isolating one resource kind per case. Assert the specific typed refusal and zero additional dispatches. Preserve exact-operation replay semantics.
- `second_request_reusing_a_consumed_treaty_continuation_is_refused_before_dispatch`
- `second_request_reusing_a_consumed_destructive_lease_is_refused_before_dispatch`
- `concurrent_reservations_of_one_resource_admit_exactly_one`: two racing requests; exactly one wins, and the other gets `ResourceReserved`.
- `resource_reserved_failure_code_is_stable_per_kind`: pins the code strings.

## 4. Repoints
- Update PS-TH-15 in `examples/chio-3vendor/fixtures/treaty-runtime-negative-corpus.json:159-167` and the direct filter in `scripts/check-chio-live-treaty-buyer-closure.sh:162`. Preserve package `chio-runtime-core`, target `runtime_admission`, pre-dispatch and `dispatchExpected: false`. When `CHIO_THREAT_MATRIX_EMIT_CODE=1`, emit exactly one `CHIO_THREAT_MATRIX_CODE=<observed code>` from the assertion path. Never print the expected constant as a substitute.
- Run the lease test directly and record its actual target. There is no separate lease row in this pinned corpus.
- The comment at `chio-kernel` `post_dispatch_retention.rs:454` names the lease test.

## 5. Cutover interaction
`chio-store-sqlite` and `chio-kernel` are rewritten by w3a-0 and the store owner card. This card lands on main first. Those cards rebase onto it and keep the variant. No key or signature change is involved.

### Lock rehearsal

Use the full local chain `fb7b6377cb` → `2fcb23b288` → `7364db9dcc` → `3f4a524c12` when reconciling A8AJ. Each of the four nested locks gains the `chio-kernel` dependency on `chio-errors`. Verdict matrix and Proof Room also gain the local `chio-errors 0.1.0` package. Fuzz and CLI Docker already contained it. W4C reconstructed the original four package lists by reversing those changes alone.

The A8AE-1 combination at tree `6bff09ab55` also adds `chio-api-protect` → `chio-kernel-core` in root and CLI Docker. Preserve both changes. W4C reproduced all six lock hashes from the lead's successful offline locked metadata rehearsal **with Smithy and Hickory patches applied**. That main rehearsal excludes W4i retirement. Keep Hickory out of the pruned cutover graph. Require fresh integrated lock checks and security digest review. The original worker run passed ten commands but failed the aggregate lock gate.

## 6. Acceptance
- the four tests pass;
- record exit codes for `bash scripts/check-chio-live-treaty-buyer-closure.sh --matrix-only` and `--runtime-only`, show the matching PS-TH-15 code and a nonzero executed test count, and distinguish any independent failing rows;
- clippy is clean;
- the string match is gone.
