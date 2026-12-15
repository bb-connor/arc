# A8x: a bounded clock skew on not-before for cross-host time windows

Raised by the lead on 2026-12-12 from card a8a-7. Normal priority. Size S. Owner WS2. Written by the plan steward.

Evidence tags: **[V]** read on arc `origin/main` on 2026-12-12; **[U]** not verified (section 9).

## 1. Goal

A capability token issued on one host and checked on another is not refused because the issuer's clock runs a few seconds ahead. Today `CapabilityToken::validate_time` refuses whenever `now < issued_at` with no tolerance (`crates/core/chio-core-types/src/capability/token.rs:1058-1069` [V]), and every issuance path stamps `issued_at: now` with no backdating (`chio-kernel/src/authority.rs:553, 575, 620`; `chio-control-plane` `passport_verifier.rs:764`, `trust_control/config_and_public.rs:1268`, `finding_operator_purchase.rs:828, 1400`, `passport_handlers.rs:661`, `service_types/requests.rs:424`, `finding_challenge_coordinator/enforcement_settlement.rs:411` [V]). So a fresh token from an issuer whose clock is one second ahead of the sidecar's is refused as not yet valid.

After this card: one constant, `NOT_BEFORE_SKEW_SECS: u64 = 30` in `chio-core-types`, is applied to **not-before only**. A token is valid when `now + NOT_BEFORE_SKEW_SECS >= issued_at` and `now < expires_at`. Expiry gets no tolerance. The precedent is DPoP, which already tolerates 30 seconds of future-dated `issued_at` and nothing on expiry (`chio-kernel/src/dpop.rs:164-177` [V]).

Not done: no per-deployment setting, no environment variable, no skew on expiry, and no backdating at the issuance sites (the issuers keep stamping the true time).

## 2. Branch

`pq/a8x`, from arc `main`. No dependency on other cards; if a1a has merged, `verify_signature_with_floor_at` is already gone and only `verify_signature_at` calls `validate_time`.

## 3. Files and crates

| Path | Change |
|---|---|
| `crates/core/chio-core-types/src/capability/token.rs` | Add `pub const NOT_BEFORE_SKEW_SECS: u64 = 30;` with a doc comment naming the rule (not-before only, never expiry). `is_valid_at` (1053-1055 [V]) and `validate_time` (1058-1069 [V]) use `now.saturating_add(NOT_BEFORE_SKEW_SECS) < self.issued_at` as the not-yet-valid test. `CapabilityNotYetValid { not_before }` keeps reporting the token's `issued_at`. `is_expired_at` is unchanged. |
| `crates/core/chio-core-types/src/capability/governance.rs` | `GovernedUpstreamCallChainProof::{is_valid_at, validate_time}` (340-360 [V]) and `CallChainContinuationToken::{is_valid_at, validate_time}` (561-580 [V]) get the same not-before rule with the same constant, because both are signed on one host and checked on another [U, see section 9]. `MeteredBillingQuote::is_valid_at` (113 [V]) is not changed: a quote is checked by the host that issued it [U]. |
| `crates/core/chio-core-types/src/lib.rs` | Re-export `NOT_BEFORE_SKEW_SECS` next to the capability types. |
| `crates/core/chio-core-types/src/capability/runtime_attestation.rs` | Line 137 [V] uses `is_valid_at` of an attestation type. The worker reads where attestations are produced: if an attester on another host signs them, apply the same rule; if not, leave it and say so in the PR. |
| `docs/` | The capability token reference gets one sentence: "A token is accepted from 30 seconds before its `issued_at`; it is never accepted at or after `expires_at`." The worker finds the page that documents the validity window (search inside `docs/reference` only). |

No wire, schema or signed-body change. No new error variant.

## 4. Plan corrections that apply

None. Record in `ASSUMPTIONS.md` that cross-host not-before uses a 30-second tolerance, ruled 2026-12-12.

## 5. Dependencies and overlaps

- a1a deletes `verify_signature_with_floor_at`; whichever merges second resolves the trivial conflict.
- a8a-7's harness backdates its tokens by 30 seconds because of zero skew. After this card it may stop backdating; that is a8a-7's choice, not required.
- w1a rewrites `token.rs` on the cutover branch; it keeps this rule (the cutover branch syncs from main).

## 6. Must not change

- Expiry: `now >= expires_at` refuses, exactly as today, everywhere.
- The time sources callers pass as `now`.
- Execution nonces and DPoP proofs, which have their own windows (`execution_nonce.rs:137`, `dpop.rs`).
- Receipts, anchors and Rekor witness checks (`chio-anchor/src/witness/rekor.rs:731, 802` call a different `validate_time`).

## 7. Tests

In `crates/core/chio-core-types/src/capability/tests.rs`, replacing the assertions at 137 and 146 that a token is invalid one second before `issued_at` (cite #2054 in the commit for the changed assertions):

| Test | Asserts |
|---|---|
| `token_is_valid_within_the_not_before_skew` | `issued_at = 1000`: valid at 970 and at 999; `validate_time(970)` is `Ok`. |
| `token_is_refused_beyond_the_not_before_skew` | Refused at 969 with `Error::CapabilityNotYetValid { not_before: 1000 }`, matched on the variant and field. |
| `expiry_gets_no_skew` | `expires_at = 2000`: refused at 2000 and 2001 with `CapabilityExpired { expires_at: 2000 }`; valid at 1999. |
| `not_before_skew_does_not_overflow` | `now = u64::MAX`, `issued_at = u64::MAX`: no panic; result by the rule. |
| `call_chain_continuation_token_uses_the_same_skew` and `upstream_call_chain_proof_uses_the_same_skew` | The 970 / 969 boundary for each type changed in governance.rs. |

One kernel test: `capability_from_an_issuer_25_seconds_ahead_is_accepted` in the kernel's capability verification tests (the worker places it beside the existing time-window test), issuing with the kernel authority at `now + 25` and evaluating at `now`.

## 8. Acceptance evidence

1. `cargo test -p chio-core-types` and `cargo test -p chio-kernel` on the build lane.
2. `cargo clippy` for both crates with `-D warnings`.
3. `git grep -n 'NOT_BEFORE_SKEW_SECS' HEAD -- crates` shows the constant once in its definition and only in the not-before tests and checks.
4. `git grep -n -E 'expires_at.*SKEW|SKEW.*expires_at' HEAD -- crates` prints nothing.
5. No em dashes in changed files.

## 9. Unverified

- **[U]** That `CallChainContinuationToken` and `GovernedUpstreamCallChainProof` are signed on one host and checked on another. If the worker finds both sides always on one host, leave that type unchanged and say so.
- **[U]** That `MeteredBillingQuote` is checked only where it was issued.
- **[U]** Who signs runtime attestations (section 3).
- **[U]** The kernel test file for capability time windows was not located.

## Steward rulings on the worker's design-gap report (2026-12-12)

The worker stopped before writing any code and listed nine findings with lines on `main` `2949907fc5`. Rulings:

**Q1, the verified predicate: split into a8x-0, which a8x depends on.** The kernel admits capabilities through `chio-kernel-core`'s formally verified `classify_time_window` (`formal_aeneas.rs:200-216`, its Creusot contract, the Kani reference at `kani_harnesses.rs:98-115`, the Aeneas extraction and the Lean equivalence theorems `production.toml:86-87`, `proof-manifest.toml:109, 166`). The same predicate also serves the browser, mobile and wasm kernels. a8x-0 changes that predicate and its whole proof stack, and nothing else:
- The skew is a **constant**, not a parameter and not a setting: `NOT_BEFORE_SKEW_SECS: u64 = 30` defined in `formal_aeneas.rs`, so that Aeneas extracts it.
- The predicate is `issued_at <= now.saturating_add(NOT_BEFORE_SKEW_SECS) && now < expires_at`. The Creusot `ensures` says exactly that, with the saturating add written out (`issued_at@ <= min(now@ + 30, u64::MAX@)`), and so do the Kani reference predicate and the Lean model. The Aeneas output is regenerated, and the two equivalence theorems are re-proved, not weakened.
- Expiry is unchanged in every layer.
- `chio-core-types` re-uses the value: its `NOT_BEFORE_SKEW_SECS` is defined as the kernel-core constant if the dependency direction allows it. Otherwise it is a separate constant with a test asserting the two are equal.
- Tests: the Kani harness covers the boundary (accepted at `issued_at - 30`, refused at `issued_at - 31`) and `u64::MAX`; the mutation evidence for P3 is regenerated.
- If a proof lane (Aeneas, Lean or Creusot) cannot run on the build host, the worker stops and reports. The card does not land with a proof marked as skipped.

a8x (this card) then lands on top. Its kernel test `capability_from_an_issuer_25_seconds_ahead_is_accepted` passes only once a8x-0 is in.

**Q2, `GovernedApprovalToken`: yes.** Approvers sign on other hosts (threshold approval, the remote MCP approvals, the SQLite collector). `governance.rs:1590-1607` gets the same not-before rule, with tests at the 970/969 boundary.

**Q3, `RuntimeAttestationEvidence`: out of a8x.** It and the control plane's upstream attestation checks (Azure `nbf`, Google, Nitro, certificate validity) are freshness policy for third-party statements. Giving one layer a tolerance and leaving the others at zero would be inconsistent. They stay at zero skew and unchanged in this card, and `runtime_attestation.rs` is not touched. The follow-up is recorded in `cutover-wave-items.md`: one clock-skew policy for third-party attestations.

**Q4, `delegate_with_receipt`: yes.** A delegator on a host behind the parent issuer must be able to delegate a fresh parent. `attenuation.rs:1049-1053` refuses only when `signed_at.saturating_add(NOT_BEFORE_SKEW_SECS) < parent.issued_at`. Tests: a delegation 25 seconds "before" the parent's `issued_at` is accepted, and one 31 seconds before is refused.

**Finding 8, adversarial vectors.** The worker reads the three vectors at `chio-adversarial-suite/src/lib.rs:406, 428, 447`. Any vector whose `now` lies within 30 seconds of `issued_at` moves to `issued_at - 31`, so that it still tests "not yet valid" outside the tolerance. The vector's expected outcome does not change, and no vector is deleted. The same applies to the `chio-core-types` tests listed in finding 8.

**Finding 7:** the docs sentence goes after `docs/reference/BINDINGS_API.md:121`.

Lane set: `chio-core-types`, `chio-kernel-core`, `chio-kernel`, `chio-adversarial-suite`, with clippy on each. The proof lanes run with a8x-0.

## Scope additions (steward and lead, 2026-12-12, from the a8x-0 worker's findings)

1. **The second zero-skew check is in scope.** `chio-kernel` `request_matching.rs:180-187` (`check_time_bounds`) is called from `async_evaluation_core.rs:251`, `evaluation_entry.rs:434` and `nested_flow_evaluation.rs:267`. It is routed through the core skew constant, with one test per evaluation path:
   - `async_evaluation_accepts_token_25s_ahead`
   - `entry_evaluation_accepts_token_25s_ahead`
   - `nested_flow_evaluation_accepts_token_25s_ahead`
   - and the matching `_refuses_token_31s_ahead` tests.
2. **Spec text moves in the same PR.** `spec/PROTOCOL.md:1208`, and the IETF draft at lines 1266, 2949, 3165, 3607, 3701 and 5790, state the 30 s not-before allowance, with no allowance on expiry. chio-docs drafts the text and the worker commits it in the a8x PR.
3. **The constant lives in two places.** `chio-core-types` keeps its own `NOT_BEFORE_SKEW_SECS`, with an equality test against `chio_kernel_core::NOT_BEFORE_SKEW_SECS`, because core-types is upstream of kernel-core.
4. **Formal mirror.** a8x runs `cargo xtask check formal-mirrors --bless` for `token.rs`, so the Lean `CapabilityToken.isValidAt` mirror agrees with the new predicate. The diff of the blessed mirror is in the PR.
5. **Audit of other time checks.** The worker greps capability and approval admission for every other not-before, `nbf` or `issued_at` comparison, in `crates/kernel`, `crates/core` and `crates/platform` one directory at a time. The PR lists each one as either routed through the constant or justified at zero skew. Runtime attestations stay at zero.
6. **SDK and conformance vectors.** Any vector in another language that encodes the time window (look in `spec/vectors`, `sdks/*/tests` and the conformance crate) is updated in the same PR, or listed in the PR as having no window.
7. **Left untouched on purpose (accepted):** `formal/aeneas/verified_core.rs` (a pilot fixture), the error text at `chio-kernel-browser` `pure.rs:385`, and `docs/papers` `derived-macros.tex`.
