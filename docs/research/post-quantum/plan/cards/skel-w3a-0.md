# skel-w3a-0: `chio-kernel` mechanical migration (everything w3a does not own)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: the one crate the map gives `w3a-0`. Card `w3a-kernel-authorities.md` owns the semantic authority work in this crate (its sections 3.3, 3.5, 5, 9 and 11, plus the steward's "Added scope": the four deletions, `src/dpop.rs`, the comptroller rename) and starts after w3a-0 merges. This skeleton lists every crypto site and marks which files w3a names; the rest is the w3a-0 remainder. Read with `git show`, `git ls-tree` and `git grep` on `origin/main`, in `crates/kernel/chio-kernel/` only. Nothing was built or run.

## 1. Crates

| crate path | purpose (`Cargo.toml` description) | owning card | wave | map hits | other cards that touch it |
|---|---|---|---|---|---|
| `crates/kernel/chio-kernel` | "Chio runtime kernel: capability validation, guard evaluation, receipt signing" | `w3a-0` (map line 161) | 3 | 1094 | `w3a` (semantic layer, after w3a-0). Phase A: a1a (deletes `src/boot.rs`, feature `pq`, hybrid tests in `src/kernel/tests/threshold_issuance.rs`, `threshold_verifiers.rs`, `boot_receipts.rs`, `src/kernel/signing_authority/forwarding_tests.rs`, four `tests/*hybrid*`/`pq_*` files; edits `src/receipt_support/signing.rs`, `src/compliance_certificate/tests.rs`), a1b (`src/settlement_drain_trust.rs:78-98`, `src/finding_pool_tests.rs:811-845`, `tests/threshold_approval_records.rs:33-67`, `src/kernel/active_response_artifact.rs:447-463`, `src/dpop.rs` doc line 18), a2 (leaves `src/kernel/construction.rs:1609`, `src/receipt_store.rs:806`, `src/checkpoint.rs` on the `Keypair` impl), a4b (`src/dpop/authority/tests.rs` fixture generator), a8a and a8c (`src/rng.rs`), a8g (`src/kernel/nonce_admission.rs:241-256`, no change), a8h (`src/approval.rs`, not read), a8i-2 (calls `src/dpop.rs` public items only), a8n (new `src/handle_store.rs`, `src/lib.rs` module line), a8x (`src/authority.rs`, `src/dpop.rs`). Cutover: w1b (CR-6 `src/kernel/responses/receipt_persistence.rs:49-60`, CR-7 `src/authority/replication.rs:192-231, 262-272`), w2c, w3c (B3: `src/dpop.rs` deleted, moved to w3a), w3s (F3, `src/receipt_store.rs:806-813, 856-862`), w8k (F9 is outside this crate), f1-kernel-artifacts (`src/checkpoint.rs` body), f2-cli-operator-config (`src/admission_operation.rs:98`, `src/admission_operation/runtime_participant.rs:55-61`), f2-trust-service-capability (`src/operator_report`). |

Workspace dependencies (map line 161): chio-appraisal, chio-bounded, chio-core, chio-core-types, chio-credit, chio-custody-hw, chio-egress-contract, chio-federation, chio-kernel-core, chio-link, chio-log-redact, chio-manifest, chio-metrics-spec, chio-response-model, chio-security-types, chio-settle, chio-supervisor, chio-swarm-authority (optional, feature `finding-market`), chio-tool-call-fabric, chio-underwriting, chio-weights. No direct `ed25519-dalek`, `p256`, `p384` or `ring` dependency in `[dependencies]`; all signing goes through `chio-core` / `chio-core-types`. Features on main: `default = ["delegation"]`, `finding-market`, `pq` (`chio-core-types/pq`, `chio-core/pq`; deleted by a1a), `admission-test-support`, `otel`, `dhat-heap`, `tokio-console-smoke`.

Map back edges (rule 4): `chio-kernel` tests need `chio-store-sqlite` (`w5-store-sqlite`); `chio-quarantine` (`w2-sweep`) tests need `chio-kernel`.

Size on main: 726 files under the crate (`git ls-tree -r`), of them 710 `.rs` and 4 `.inc` (`src/admission_operation.part1.inc` to `part3.inc`, `src/kernel/active_response_coordinator/execution_validation.inc`).

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` and `.inc` file of the crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `SigningAlgorithm::Ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `issuer_san`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` functions that check no signature (hash, ABI, WIT world, Kani, OTS, Merkle inclusion, manifest surface, provenance chain, quota, freshness, budget, contractual zero charge, `verify_exact`, `verify_no_effect`). "prod" means `src/` outside `#[cfg(test)]` modules (multi-line attributes handled) and `#[cfg(test)]` functions; `src/wrapper_refusals.rs` is counted as test (its module is `#[cfg(all(test, not(loom)))]`, `src/lib.rs:174`). Production rows include function definitions as well as call sites, so one call chain gives several rows; many `verify_*` rows are kernel admission checks whose names say verify and which call a signature check further down. The "API or type" column is the matched tokens, not a reading of the types.

**Owner column.** "w3a" means w3a names the file (sections 3.3, 3.5, 5, 9, 11 or Added scope; file level, so a large file such as `src/kernel/construction.rs` is marked w3a in full although w3a names only some lines). Files counted as w3a: `src/kernel/kernel_struct.rs`, `src/kernel/signing_authority.rs`, `src/tool_outcome/receipt_signing.rs`, `src/kernel/construction.rs`, `src/kernel/threshold_issuance.rs`, `src/execution_nonce.rs`, `src/admission_operation/execution_nonce/profile.rs`, `src/kernel/nonce_admission.rs`, `src/kernel/admission_coordinator/execution_nonce.rs`, `.../return_context/caller.rs`, `.../caller/report.rs`, `src/caller_delivery.rs`, `src/kernel/admission_coordinator/federation_context.rs`, `src/kernel/admission_coordinator/receipt_namespace.rs`, `src/kernel/validation.rs`, `src/kernel/admission_terminal_receipt.rs`, `src/admission_operation/projection/channel_terminal_authority.rs`, `src/kernel/dispatch.rs`, `src/kernel/evaluation/nested_flow_evaluation.rs`, `src/kernel/governed_validation.rs`, `src/kernel/responses/allow_responses.rs`, `src/kernel/session_ops.rs`, `src/kernel/effect_obligation.rs` and its `post_effect.rs`, `runtime.rs`, `recovery.rs`, `src/kernel/responses/receipt_persistence.rs`, `src/kernel/purchase_gate.rs`, `src/authority/replication.rs`, `src/authority.rs`, `src/kernel/validation/capability_evidence.rs`, `issuer_trust.rs`, `portable.rs`, the twelve `VerifiedCapability` callers, `src/checkpoint.rs`, `src/receipt_store.rs`, `src/kernel/settlement_observer.rs`, `src/admission_operation/projection.rs`, `projection/authorization.rs`, `projection/factor_assignment.rs`, `src/admission_operation/remote_projection.rs`, `src/response_simulation_report.rs`, `src/kernel/active_response_coordinator/execution_validation.inc`, `src/kernel/mod.rs`, `src/kernel/evaluation/delivery_preparation.rs`, `src/kernel/verified_treaty.rs`, `src/stop/config.rs`, `src/approval.rs`, `src/approval/collector.rs`, `src/threshold_approval/*`, `src/admission_operation/governed_approval_claim.rs`, `src/runtime.rs`, `src/weights_binding.rs`, `src/custody.rs` (passkey deletion), `src/receipt_support/receipt_metadata.rs`, `src/receipt_support/receipt_scopes.rs` (upstream proof deletion), `src/kernel/admission_coordinator/terminal/compacted_replay.rs`, `src/dpop.rs` and `src/dpop/*`, `src/operator_report/comptroller_surface.rs` (rename). "a1a" means a1a deletes the file. Everything else is "w3a-0".

### 2.1 Summary by module

| module | production rows | named by w3a | a1a | w3a-0 remainder | test, fuzz rows |
|---|---|---|---|---|---|
| `benches` | 0 | 0 | 0 | 0 | 20 |
| `src/admission_operation` | 56 | 26 | 0 | 30 | 110 |
| `src/admission_operation_tests` | 0 | 0 | 0 | 0 | 66 |
| `src/approval` | 10 | 9 | 0 | 1 | 26 |
| `src/authority` | 36 | 36 | 0 | 0 | 68 |
| `src/boot` | 2 | 0 | 2 | 0 | 0 |
| `src/budget_store` | 8 | 0 | 0 | 8 | 0 |
| `src/caller_delivery` | 15 | 14 | 0 | 1 | 20 |
| `src/compliance_certificate` | 5 | 0 | 0 | 5 | 6 |
| `src/custody` | 1 | 1 | 0 | 0 | 7 |
| `src/dispatch_status` | 1 | 0 | 0 | 1 | 0 |
| `src/dispatch_status_tests` | 0 | 0 | 0 | 0 | 1 |
| `src/dpop` | 10 | 10 | 0 | 0 | 31 |
| `src/execution_nonce` | 4 | 4 | 0 | 0 | 23 |
| `src/finding_pool` | 11 | 0 | 0 | 11 | 0 |
| `src/finding_pool_tests` | 0 | 0 | 0 | 0 | 17 |
| `src/finding_purchase` | 7 | 0 | 0 | 7 | 0 |
| `src/finding_recovery` | 3 | 0 | 0 | 3 | 0 |
| `src/kernel (top-level files)` | 191 | 113 | 0 | 78 | 67 |
| `src/kernel/active_response_admission` | 0 | 0 | 0 | 0 | 4 |
| `src/kernel/active_response_artifact` | 0 | 0 | 0 | 0 | 5 |
| `src/kernel/active_response_coordinator` | 15 | 8 | 0 | 7 | 0 |
| `src/kernel/active_response_executor` | 0 | 0 | 0 | 0 | 2 |
| `src/kernel/active_response_proof` | 0 | 0 | 0 | 0 | 22 |
| `src/kernel/admission_coordinator` | 50 | 15 | 0 | 35 | 9 |
| `src/kernel/admission_terminal_receipt` | 0 | 0 | 0 | 0 | 1 |
| `src/kernel/credential_reservation` | 14 | 6 | 0 | 8 | 0 |
| `src/kernel/dispatch` | 6 | 0 | 0 | 6 | 0 |
| `src/kernel/effect_obligation` | 4 | 4 | 0 | 0 | 10 |
| `src/kernel/evaluation` | 12 | 12 | 0 | 0 | 1 |
| `src/kernel/governed_validation` | 3 | 3 | 0 | 0 | 1 |
| `src/kernel/responses` | 11 | 9 | 0 | 2 | 0 |
| `src/kernel/session_ops` | 7 | 0 | 0 | 7 | 0 |
| `src/kernel/signing_authority` | 0 | 0 | 0 | 0 | 20 |
| `src/kernel/tests` | 0 | 0 | 0 | 0 | 934 |
| `src/kernel/validation` | 24 | 6 | 0 | 18 | 0 |
| `src/kernel/verified_treaty` | 1 | 0 | 0 | 1 | 0 |
| `src/memory_provenance` | 1 | 0 | 0 | 1 | 0 |
| `src/operator_report` | 10 | 1 | 0 | 9 | 0 |
| `src/otel` | 2 | 0 | 0 | 2 | 0 |
| `src/payment` | 9 | 0 | 0 | 9 | 0 |
| `src/post_invocation` | 2 | 0 | 0 | 2 | 0 |
| `src/provider_verdict` | 0 | 0 | 0 | 0 | 8 |
| `src/receipt_store` | 3 | 3 | 0 | 0 | 3 |
| `src/receipt_support` | 12 | 5 | 0 | 7 | 20 |
| `src/recovery` | 4 | 0 | 0 | 4 | 3 |
| `src/request_matching` | 1 | 0 | 0 | 1 | 4 |
| `src/response_simulation_report` | 2 | 2 | 0 | 0 | 0 |
| `src/rng` | 2 | 0 | 0 | 2 | 0 |
| `src/runtime` | 1 | 0 | 0 | 1 | 14 |
| `src/settlement_drain_trust` | 0 | 0 | 0 | 0 | 5 |
| `src/settlement_routing` | 0 | 0 | 0 | 0 | 4 |
| `src/stop` | 14 | 11 | 0 | 3 | 32 |
| `src/supplemental_quota` | 4 | 0 | 0 | 4 | 0 |
| `src/supplemental_quota_tests` | 0 | 0 | 0 | 0 | 7 |
| `src/threshold_approval` | 10 | 10 | 0 | 0 | 8 |
| `src/tool_outcome` | 38 | 3 | 0 | 35 | 22 |
| `src/tool_outcome_tests` | 0 | 0 | 0 | 0 | 36 |
| `src/transport` | 0 | 0 | 0 | 0 | 5 |
| `src/wrapper_refusals` | 0 | 0 | 0 | 0 | 4 |
| `tests` | 0 | 0 | 0 | 0 | 421 |
| **total** | **622** | **311** | **2** | **309** | **2067** |

Production rows by kind. w3a-0 remainder: 122 verify, 28 sign, 28 key-encoding, 9 key-load (4 also key-encoding), 2 key-gen, 6 hash-for-id, 114 schema (195 rows other than schema). w3a-named: 177 verify, 57 sign, 45 key-encoding, 5 key-load, 3 hash-for-id, 24 schema.

Key generation in production code (w3a-0): only `src/rng.rs:4, 13` (`OsRng` behind `OsEntropyRng`, an entropy source, not a key; module public at `src/lib.rs:142`). Every `Keypair::generate()` in `src/` is inside a `#[cfg(test)]` module or a test file.

### 2.2 w3a-0 remainder, by file

File, rows, first and last line:

- `src/admission_operation.part1.inc`: 1 (9-9)
- `src/admission_operation.rs`: 4 (91-634)
- `src/admission_operation/authority_profile.rs`: 3 (10-12)
- `src/admission_operation/caller_dispatch_context.rs`: 1 (9-9)
- `src/admission_operation/execution_nonce.rs`: 5 (25-212)
- `src/admission_operation/native_caller_custody.rs`: 1 (7-7)
- `src/admission_operation/native_dispatch_binding.rs`: 1 (10-10)
- `src/admission_operation/native_security_binding.rs`: 1 (6-6)
- `src/admission_operation/nonce_preflight.rs`: 1 (35-35)
- `src/admission_operation/projection/economic_cancellation.rs`: 4 (50-198)
- `src/admission_operation/retained_request.rs`: 3 (61-215)
- `src/admission_operation/retained_request/security_binding.rs`: 2 (13-14)
- `src/admission_operation/runtime_participant.rs`: 2 (132-138)
- `src/admission_operation/store.rs`: 1 (785-785)
- `src/approval/tool_context.rs`: 1 (11-11)
- `src/budget_store/model.rs`: 8 (39-51)
- `src/caller_delivery/retained.rs`: 1 (95-95)
- `src/compliance_certificate.rs`: 5 (33-239)
- `src/dispatch_status.rs`: 1 (21-21)
- `src/finding_pool.rs`: 11 (27-1341)
- `src/finding_purchase.rs`: 7 (50-233)
- `src/finding_recovery.rs`: 3 (49-89)
- `src/kernel/active_response_artifact.rs`: 13 (19-434)
- `src/kernel/active_response_committed_recovery.rs`: 5 (230-1019)
- `src/kernel/active_response_coordinator.rs`: 14 (102-897)
- `src/kernel/active_response_coordinator/prepared_binding.rs`: 7 (8-161)
- `src/kernel/active_response_dispatch.rs`: 1 (92-92)
- `src/kernel/active_response_executor.rs`: 4 (23-394)
- `src/kernel/active_response_policy.rs`: 1 (22-22)
- `src/kernel/active_response_proof.rs`: 2 (57-67)
- `src/kernel/active_response_simulation.rs`: 4 (135-154)
- `src/kernel/admission_cleanup.rs`: 3 (17-19)
- `src/kernel/admission_coordinator.rs`: 3 (356-1231)
- `src/kernel/admission_coordinator/dpop_acquisition.rs`: 6 (30-155)
- `src/kernel/admission_coordinator/governed_acquisition.rs`: 5 (36-141)
- `src/kernel/admission_coordinator/native_egress/capture.rs`: 3 (129-376)
- `src/kernel/admission_coordinator/native_egress/lifecycle.rs`: 1 (292-292)
- `src/kernel/admission_coordinator/refusal.rs`: 1 (523-523)
- `src/kernel/admission_coordinator/return_context/caller/custody.rs`: 2 (126-144)
- `src/kernel/admission_coordinator/return_context/caller/deadline.rs`: 1 (35-35)
- `src/kernel/admission_coordinator/runtime_acquisition.rs`: 1 (212-212)
- `src/kernel/admission_coordinator/security_release.rs`: 4 (32-152)
- `src/kernel/admission_coordinator/terminal.rs`: 7 (282-1425)
- `src/kernel/admission_coordinator/terminal/evaluation_contract.rs`: 1 (85-85)
- `src/kernel/admission_coordinator/terminal/financial_receipt.rs`: 1 (126-126)
- `src/kernel/admission_coordinator/terminal/record_return.rs`: 1 (96-96)
- `src/kernel/admission_coordinator/terminal/resolved_snapshot.rs`: 1 (7-7)
- `src/kernel/credential_reservation/acquisition.rs`: 2 (85-94)
- `src/kernel/credential_reservation/operation_owned.rs`: 4 (185-251)
- `src/kernel/credential_reservation/preparation.rs`: 2 (196-227)
- `src/kernel/dispatch/dpop_verification.rs`: 4 (8-38)
- `src/kernel/dispatch/security_pre_dispatch.rs`: 2 (49-158)
- `src/kernel/kernel_drop_guard.rs`: 1 (444-444)
- `src/kernel/market_disabled.rs`: 3 (32-56)
- `src/kernel/nested_flow_bridge.rs`: 1 (209-209)
- `src/kernel/reconciliation.rs`: 1 (225-225)
- `src/kernel/recovery_gate.rs`: 12 (34-623)
- `src/kernel/responses/deny_responses.rs`: 2 (32-174)
- `src/kernel/session_ops/protocol_refusal.rs`: 2 (232-272)
- `src/kernel/session_ops/reports.rs`: 2 (107-147)
- `src/kernel/session_ops/threshold_binding.rs`: 2 (9-116)
- `src/kernel/session_ops/threshold_continuation.rs`: 1 (31-31)
- `src/kernel/signing_task.rs`: 10 (652-1026)
- `src/kernel/validation/caller_budget.rs`: 2 (76-80)
- `src/kernel/validation/cumulative.rs`: 3 (53-250)
- `src/kernel/validation/issuance.rs`: 5 (39-136)
- `src/kernel/validation/lineage.rs`: 3 (9-129)
- `src/kernel/validation/tool_output.rs`: 5 (62-571)
- `src/kernel/verified_treaty/evidence.rs`: 1 (62-62)
- `src/memory_provenance.rs`: 1 (46-46)
- `src/operator_report/constants.rs`: 9 (16-54)
- `src/otel.rs`: 2 (8-12)
- `src/payment.rs`: 8 (471-478)
- `src/payment/x402.rs`: 1 (645-645)
- `src/post_invocation.rs`: 2 (164-323)
- `src/receipt_support/signing.rs`: 7 (38-445)
- `src/recovery/ports.rs`: 3 (61-120)
- `src/recovery/records.rs`: 1 (412-412)
- `src/request_matching.rs`: 1 (194-194)
- `src/rng.rs`: 2 (4-13)
- `src/runtime/invocation_context.rs`: 1 (34-34)
- `src/stop.rs`: 3 (23-250)
- `src/supplemental_quota.rs`: 4 (18-645)
- `src/tool_outcome.rs`: 10 (23-1716)
- `src/tool_outcome/caller_delivery.rs`: 1 (23-23)
- `src/tool_outcome/original_security_dispatch.rs`: 1 (6-6)
- `src/tool_outcome/post_return.rs`: 6 (578-869)
- `src/tool_outcome/release.rs`: 4 (195-1299)
- `src/tool_outcome/release/persistence.rs`: 2 (280-410)
- `src/tool_outcome/release/terminal.rs`: 6 (191-272)
- `src/tool_outcome/security_release.rs`: 1 (34-34)
- `src/tool_outcome/test_support.rs`: 4 (38-86)

Remainder sites that name a primitive or a floor directly (the rest are kernel wrappers):

- `src/receipt_support/signing.rs`: `allowed_signing_algorithms` (`:38, 43`, `SigningAlgorithm::Ed25519`), `sign_receipt_body_with_backend` (`:113-118`), `sign_receipt_body_hybrid_canonical` (`:246, 331`, `sign_shared_wrapped`, schema `chio.receipt.v1`), `kernel_signing_backend` (`:445`, `from_seed`). a1a edits this file (hybrid path); w3a does not name it.
- `src/kernel/signing_task.rs:652-1026`: the receipt signing queue (`sign_inline`, `sign_one_with_backend`, `try_sign`, `sign_receipt_with_handle`). w3a section 6 keeps "post-sign self-verification in the signing queue" but does not name the file.
- `src/compliance_certificate.rs:156` (`sign_wrapped_for_identity`, `chio.session-compliance-certificate.v1`), `:223` (`verify_wrapped`), `:239` (`signing_algorithm_label`, `SigningAlgorithm::Ed25519`). w3a's slot table lists "compliance certificate" under the Receipt slot but names no file.
- `src/kernel/active_response_artifact.rs:138-180` (`sign_with_backend`, `sign_wrapped_for_identity`, `verify_integrity_embedded_key`), `:337, 396` (`verify_active_response_artifact_authority_attestation`), `:434` (`PublicKey::from_hex`); id deleted (section 4).
- `src/kernel/admission_coordinator/refusal.rs:523` and `src/kernel/admission_coordinator/terminal.rs:698, 709`: `verify_signature_with_floor` (floor API, deleted by a1a).
- `src/finding_pool.rs:881` (`PublicKey::from_hex`), `:1341` (`verify_signature`); `src/kernel/active_response_committed_recovery.rs:1019`, `src/kernel/dispatch/security_pre_dispatch.rs:158` (key loads).
- `src/kernel/validation/cumulative.rs:184` (`sign_threshold_proposal`, `chio.threshold-approval-proposal.v1`), `:250` (`verify_threshold_approval_proposal`): the threshold proposal signer that w3a section 3.3 moves to the Capability slot is called here; w3a names `threshold_issuance.rs` only.
- `src/kernel/validation/tool_output.rs:571` (`sign_execution_nonce`), `src/kernel/reconciliation.rs:225` (`verify_execution_nonce_without_consume`), `src/admission_operation/execution_nonce.rs:25, 152, 212`: execution nonce callers not in w3a's list.
- `src/kernel/nested_flow_bridge.rs:209` (`sign`), `src/kernel/kernel_drop_guard.rs:444`, `src/kernel/session_ops/protocol_refusal.rs:272`, `src/kernel/session_ops/reports.rs:147` (`sign_receipt_with_handle`): receipt signers outside the files w3a names.
- `src/tool_outcome/release/terminal.rs:191-261`: `sign_channel_terminal_outcome_commitment` and its `_for_test` twin (feature `admission-test-support`, `:190`).
- `src/tool_outcome/test_support.rs:38-86` (`Keypair::from_seed`, `sign`, `public_key().to_hex`): module is `#[cfg(any(test, feature = "admission-test-support"))]` (`src/tool_outcome.rs:1748`).
- Key text: `issuer.to_hex()` / `subject.to_hex()` in `src/kernel/validation/issuance.rs` (5), `tool_output.rs` (4), `lineage.rs` (2), `src/kernel/responses/deny_responses.rs` (2), `src/kernel/recovery_gate.rs` (2), `src/kernel/credential_reservation/acquisition.rs` (2), `src/request_matching.rs:194`, `src/runtime/invocation_context.rs:34`, `src/finding_pool.rs:775`, `src/kernel/admission_coordinator/terminal.rs:1425`, `terminal/financial_receipt.rs:126`.

### 2.3 Production rows

| site | fn | kind | API or type | schema id | owner |
|---|---|---|---|---|---|
| `src/admission_operation.part1.inc:9` |  | schema | _SCHEMA: &str =,"chio.security-admission-operation.v1" | `chio.security-admission-operation.v1` | w3a-0 |
| `src/admission_operation.rs:91` |  | schema | _SCHEMA: &str =,"chio.admission-operation.v1" | `chio.admission-operation.v1,chio.admission-request-namespace.v1` | w3a-0 |
| `src/admission_operation.rs:93` |  | schema | _SCHEMA: &str =,"chio.admission-request-namespace.v1" | `chio.admission-receipt.v1,chio.admission-request-namespace.v1` | w3a-0 |
| `src/admission_operation.rs:97` |  | schema | _SCHEMA: &str =,"chio.admission-receipt.v1" | `chio.admission-receipt.v1` | w3a-0 |
| `src/admission_operation.rs:634` | `projection_digest` | schema | "chio.admission-operation.v1" | `chio.admission-operation.v1` | w3a-0 |
| `src/admission_operation/authority_profile.rs:10` |  | schema | "chio.admission-authority-profile.v1" | `chio.admission-authority-profile.v1,chio.admission-authority-profile.v2,chio.admission-authority-profile.v3` | w3a-0 |
| `src/admission_operation/authority_profile.rs:11` |  | schema | _SCHEMA: &str =,"chio.admission-authority-profile.v2" | `chio.admission-authority-profile.v2,chio.admission-authority-profile.v3` | w3a-0 |
| `src/admission_operation/authority_profile.rs:12` |  | schema | _SCHEMA: &str =,"chio.admission-authority-profile.v3" | `chio.admission-authority-profile.v3` | w3a-0 |
| `src/admission_operation/caller_dispatch_context.rs:9` |  | schema | "chio.admission-caller-dispatch-context.v1" | `chio.admission-caller-dispatch-context.v1` | w3a-0 |
| `src/admission_operation/execution_nonce.rs:25` | `execution_nonce_coordinator_id` | key-encoding | issuer.to_hex |  | w3a-0 |
| `src/admission_operation/execution_nonce.rs:94` | `verify` | schema | "chio.admission-execution-nonce-reservation.v1" | `chio.admission-execution-nonce-reservation.v1` | w3a-0 |
| `src/admission_operation/execution_nonce.rs:122` | `from_canonical_bytes` | schema | "chio.admission-execution-nonce-reservation.v1" | `chio.admission-execution-nonce-reservation.v1` | w3a-0 |
| `src/admission_operation/execution_nonce.rs:152` | `from_canonical_bytes` | verify | verify |  | w3a-0 |
| `src/admission_operation/execution_nonce.rs:212` | `expected_binding` | key-encoding | subject.to_hex |  | w3a-0 |
| `src/admission_operation/execution_nonce/profile.rs:12` |  | schema | _SCHEMA: &str =,"chio.operation_execution_nonce.v1" | `chio.operation_execution_nonce.v1` | w3a |
| `src/admission_operation/execution_nonce/profile.rs:79` | `mint_for_operation` | sign | sign_wrapped | `chio.operation_execution_nonce.v1` | w3a |
| `src/admission_operation/execution_nonce/profile.rs:85` | `mint_for_operation` | verify | verify |  | w3a |
| `src/admission_operation/execution_nonce/profile.rs:102` | `verify` | verify | verify_operation_execution_nonce_at |  | w3a |
| `src/admission_operation/execution_nonce/profile.rs:115` | `verify_operation_execution_nonce_at` | verify | verify_operation_execution_nonce_at |  | w3a |
| `src/admission_operation/execution_nonce/profile.rs:135` | `verify_operation_execution_nonce_at` | verify | verify_wrapped,verify_wrapped_bytes | `chio.operation_execution_nonce.v1` | w3a |
| `src/admission_operation/governed_approval_claim.rs:120` | `from_token` | verify | verify_integrity_embedded_key |  | w3a |
| `src/admission_operation/governed_approval_claim.rs:127` | `from_token` | key-encoding | subject.to_hex |  | w3a |
| `src/admission_operation/native_caller_custody.rs:7` |  | schema | _SCHEMA: &str =,"chio.kernel-caller-return-context.v1" | `chio.kernel-caller-return-context.v1` | w3a-0 |
| `src/admission_operation/native_dispatch_binding.rs:10` |  | schema | _SCHEMA: &str =,"chio.native-dispatch-preparation-ledger.v1" | `chio.native-dispatch-preparation-ledger.v1` | w3a-0 |
| `src/admission_operation/native_security_binding.rs:6` |  | schema | "chio.native-security-authority-binding.v1" | `chio.native-security-authority-binding.v1` | w3a-0 |
| `src/admission_operation/nonce_preflight.rs:35` | `for_operation` | schema | "chio.admission-nonce-preflight-budget-identity.v1" | `chio.admission-nonce-preflight-budget-identity.v1` | w3a-0 |
| `src/admission_operation/projection.rs:44` |  | schema | "chio.admission-receipt.v1" | `chio.admission-receipt.v1` | w3a |
| `src/admission_operation/projection.rs:231` | `qualify` | verify | verify_integrity_embedded_key |  | w3a |
| `src/admission_operation/projection.rs:323` | `as_str` | schema | "chio.admission-projection-manifest.v1" | `chio.admission-projection-manifest.v1` | w3a |
| `src/admission_operation/projection.rs:393` | `verify_projection_body` | verify | verify_projection_body |  | w3a |
| `src/admission_operation/projection.rs:842` | `verify_anchored_cancellation` | verify | verify_anchored_cancellation |  | w3a |
| `src/admission_operation/projection.rs:1261` | `validate_receipt_projection` | verify | verify_integrity_embedded_key |  | w3a |
| `src/admission_operation/projection/authorization.rs:73` | `from_signed_source` | verify | verify_integrity_embedded_key |  | w3a |
| `src/admission_operation/projection/authorization.rs:76` | `from_signed_source` | verify | verify_integrity_embedded_key |  | w3a |
| `src/admission_operation/projection/channel_terminal_authority.rs:189` | `prepare_channel_terminal_projection` | sign | sign_channel_terminal_outcome_commitment |  | w3a |
| `src/admission_operation/projection/channel_terminal_authority.rs:253` | `commit_prepared_channel_terminal_projection` | verify | verify_integrity_embedded_key |  | w3a |
| `src/admission_operation/projection/economic_cancellation.rs:50` | `verify_economic_cancellation_terminal_advance` | verify | verify_economic_cancellation_terminal_advance |  | w3a-0 |
| `src/admission_operation/projection/economic_cancellation.rs:143` | `verify_economic_cancellation_terminal_advance` | verify | verify_economic_cancellation_binding |  | w3a-0 |
| `src/admission_operation/projection/economic_cancellation.rs:186` | `verify_economic_cancellation_terminal_advance` | verify | verify_anchored_cancellation |  | w3a-0 |
| `src/admission_operation/projection/economic_cancellation.rs:198` | `verify_economic_cancellation_terminal_replay` | verify | verify_economic_cancellation_terminal_replay |  | w3a-0 |
| `src/admission_operation/remote_projection.rs:27` |  | schema | _SCHEMA: &str =,"chio.signed-admission-terminal-projection.v1" | `chio.signed-admission-terminal-projection.v1` | w3a |
| `src/admission_operation/remote_projection.rs:291` | `from_verified` | sign | sign_projection |  | w3a |
| `src/admission_operation/remote_projection.rs:293` | `from_verified` | verify | verify_integrity_embedded_key |  | w3a |
| `src/admission_operation/remote_projection.rs:299` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key | `chio.signed-admission-terminal-projection.v1` | w3a |
| `src/admission_operation/remote_projection.rs:304` | `verify_integrity_embedded_key` | verify | verify_wrapped,verify_wrapped_bytes | `chio.signed-admission-terminal-projection.v1` | w3a |
| `src/admission_operation/remote_projection.rs:328` | `verify_integrity_embedded_key` | verify | verify_projection_body |  | w3a |
| `src/admission_operation/remote_projection.rs:507` | `sign_projection` | sign | sign_projection |  | w3a |
| `src/admission_operation/remote_projection.rs:512` | `sign_projection` | sign | sign_wrapped | `chio.signed-admission-terminal-projection.v1` | w3a |
| `src/admission_operation/retained_request.rs:61` |  | schema | "chio.retained-tool-admission-request.v1" | `chio.retained-tool-admission-request.v1` | w3a-0 |
| `src/admission_operation/retained_request.rs:154` | `immutable_tool_request_hash` | schema | "chio.tool-admission-request.v1" | `chio.tool-admission-request.v1` | w3a-0 |
| `src/admission_operation/retained_request.rs:215` | `request_material_digest` | schema | "chio.frozen-tool-request-material.v1" | `chio.frozen-tool-request-material.v1` | w3a-0 |
| `src/admission_operation/retained_request/security_binding.rs:13` |  | schema | "chio.admission-security-binding.v1" | `chio.admission-security-binding.v1,chio.admission-security-binding.v2` | w3a-0 |
| `src/admission_operation/retained_request/security_binding.rs:14` |  | schema | _SCHEMA: &str =,"chio.admission-security-binding.v2" | `chio.admission-security-binding.v2` | w3a-0 |
| `src/admission_operation/runtime_participant.rs:132` | `verify` | schema | "chio.runtime-participant-claim-commit.v1" | `chio.runtime-participant-claim-commit.v1` | w3a-0 |
| `src/admission_operation/runtime_participant.rs:138` | `verify` | schema | "chio.runtime-participant-claim.v1" | `chio.runtime-participant-claim.v1` | w3a-0 |
| `src/admission_operation/store.rs:785` | `load_by_replay_key` | key-load | load_by_replay_key |  | w3a-0 |
| `src/approval.rs:164` | `verify_against` | verify | verify_against |  | w3a |
| `src/approval.rs:209` | `verify_against` | key-encoding | subject.to_hex |  | w3a |
| `src/approval.rs:247` | `verify_against` | verify | verify_integrity_embedded_key |  | w3a |
| `src/approval.rs:712` | `resume_with_decision` | verify | verify_against |  | w3a |
| `src/approval.rs:849` | `resolve` | verify | verify_against |  | w3a |
| `src/approval/collector.rs:264` | `validate` | verify | verify_integrity_embedded_key |  | w3a |
| `src/approval/collector.rs:452` | `submitter_fingerprint` | hash-for-id | fingerprint |  | w3a |
| `src/approval/collector.rs:547` | `validate_new` | verify | verify_integrity_embedded_key |  | w3a |
| `src/approval/collector.rs:609` | `approver_fingerprint` | hash-for-id | fingerprint |  | w3a |
| `src/approval/tool_context.rs:11` |  | schema | "chio.tool-approval-context.v1" | `chio.tool-approval-context.v1` | w3a-0 |
| `src/authority.rs:254` | `validate_issued_response_at` | verify | verify_integrity_embedded_key |  | w3a |
| `src/authority.rs:265` | `validate_issued_response_at` | verify | verify_cumulative_approval_constraints |  | w3a |
| `src/authority.rs:459` | `capability_security_binding` | key-load/key-encoding | load_signer_public_key,_key.to_hex |  | w3a |
| `src/authority.rs:500` | `sign_capability_with_keypair` | sign | sign_capability_with_keypair |  | w3a |
| `src/authority.rs:511` | `sign_capability_with_keypair` | sign | sign_cumulative_approval_family_root |  | w3a |
| `src/authority.rs:513` | `sign_capability_with_keypair` | sign | sign |  | w3a |
| `src/authority.rs:517` | `sign_capability_with_backend` | sign | sign_capability_with_backend |  | w3a |
| `src/authority.rs:528` | `sign_capability_with_backend` | sign | sign_cumulative_approval_family_root_with_backend |  | w3a |
| `src/authority.rs:530` | `sign_capability_with_backend` | sign | sign_with_backend |  | w3a |
| `src/authority.rs:558` | `issue_aggregate_family_root` | sign | sign_aggregate_family_root |  | w3a |
| `src/authority.rs:581` | `issue_capability` | sign | sign_capability_with_keypair |  | w3a |
| `src/authority.rs:629` | `issue_capability_with_aggregate_budget` | sign | sign_capability_with_backend |  | w3a |
| `src/authority.rs:661` | `issue_aggregate_family_root` | sign | sign_aggregate_family_root_with_backend |  | w3a |
| `src/authority.rs:687` | `issue_capability` | sign | sign_capability_with_backend |  | w3a |
| `src/authority/replication.rs:53` |  | schema | _SCHEMA: &str =,"chio.authority-replication-anchor.v1" | `chio.authority-lifecycle.v1,chio.authority-replication-anchor.v1,chio.authority-snapshot.v1` | w3a |
| `src/authority/replication.rs:54` |  | schema | _SCHEMA: &str =,"chio.authority-lifecycle.v1" | `chio.authority-lifecycle.v1,chio.authority-snapshot.v1` | w3a |
| `src/authority/replication.rs:55` |  | schema | _SCHEMA: &str =,"chio.authority-snapshot.v1" | `chio.authority-snapshot.v1` | w3a |
| `src/authority/replication.rs:181` | `sign` | sign | sign_change |  | w3a |
| `src/authority/replication.rs:192` | `sign_change` | sign | sign_change |  | w3a |
| `src/authority/replication.rs:209` | `sign_change` | key-encoding | public_key().to_hex |  | w3a |
| `src/authority/replication.rs:214` | `sign_change` | key-encoding | _key.to_hex | `chio.authority-lifecycle.v1` | w3a |
| `src/authority/replication.rs:215` | `sign_change` | key-encoding | _key.to_hex | `chio.authority-lifecycle.v1` | w3a |
| `src/authority/replication.rs:227` | `sign_change` | sign | sign_wrapped | `chio.authority-lifecycle.v1` | w3a |
| `src/authority/replication.rs:241` | `verify_authority_chain` | verify | verify_authority_chain |  | w3a |
| `src/authority/replication.rs:272` | `verify_authority_chain` | verify | verify_wrapped | `chio.authority-lifecycle.v1` | w3a |
| `src/authority/replication.rs:303` | `sign` | verify | verify_authority_chain |  | w3a |
| `src/authority/replication.rs:304` | `sign` | key-encoding | public_key().to_hex |  | w3a |
| `src/authority/replication.rs:323` | `sign` | sign | sign_wrapped | `chio.authority-snapshot.v1` | w3a |
| `src/authority/replication.rs:354` | `verify` | verify | verify_with_clock_policy |  | w3a |
| `src/authority/replication.rs:365` | `verify_with_clock_policy` | verify | verify_with_clock_policy |  | w3a |
| `src/authority/replication.rs:391` | `verify_with_clock_policy` | verify | verify_authority_chain |  | w3a |
| `src/authority/replication.rs:406` | `verify_with_clock_policy` | verify | verify_authority_chain |  | w3a |
| `src/authority/replication.rs:419` | `verify_with_clock_policy` | verify | verify_wrapped | `chio.authority-snapshot.v1` | w3a |
| `src/authority/replication.rs:473` | `canonical_key` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  | w3a |
| `src/authority/replication.rs:474` | `canonical_key` | key-encoding | SigningAlgorithm::Ed25519 |  | w3a |
| `src/authority/replication.rs:475` | `canonical_key` | key-encoding | ed25519,is_weak_ed25519 |  | w3a |
| `src/boot.rs:123` | `verify_self_quote` | verify | verify_self_quote |  | a1a (deletes file) |
| `src/boot.rs:205` | `load_kernel_signing_backend_after_self_quote` | verify | verify_self_quote |  | a1a (deletes file) |
| `src/budget_store/model.rs:39` | `as_str` | schema | "chio.grant-invocation.v1" | `chio.aggregate-capability-invocation.v1,chio.aggregate-family-invocation.v1,chio.broker-capability-execution.v1,chio.grant-invocation.v1` | w3a-0 |
| `src/budget_store/model.rs:40` | `as_str` | schema | "chio.aggregate-capability-invocation.v1" | `chio.aggregate-capability-invocation.v1,chio.aggregate-family-invocation.v1,chio.broker-capability-execution.v1` | w3a-0 |
| `src/budget_store/model.rs:41` | `as_str` | schema | "chio.aggregate-family-invocation.v1" | `chio.aggregate-family-invocation.v1,chio.broker-capability-execution.v1` | w3a-0 |
| `src/budget_store/model.rs:42` | `as_str` | schema | "chio.broker-capability-execution.v1" | `chio.broker-capability-execution.v1` | w3a-0 |
| `src/budget_store/model.rs:48` | `parse` | schema | "chio.grant-invocation.v1" | `chio.aggregate-capability-invocation.v1,chio.aggregate-family-invocation.v1,chio.broker-capability-execution.v1,chio.grant-invocation.v1` | w3a-0 |
| `src/budget_store/model.rs:49` | `parse` | schema | "chio.aggregate-capability-invocation.v1" | `chio.aggregate-capability-invocation.v1,chio.aggregate-family-invocation.v1,chio.broker-capability-execution.v1` | w3a-0 |
| `src/budget_store/model.rs:50` | `parse` | schema | "chio.aggregate-family-invocation.v1" | `chio.aggregate-family-invocation.v1,chio.broker-capability-execution.v1` | w3a-0 |
| `src/budget_store/model.rs:51` | `parse` | schema | "chio.broker-capability-execution.v1" | `chio.broker-capability-execution.v1` | w3a-0 |
| `src/caller_delivery.rs:16` |  | schema | _SCHEMA: &str =,"chio.caller-dispatch-authorization.v1" | `chio.caller-delivery-report.v1,chio.caller-dispatch-authorization.v1` | w3a |
| `src/caller_delivery.rs:17` |  | schema | _SCHEMA: &str =,"chio.caller-delivery-report.v1" | `chio.caller-delivery-report.v1` | w3a |
| `src/caller_delivery.rs:47` | `validate` | key-encoding | ed25519,is_weak_ed25519 |  | w3a |
| `src/caller_delivery.rs:141` | `sign` | sign | sign_wrapped | `chio.caller-dispatch-authorization.v1` | w3a |
| `src/caller_delivery.rs:167` | `verify_historical` | verify | verify_historical |  | w3a |
| `src/caller_delivery.rs:180` | `verify_historical` | verify | verify_wrapped,verify_wrapped_bytes | `chio.caller-dispatch-authorization.v1` | w3a |
| `src/caller_delivery.rs:194` | `verify_for_claim` | verify | verify_for_claim |  | w3a |
| `src/caller_delivery.rs:202` | `verify_for_claim` | verify | verify_historical |  | w3a |
| `src/caller_delivery.rs:253` | `sign` | sign | sign_wrapped | `chio.caller-delivery-report.v1` | w3a |
| `src/caller_delivery.rs:287` | `verify` | verify | verify_historical |  | w3a |
| `src/caller_delivery.rs:301` | `verify` | verify | verify_wrapped,verify_wrapped_bytes | `chio.caller-delivery-report.v1` | w3a |
| `src/caller_delivery.rs:335` | `validate_authorization` | key-encoding | ed25519,is_weak_ed25519 |  | w3a |
| `src/caller_delivery.rs:336` | `validate_authorization` | key-encoding | ed25519,is_weak_ed25519 |  | w3a |
| `src/caller_delivery.rs:375` | `validate_report` | key-encoding | ed25519,is_weak_ed25519 |  | w3a |
| `src/caller_delivery/retained.rs:95` | `validate_native_original` | verify | verify |  | w3a-0 |
| `src/compliance_certificate.rs:33` |  | schema | _SCHEMA: &str =,"chio.session-compliance-certificate.v1" | `chio.session-compliance-certificate.v1` | w3a-0 |
| `src/compliance_certificate.rs:156` | `issue_session_compliance_certificate` | sign | sign_wrapped,sign_wrapped_for_identity | `chio.session-compliance-certificate.v1` | w3a-0 |
| `src/compliance_certificate.rs:190` | `verify_session_compliance_certificate` | verify | verify_session_compliance_certificate |  | w3a-0 |
| `src/compliance_certificate.rs:223` | `verify_session_compliance_certificate` | verify | verify_wrapped | `chio.session-compliance-certificate.v1` | w3a-0 |
| `src/compliance_certificate.rs:239` | `signing_algorithm_label` | key-encoding | ed25519,SigningAlgorithm::Ed25519 |  | w3a-0 |
| `src/custody.rs:103` | `verify` | verify | verify_capability_signature |  | w3a |
| `src/dispatch_status.rs:21` |  | schema | "chio.dispatch-status-provider-qualification.v1" | `chio.dispatch-status-provider-qualification.v1` | w3a-0 |
| `src/dpop.rs:62` |  | schema | _SCHEMA: &str =,"chio.dpop_proof.v1" | `chio.dpop_proof.v1` | w3a |
| `src/dpop.rs:133` | `sign` | sign | sign_wrapped | `chio.dpop_proof.v1` | w3a |
| `src/dpop.rs:143` | `sign_with_backend` | sign | sign_with_backend |  | w3a |
| `src/dpop.rs:150` | `sign_with_backend` | sign | sign_wrapped | `chio.dpop_proof.v1` | w3a |
| `src/dpop.rs:498` | `verify_dpop_bindings_at` | verify | verify_dpop_bindings_at |  | w3a |
| `src/dpop.rs:543` | `verify_dpop_bindings_at` | verify | verify_wrapped | `chio.dpop_proof.v1` | w3a |
| `src/dpop/authority.rs:148` | `verify_dpop_proof_stateless` | verify | verify_dpop_proof_stateless |  | w3a |
| `src/dpop/authority.rs:174` | `verify_dpop_proof_stateless` | verify | verify_dpop_bindings_at |  | w3a |
| `src/dpop/authority.rs:211` | `invocation_binding_digest` | schema | "chio.dpop-invocation-binding.v1" | `chio.dpop-invocation-binding.v1` | w3a |
| `src/dpop/replay_source/snapshot.rs:24` |  | schema | "chio.dpop-replay-source-seal.v1" | `chio.dpop-replay-source-seal.v1` | w3a |
| `src/execution_nonce.rs:154` | `mint_execution_nonce_with_reservation` | sign | sign_wrapped | `EXECUTION_NONCE_SCHEMA` | w3a |
| `src/execution_nonce.rs:276` | `verify_execution_nonce` | verify | verify_execution_nonce |  | w3a |
| `src/execution_nonce.rs:287` | `verify_execution_nonce_without_consume` | verify | verify_execution_nonce_without_consume |  | w3a |
| `src/execution_nonce.rs:357` | `validate_execution_nonce` | verify | verify_wrapped,verify_wrapped_bytes | `EXECUTION_NONCE_SCHEMA` | w3a |
| `src/finding_pool.rs:27` |  | schema | "chio.finding.pool-mutation.v1" | `FINDING_POOL_DEBIT_AUTHORIZATION_SCHEMA_V1,chio.finding.pool-debit-authorization.v1,chio.finding.pool-mutation.v1` | w3a-0 |
| `src/finding_pool.rs:29` |  | schema | "chio.finding.pool-debit-authorization.v1" | `chio.finding.pool-debit-authorization.v1` | w3a-0 |
| `src/finding_pool.rs:775` | `debit_finding_pool_purchase_with_session` | key-encoding | subject.to_hex |  | w3a-0 |
| `src/finding_pool.rs:816` | `debit_finding_pool_purchase_with_session` | verify | verify_finding_pool_allocation |  | w3a-0 |
| `src/finding_pool.rs:838` | `debit_finding_pool_purchase_with_session` | verify | verify_purchaser_authorization |  | w3a-0 |
| `src/finding_pool.rs:860` | `debit_finding_pool_purchase_with_session` | verify | verify_purchase_context_for_pool |  | w3a-0 |
| `src/finding_pool.rs:881` | `debit_finding_pool_purchase_with_session` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  | w3a-0 |
| `src/finding_pool.rs:922` | `debit_finding_pool_purchase_with_session` | verify | verify_purchase_admission_for_pool |  | w3a-0 |
| `src/finding_pool.rs:937` | `debit_finding_pool_purchase_with_session` | verify | verify_finding_status_for_pool |  | w3a-0 |
| `src/finding_pool.rs:1298` | `verify_purchaser_authorization` | verify | verify_purchaser_authorization |  | w3a-0 |
| `src/finding_pool.rs:1341` | `verify_purchaser_authorization` | verify | verify_signature |  | w3a-0 |
| `src/finding_purchase.rs:50` |  | schema | _SCHEMA: &str = | `FINDING_PURCHASE_REPLAY_SNAPSHOT_SCHEMA,chio.finding.purchase-replay-snapshot.v1` | w3a-0 |
| `src/finding_purchase.rs:51` |  | schema | "chio.finding.purchase-replay-snapshot.v1" | `chio.finding.purchase-replay-snapshot.v1` | w3a-0 |
| `src/finding_purchase.rs:187` | `verify_status_proof` | verify | verify_status_proof |  | w3a-0 |
| `src/finding_purchase.rs:193` | `verify_status_admission` | verify | verify_status_admission |  | w3a-0 |
| `src/finding_purchase.rs:203` | `verify_current_status_admission` | verify | verify_current_status_admission |  | w3a-0 |
| `src/finding_purchase.rs:225` | `verify_purchase` | verify | verify_purchase |  | w3a-0 |
| `src/finding_purchase.rs:233` | `verify_purchase_admission` | verify | verify_purchase_admission |  | w3a-0 |
| `src/finding_recovery.rs:49` |  | schema | _SCHEMA: &str = | `FINDING_RECOVERY_REPLAY_SNAPSHOT_SCHEMA,chio.finding.recovery-replay-snapshot.v1` | w3a-0 |
| `src/finding_recovery.rs:50` |  | schema | "chio.finding.recovery-replay-snapshot.v1" | `chio.finding.recovery-replay-snapshot.v1` | w3a-0 |
| `src/finding_recovery.rs:89` | `verify_recovery` | verify | verify_recovery |  | w3a-0 |
| `src/kernel/active_response_admission.rs:22` |  | schema | _SCHEMA: &str =,"chio.active-response-submission.v1" | `chio.active-response-submission.v1` | w3a |
| `src/kernel/active_response_admission.rs:92` | `sign_with_backend` | sign | sign_with_backend |  | w3a |
| `src/kernel/active_response_admission.rs:100` | `sign_with_backend` | sign | sign_wrapped,sign_wrapped_for_identity | `chio.active-response-submission.v1` | w3a |
| `src/kernel/active_response_admission.rs:108` | `sign_with_backend` | verify | verify_wrapped,verify_wrapped_bytes | `chio.active-response-submission.v1` | w3a |
| `src/kernel/active_response_admission.rs:128` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key |  | w3a |
| `src/kernel/active_response_admission.rs:132` | `verify_integrity_embedded_key` | verify | verify_wrapped,verify_wrapped_bytes | `chio.active-response-submission.v1` | w3a |
| `src/kernel/active_response_admission.rs:270` | `new` | verify | verify_integrity_embedded_key |  | w3a |
| `src/kernel/active_response_admission.rs:467` | `verify_active_response_authorization` | verify | verify_active_response_authorization |  | w3a |
| `src/kernel/active_response_admission.rs:472` | `verify_active_response_authorization` | verify | verify_active_response_authorization_at |  | w3a |
| `src/kernel/active_response_admission.rs:475` | `verify_active_response_authorization_at` | verify | verify_active_response_authorization_at |  | w3a |
| `src/kernel/active_response_admission.rs:483` | `verify_active_response_authorization_at` | verify | verify_capability_full_pre_admit |  | w3a |
| `src/kernel/active_response_admission.rs:496` | `verify_active_response_authorization_at` | verify | verify_active_response_plan_bindings_at |  | w3a |
| `src/kernel/active_response_admission.rs:501` | `verify_active_response_immutable_authorization_at` | verify | verify_active_response_immutable_authorization_at |  | w3a |
| `src/kernel/active_response_admission.rs:506` | `verify_active_response_immutable_authorization_at` | verify | verify_active_response_immutable_capability_pre_admit |  | w3a |
| `src/kernel/active_response_admission.rs:510` | `verify_active_response_immutable_authorization_at` | verify | verify_active_response_plan_bindings_at |  | w3a |
| `src/kernel/active_response_admission.rs:513` | `verify_active_response_plan_bindings_at` | verify | verify_active_response_plan_bindings_at |  | w3a |
| `src/kernel/active_response_admission.rs:539` | `verify_active_response_plan_bindings_at` | verify | verify_active_response_finding_binding |  | w3a |
| `src/kernel/active_response_admission.rs:637` | `verify_active_response_finding_binding` | verify | verify_active_response_finding_binding |  | w3a |
| `src/kernel/active_response_admission.rs:723` | `validate_active_response_submission` | verify | verify_integrity_embedded_key |  | w3a |
| `src/kernel/active_response_admission.rs:1016` | `parse_canonical_public_key` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  | w3a |
| `src/kernel/active_response_artifact.rs:19` |  | schema | _SCHEMA: &str = | `ACTIVE_RESPONSE_ADMISSION_ARTIFACT_PAYLOAD_SCHEMA,ACTIVE_RESPONSE_ARTIFACT_AUTHORITY_ATTESTATION_SCHEMA,chio.active-response-artifact-authority-attestation.v1,chio.attested-finding-admission-artifact-payload.v1` | w3a-0 |
| `src/kernel/active_response_artifact.rs:20` |  | schema | "chio.active-response-artifact-authority-attestation.v1" | `ACTIVE_RESPONSE_ADMISSION_ARTIFACT_PAYLOAD_SCHEMA,chio.active-response-artifact-authority-attestation.v1,chio.attested-finding-admission-artifact-payload.v1` | w3a-0 |
| `src/kernel/active_response_artifact.rs:21` |  | schema | _SCHEMA: &str = | `ACTIVE_RESPONSE_ADMISSION_ARTIFACT_PAYLOAD_SCHEMA,chio.attested-finding-admission-artifact-payload.v1` | w3a-0 |
| `src/kernel/active_response_artifact.rs:22` |  | schema | "chio.attested-finding-admission-artifact-payload.v1" | `chio.attested-finding-admission-artifact-payload.v1` | w3a-0 |
| `src/kernel/active_response_artifact.rs:138` | `sign_with_backend` | sign | sign_with_backend |  | w3a-0 |
| `src/kernel/active_response_artifact.rs:146` | `sign_with_backend` | sign | sign_wrapped,sign_wrapped_for_identity | `ACTIVE_RESPONSE_ARTIFACT_AUTHORITY_ATTESTATION_SCHEMA` | w3a-0 |
| `src/kernel/active_response_artifact.rs:156` | `sign_with_backend` | verify | verify_wrapped,verify_wrapped_bytes | `ACTIVE_RESPONSE_ARTIFACT_AUTHORITY_ATTESTATION_SCHEMA` | w3a-0 |
| `src/kernel/active_response_artifact.rs:176` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key |  | w3a-0 |
| `src/kernel/active_response_artifact.rs:180` | `verify_integrity_embedded_key` | verify | verify_wrapped,verify_wrapped_bytes | `ACTIVE_RESPONSE_ARTIFACT_AUTHORITY_ATTESTATION_SCHEMA` | w3a-0 |
| `src/kernel/active_response_artifact.rs:268` |  | hash-for-id | fingerprint |  | w3a-0 |
| `src/kernel/active_response_artifact.rs:337` | `verify_active_response_artifact_authority_attestation` | verify | verify_active_response_artifact_authority_attestation |  | w3a-0 |
| `src/kernel/active_response_artifact.rs:396` | `verify_active_response_artifact_authority_attestation` | verify | verify_integrity_embedded_key |  | w3a-0 |
| `src/kernel/active_response_artifact.rs:434` | `validate_submission_authority_key` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  | w3a-0 |
| `src/kernel/active_response_committed_recovery.rs:230` | `reconstruct_pre_dispatch_active_response_admission` | verify | verify_active_response_admission_with_authorized_at |  | w3a-0 |
| `src/kernel/active_response_committed_recovery.rs:372` | `recover_committed_active_response` | verify | verify_committed_dispatch_authority |  | w3a-0 |
| `src/kernel/active_response_committed_recovery.rs:540` | `resume_dispatch_committed_active_response` | verify | verify_committed_dispatch_authority |  | w3a-0 |
| `src/kernel/active_response_committed_recovery.rs:846` | `verify_committed_dispatch_authority` | verify | verify_committed_dispatch_authority |  | w3a-0 |
| `src/kernel/active_response_committed_recovery.rs:1019` | `validate_prepared_binding` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  | w3a-0 |
| `src/kernel/active_response_coordinator.rs:102` | `prepare_active_response_admission` | verify | verify_active_response_admission_at |  | w3a-0 |
| `src/kernel/active_response_coordinator.rs:131` | `prepare_verified_active_response_admission` | verify | verify_active_response_admission_with_authorized_at |  | w3a-0 |
| `src/kernel/active_response_coordinator.rs:422` | `commit_active_response_dispatch` | verify | verify_active_response_prepared_request_binding_at |  | w3a-0 |
| `src/kernel/active_response_coordinator.rs:427` | `commit_active_response_dispatch` | verify | verify_active_response_admission_with_authorized_at |  | w3a-0 |
| `src/kernel/active_response_coordinator.rs:619` | `execute_prepared_active_response` | verify | verify_active_response_admission_with_authorized_at |  | w3a-0 |
| `src/kernel/active_response_coordinator.rs:778` | `verify_active_response_admission_at` | verify | verify_active_response_admission_at |  | w3a-0 |
| `src/kernel/active_response_coordinator.rs:783` | `verify_active_response_admission_at` | verify | verify_active_response_admission_with_authorized_at |  | w3a-0 |
| `src/kernel/active_response_coordinator.rs:786` | `verify_active_response_admission_with_authorized_at` | verify | verify_active_response_admission_with_authorized_at |  | w3a-0 |
| `src/kernel/active_response_coordinator.rs:798` | `verify_active_response_admission_with_authorized_at` | verify | verify_active_response_authorization_at |  | w3a-0 |
| `src/kernel/active_response_coordinator.rs:802` | `verify_active_response_admission_with_authorized_at` | verify | verify_active_response_artifact_authority_attestation |  | w3a-0 |
| `src/kernel/active_response_coordinator.rs:808` | `verify_active_response_admission_with_authorized_at` | hash-for-id | fingerprint |  | w3a-0 |
| `src/kernel/active_response_coordinator.rs:851` | `verify_active_response_admission_with_authorized_at` | verify | verify_active_response_threshold |  | w3a-0 |
| `src/kernel/active_response_coordinator.rs:876` | `verify_active_response_threshold` | verify | verify_active_response_threshold |  | w3a-0 |
| `src/kernel/active_response_coordinator.rs:897` | `verify_active_response_threshold` | verify | verify_threshold_approval_set |  | w3a-0 |
| `src/kernel/active_response_coordinator/execution_validation.inc:77` | `build_active_response_execution_request` | hash-for-id | fingerprint |  | w3a |
| `src/kernel/active_response_coordinator/execution_validation.inc:129` | `validate_active_response_execution_evidence` | verify | verify_active_response_record_readback |  | w3a |
| `src/kernel/active_response_coordinator/execution_validation.inc:131` | `validate_active_response_execution_evidence` | verify | verify_active_response_completion_receipt |  | w3a |
| `src/kernel/active_response_coordinator/execution_validation.inc:141` | `validate_active_response_execution_evidence` | verify | verify_active_response_dispatch_authorization |  | w3a |
| `src/kernel/active_response_coordinator/execution_validation.inc:378` | `verify_active_response_record_readback` | verify | verify_active_response_record_readback |  | w3a |
| `src/kernel/active_response_coordinator/execution_validation.inc:418` |  | verify | verify_active_response_completion_receipt |  | w3a |
| `src/kernel/active_response_coordinator/execution_validation.inc:428` | `verify_active_response_completion_receipt` | verify | verify_integrity_embedded_key |  | w3a |
| `src/kernel/active_response_coordinator/execution_validation.inc:545` | `validate_active_response_terminal_executor_receipt` | verify | verify_integrity_embedded_key |  | w3a |
| `src/kernel/active_response_coordinator/prepared_binding.rs:8` | `verify_active_response_prepared_request_binding_at` | verify | verify_active_response_prepared_request_binding_at |  | w3a-0 |
| `src/kernel/active_response_coordinator/prepared_binding.rs:21` | `verify_active_response_prepared_request_binding_at` | hash-for-id | fingerprint |  | w3a-0 |
| `src/kernel/active_response_coordinator/prepared_binding.rs:50` | `verify_active_response_prepared_request_binding_at` | verify | verify_active_response_immutable_authorization_at |  | w3a-0 |
| `src/kernel/active_response_coordinator/prepared_binding.rs:54` | `verify_active_response_prepared_request_binding_at` | verify | verify_active_response_artifact_authority_attestation |  | w3a-0 |
| `src/kernel/active_response_coordinator/prepared_binding.rs:106` | `verify_active_response_prepared_request_binding_at` | verify | verify_active_response_threshold |  | w3a-0 |
| `src/kernel/active_response_coordinator/prepared_binding.rs:160` | `require_definitive_active_response_denial` | verify | verify_active_response_prepared_request_binding_at |  | w3a-0 |
| `src/kernel/active_response_coordinator/prepared_binding.rs:161` | `require_definitive_active_response_denial` | verify | verify_active_response_admission_at |  | w3a-0 |
| `src/kernel/active_response_dispatch.rs:92` | `prepare_kernel_dispatch` | hash-for-id | fingerprint |  | w3a-0 |
| `src/kernel/active_response_executor.rs:23` |  | schema | _SCHEMA: &str = | `ACTIVE_RESPONSE_EXECUTOR_AUTHORITY_SCHEMA,chio.active-response-dispatch.v1,chio.active-response-executor-authority.v1` | w3a-0 |
| `src/kernel/active_response_executor.rs:24` |  | schema | "chio.active-response-executor-authority.v1" | `chio.active-response-dispatch.v1,chio.active-response-executor-authority.v1` | w3a-0 |
| `src/kernel/active_response_executor.rs:27` |  | schema | _SCHEMA: &str =,"chio.active-response-dispatch.v1" | `chio.active-response-dispatch.v1` | w3a-0 |
| `src/kernel/active_response_executor.rs:394` | `admission_artifact_fingerprint` | hash-for-id | fingerprint |  | w3a-0 |
| `src/kernel/active_response_policy.rs:22` |  | schema | _SCHEMA: &str =,"chio.active-response-policy-decision.v1" | `chio.active-response-policy-decision.v1` | w3a-0 |
| `src/kernel/active_response_proof.rs:57` | `active_response_execution_dispatch_binding` | hash-for-id | fingerprint |  | w3a-0 |
| `src/kernel/active_response_proof.rs:67` |  | verify | verify_active_response_dispatch_authorization |  | w3a-0 |
| `src/kernel/active_response_simulation.rs:135` | `verify_active_response_simulation` | verify | verify_active_response_simulation |  | w3a-0 |
| `src/kernel/active_response_simulation.rs:141` | `verify_active_response_simulation` | verify | verify_active_response_authorization_at |  | w3a-0 |
| `src/kernel/active_response_simulation.rs:142` | `verify_active_response_simulation` | verify | verify_active_response_artifact_authority_attestation |  | w3a-0 |
| `src/kernel/active_response_simulation.rs:154` | `verify_active_response_simulation` | verify | verify_active_response_threshold |  | w3a-0 |
| `src/kernel/admission_cleanup.rs:17` |  | schema | _SCHEMA: &str =,"chio.admission-cleanup.approval.v1" | `ACTIVE_RESPONSE_APPROVAL_CLEANUP_SCHEMA,chio.admission-cleanup.active-response-approval.v1,chio.admission-cleanup.approval.v1` | w3a-0 |
| `src/kernel/admission_cleanup.rs:18` |  | schema | _SCHEMA: &str = | `ACTIVE_RESPONSE_APPROVAL_CLEANUP_SCHEMA,chio.admission-cleanup.active-response-approval.v1` | w3a-0 |
| `src/kernel/admission_cleanup.rs:19` |  | schema | "chio.admission-cleanup.active-response-approval.v1" | `chio.admission-cleanup.active-response-approval.v1` | w3a-0 |
| `src/kernel/admission_coordinator.rs:356` | `verify_terminal_outcome` | verify | verify_terminal_outcome |  | w3a-0 |
| `src/kernel/admission_coordinator.rs:777` | `begin_durable_tool_admission_for_transport` | key-load | load_by_replay_key |  | w3a-0 |
| `src/kernel/admission_coordinator.rs:1231` | `durable_post_return_plan` | schema | "chio.kernel-output-materialization.v1" | `chio.kernel-output-materialization.v1` | w3a-0 |
| `src/kernel/admission_coordinator/collection_context.rs:127` | `resolve_current_collection_context` | verify | verify_capability_full_pre_admit |  | w3a |
| `src/kernel/admission_coordinator/collection_context.rs:137` | `resolve_current_collection_context` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  | w3a |
| `src/kernel/admission_coordinator/collection_context.rs:204` | `resolve_current_collection_context` | verify | verify_capability_full_pre_admit |  | w3a |
| `src/kernel/admission_coordinator/dpop_acquisition.rs:30` | `set_operation_owned_dpop_authority` | verify | verify_dpop_activation |  | w3a-0 |
| `src/kernel/admission_coordinator/dpop_acquisition.rs:40` | `verify_dpop_activation` | verify | verify_dpop_activation |  | w3a-0 |
| `src/kernel/admission_coordinator/dpop_acquisition.rs:57` | `verify_operation_owned_dpop` | verify | verify_operation_owned_dpop |  | w3a-0 |
| `src/kernel/admission_coordinator/dpop_acquisition.rs:69` | `verify_operation_owned_dpop` | verify | verify_dpop_activation |  | w3a-0 |
| `src/kernel/admission_coordinator/dpop_acquisition.rs:72` | `verify_operation_owned_dpop` | verify | verify_dpop_proof_stateless |  | w3a-0 |
| `src/kernel/admission_coordinator/dpop_acquisition.rs:155` | `verify_owned_dpop` | verify | verify_owned_dpop |  | w3a-0 |
| `src/kernel/admission_coordinator/execution_nonce.rs:73` | `verify_bound_execution_nonce_reservation` | verify | verify_bound_execution_nonce_reservation |  | w3a |
| `src/kernel/admission_coordinator/federation_context.rs:11` |  | schema | "chio.frozen-federation-admission.v1" | `chio.frozen-federation-admission.v1` | w3a |
| `src/kernel/admission_coordinator/governed_acquisition.rs:36` | `set_operation_owned_governed_approval_authority` | verify | verify_governed_approval_authority |  | w3a-0 |
| `src/kernel/admission_coordinator/governed_acquisition.rs:41` | `verify_configured_governed_approval_authority` | verify | verify_configured_governed_approval_authority |  | w3a-0 |
| `src/kernel/admission_coordinator/governed_acquisition.rs:46` | `verify_configured_governed_approval_authority` | verify | verify_governed_approval_authority |  | w3a-0 |
| `src/kernel/admission_coordinator/governed_acquisition.rs:49` | `verify_governed_approval_authority` | verify | verify_governed_approval_authority |  | w3a-0 |
| `src/kernel/admission_coordinator/governed_acquisition.rs:141` | `verify_owned_governed_approval` | verify | verify_owned_governed_approval |  | w3a-0 |
| `src/kernel/admission_coordinator/native_egress/capture.rs:129` | `retain_once` | verify | verify_native_dispatch |  | w3a-0 |
| `src/kernel/admission_coordinator/native_egress/capture.rs:268` | `capture_once` | verify | verify_native_dispatch |  | w3a-0 |
| `src/kernel/admission_coordinator/native_egress/capture.rs:376` | `capture_once` | verify | verify |  | w3a-0 |
| `src/kernel/admission_coordinator/native_egress/lifecycle.rs:292` | `policy_deadline` | schema | "chio.native-flow-dispatch-policy.v1","chio.native-flow-dispatch-policy.v2" | `chio.native-flow-dispatch-policy.v1,chio.native-flow-dispatch-policy.v2` | w3a-0 |
| `src/kernel/admission_coordinator/receipt_namespace.rs:21` | `require_unoccupied_receipt_identity` | key-load | load_by_replay_key |  | w3a |
| `src/kernel/admission_coordinator/receipt_namespace.rs:44` | `authenticated_receipt_namespace` | key-encoding | public_key().to_hex |  | w3a |
| `src/kernel/admission_coordinator/recovery_actor.rs:111` | `authenticate_recovery_actor` | verify | verify_capability_full_pre_admit_typed |  | w3a |
| `src/kernel/admission_coordinator/refusal.rs:523` | `replay_durable_refusal` | verify | verify_signature,verify_signature_with_floor |  | w3a-0 |
| `src/kernel/admission_coordinator/return_context/caller.rs:16` | `caller_return_wire_pins_its_v1_schema_identity` | schema | "chio.kernel-caller-return-context.v1" | `chio.kernel-caller-return-context.v1` | w3a |
| `src/kernel/admission_coordinator/return_context/caller.rs:206` | `committed_caller_authorization` | sign | sign |  | w3a |
| `src/kernel/admission_coordinator/return_context/caller/custody.rs:126` | `push` | schema | "chio.caller-claim-intent.v1" | `chio.caller-claim-intent.v1` | w3a-0 |
| `src/kernel/admission_coordinator/return_context/caller/custody.rs:144` | `finish` | schema | "chio.caller-claim-history.v1" | `chio.caller-claim-history.v1` | w3a-0 |
| `src/kernel/admission_coordinator/return_context/caller/deadline.rs:35` | `freeze_caller_start_deadline` | verify | verify_owned_runtime_for_native_capture |  | w3a-0 |
| `src/kernel/admission_coordinator/return_context/caller/report.rs:75` | `reconcile_authenticated_caller_execution_blocking` | verify | verify |  | w3a |
| `src/kernel/admission_coordinator/return_context/caller/report.rs:122` | `reconcile_authenticated_caller_execution_blocking` | schema | "chio.authenticated-caller-observation.v1" | `chio.authenticated-caller-observation.v1` | w3a |
| `src/kernel/admission_coordinator/runtime_acquisition.rs:212` | `verify_owned_runtime_for_native_capture` | verify | verify_owned_runtime_for_native_capture |  | w3a-0 |
| `src/kernel/admission_coordinator/security_release.rs:32` | `verify_durable_security_release` | verify | verify_durable_security_release |  | w3a-0 |
| `src/kernel/admission_coordinator/security_release.rs:70` | `require_durable_security_release` | verify | verify_durable_security_release |  | w3a-0 |
| `src/kernel/admission_coordinator/security_release.rs:94` | `complete_durable_security_release` | verify | verify_durable_security_release |  | w3a-0 |
| `src/kernel/admission_coordinator/security_release.rs:152` | `complete_durable_security_release` | verify | verify_durable_security_release |  | w3a-0 |
| `src/kernel/admission_coordinator/terminal.rs:282` | `evaluate_durable_post_return_output` | schema | "chio.kernel-output-materialization.v1" | `chio.kernel-output-materialization.v1` | w3a-0 |
| `src/kernel/admission_coordinator/terminal.rs:698` | `validate_completed_durable_receipt` | verify | verify_signature,verify_signature_with_floor |  | w3a-0 |
| `src/kernel/admission_coordinator/terminal.rs:709` | `validate_completed_durable_receipt` | verify | verify_signature,verify_signature_with_floor |  | w3a-0 |
| `src/kernel/admission_coordinator/terminal.rs:1112` | `finalize_durable_tool_return_with_security_release` | schema | "chio.kernel-output-guard-decision.post-return.v1" | `chio.kernel-output-guard-decision.post-return.v1` | w3a-0 |
| `src/kernel/admission_coordinator/terminal.rs:1158` | `finalize_durable_tool_return_with_security_release` | schema | "chio.kernel-pricing-verdict.v1" | `chio.kernel-pricing-verdict.v1` | w3a-0 |
| `src/kernel/admission_coordinator/terminal.rs:1354` | `finalize_durable_tool_return_with_security_release` | verify | verify_terminal_outcome |  | w3a-0 |
| `src/kernel/admission_coordinator/terminal.rs:1425` | `finalize_durable_tool_return_with_security_release` | key-encoding | issuer.to_hex |  | w3a-0 |
| `src/kernel/admission_coordinator/terminal/compacted_replay.rs:67` | `completed_compacted_value_response` | schema | "chio.kernel-post-return-context.v1" | `chio.kernel-post-return-context.v1` | w3a |
| `src/kernel/admission_coordinator/terminal/compacted_replay.rs:144` | `completed_compacted_value_response` | key-encoding | SigningAlgorithm::Ed25519 |  | w3a |
| `src/kernel/admission_coordinator/terminal/compacted_replay.rs:156` | `completed_compacted_value_response` | verify | verify_signature,verify_signature_with_floor |  | w3a |
| `src/kernel/admission_coordinator/terminal/evaluation_contract.rs:85` | `durable_evaluation_contract` | schema | "chio.kernel-post-return-context.v1" | `chio.kernel-post-return-context.v1` | w3a-0 |
| `src/kernel/admission_coordinator/terminal/financial_receipt.rs:126` | `validate_retained_financial_receipt` | key-encoding | issuer.to_hex |  | w3a-0 |
| `src/kernel/admission_coordinator/terminal/record_return.rs:96` | `record_durable_tool_return` | schema | "chio.local-tool-return-evidence.v1" | `chio.local-tool-return-evidence.v1` | w3a-0 |
| `src/kernel/admission_coordinator/terminal/resolved_snapshot.rs:7` |  | schema | "chio.kernel-terminal-snapshot.v1" | `chio.kernel-terminal-snapshot.v1` | w3a-0 |
| `src/kernel/admission_terminal_receipt.rs:11` |  | schema | _SCHEMA: &str =,"chio.admission-terminal-receipt.v1" | `chio.admission-terminal-receipt.v1` | w3a |
| `src/kernel/admission_terminal_receipt.rs:155` | `build_compensation_terminal_receipt_payload` | key-encoding | public_key().to_hex |  | w3a |
| `src/kernel/admission_terminal_receipt.rs:414` | `finalize_active_response_completion_terminal_receipt` | key-encoding | _key.to_hex |  | w3a |
| `src/kernel/admission_terminal_receipt.rs:441` | `finalize_active_response_completion_terminal_receipt` | key-encoding | _key.to_hex |  | w3a |
| `src/kernel/admission_terminal_receipt.rs:805` | `validate_terminal_receipt_payload_with_store` | key-encoding | _key.to_hex |  | w3a |
| `src/kernel/admission_terminal_receipt.rs:876` | `validate_terminal_receipt_payload` | key-encoding | _key.to_hex |  | w3a |
| `src/kernel/admission_terminal_receipt.rs:933` | `validate_terminal_receipt_payload` | verify | verify_integrity_embedded_key |  | w3a |
| `src/kernel/construction.rs:758` | `sign_receipt_via_channel` | sign | sign_receipt_via_channel |  | w3a |
| `src/kernel/construction.rs:763` | `sign_receipt_via_channel` | sign | sign |  | w3a |
| `src/kernel/construction.rs:1060` | `set_finding_pool_allocation_authority` | key-encoding | SigningAlgorithm::Ed25519 |  | w3a |
| `src/kernel/construction.rs:1061` | `set_finding_pool_allocation_authority` | key-encoding | ed25519,is_weak_ed25519 |  | w3a |
| `src/kernel/construction.rs:1351` | `with_capability_trust_roots` | key-encoding | issuer.to_hex |  | w3a |
| `src/kernel/construction.rs:1373` | `set_capability_trust_root` | key-encoding | issuer.to_hex |  | w3a |
| `src/kernel/construction.rs:1391` | `capability_trust_root_resolver_snapshot` | key-encoding | issuer.to_hex |  | w3a |
| `src/kernel/construction.rs:1527` | `federation_local_kernel_id` | key-encoding | public_key().to_hex |  | w3a |
| `src/kernel/construction.rs:1609` | `apply_federation_cosign` | sign | cosign,sign_chio_bilateral_dsse_envelope_with_cosigner |  | w3a |
| `src/kernel/credential_reservation/acquisition.rs:85` | `reserve_checked` | key-encoding | subject.to_hex |  | w3a-0 |
| `src/kernel/credential_reservation/acquisition.rs:94` | `reserve_checked` | key-encoding | subject.to_hex |  | w3a-0 |
| `src/kernel/credential_reservation/native_dispatch.rs:151` | `verified_bound_execution_nonce_time` | verify | verify_bound_execution_nonce_reservation |  | w3a |
| `src/kernel/credential_reservation/native_dispatch.rs:199` | `verify_native_dispatch` | verify | verify_native_execution_nonce |  | w3a |
| `src/kernel/credential_reservation/native_dispatch.rs:210` | `verify_native_dispatch` | verify | verify_capability_full_pre_admit |  | w3a |
| `src/kernel/credential_reservation/native_dispatch.rs:241` | `verify_native_dispatch` | verify | verify_owned_dpop |  | w3a |
| `src/kernel/credential_reservation/native_dispatch.rs:248` | `verify_native_dispatch` | verify | verify_owned_governed_approval |  | w3a |
| `src/kernel/credential_reservation/native_dispatch.rs:265` | `verify_native_dispatch` | verify | verify_owned_runtime_for_native_capture |  | w3a |
| `src/kernel/credential_reservation/operation_owned.rs:185` | `claim_for_admission` | verify | verify_owned_dpop |  | w3a-0 |
| `src/kernel/credential_reservation/operation_owned.rs:189` | `claim_for_admission` | verify | verify_owned_governed_approval |  | w3a-0 |
| `src/kernel/credential_reservation/operation_owned.rs:232` | `reserve_for_admission` | verify | verify_owned_governed_approval |  | w3a-0 |
| `src/kernel/credential_reservation/operation_owned.rs:251` | `reserve_for_admission` | verify | verify_owned_dpop |  | w3a-0 |
| `src/kernel/credential_reservation/preparation.rs:196` | `prepare_credentials` | verify | verify_operation_owned_dpop |  | w3a-0 |
| `src/kernel/credential_reservation/preparation.rs:227` | `prepare_credentials` | verify | verify_configured_governed_approval_authority |  | w3a-0 |
| `src/kernel/dispatch.rs:747` | `revalidate_immediately_before_dispatch` | verify | verify_capability_full_pre_admit |  | w3a |
| `src/kernel/dispatch.rs:762` | `revalidate_immediately_before_dispatch` | verify | verify_dpop_for_permission_preview |  | w3a |
| `src/kernel/dispatch.rs:810` | `revalidate_immediately_before_dispatch` | verify | verify_configured_governed_approval_authority |  | w3a |
| `src/kernel/dispatch.rs:888` | `revalidate_immediately_before_dispatch` | verify | verify_purchase_admission |  | w3a |
| `src/kernel/dispatch.rs:895` | `revalidate_immediately_before_dispatch` | verify | verify_recovery_status_admission |  | w3a |
| `src/kernel/dispatch.rs:919` | `claim_finding_pool_immediately_before_dispatch` | verify | verify_purchase_admission |  | w3a |
| `src/kernel/dispatch/dpop_verification.rs:8` | `verify_required_dpop_preview` | verify | verify_required_dpop_preview |  | w3a-0 |
| `src/kernel/dispatch/dpop_verification.rs:19` | `verify_required_dpop_preview` | verify | verify_dpop_for_permission_preview |  | w3a-0 |
| `src/kernel/dispatch/dpop_verification.rs:30` | `verify_dpop_for_permission_preview` | verify | verify_dpop_for_permission_preview |  | w3a-0 |
| `src/kernel/dispatch/dpop_verification.rs:38` | `verify_dpop_for_permission_preview` | verify | verify_operation_owned_dpop |  | w3a-0 |
| `src/kernel/dispatch/security_pre_dispatch.rs:49` | `derive_security_dispatch_commitment_id` | schema | "chio.kernel.security-dispatch-context.v2" | `chio.kernel.security-dispatch-context.v2` | w3a-0 |
| `src/kernel/dispatch/security_pre_dispatch.rs:158` | `validate_security_invocation_context_binding` | key-load/key-encoding | load_signer_public_key,_key.to_hex |  | w3a-0 |
| `src/kernel/effect_obligation.rs:545` | `fail` | sign | sign_receipt_with_handle |  | w3a |
| `src/kernel/effect_obligation/post_effect.rs:60` | `flush_children` | sign | sign |  | w3a |
| `src/kernel/effect_obligation/recovery.rs:482` | `flush_locked` | sign | sign_receipt_with_handle |  | w3a |
| `src/kernel/effect_obligation/recovery.rs:492` | `flush_locked` | verify | verify_signature,verify_signature_with_floor |  | w3a |
| `src/kernel/effect_obligation/recovery.rs:581` | `flush_children` | sign | sign |  | w3a |
| `src/kernel/evaluation/async_evaluation_core.rs:232` | `evaluate_tool_call_async_with_session_context_scoped` | verify | verify_capability_full_pre_admit |  | w3a |
| `src/kernel/evaluation/async_evaluation_core.rs:352` | `evaluate_tool_call_async_with_session_context_scoped` | verify | verify_required_dpop_preview |  | w3a |
| `src/kernel/evaluation/async_evaluation_core.rs:1127` | `evaluate_tool_call_async_with_session_context_scoped` | verify | verify_purchase_admission |  | w3a |
| `src/kernel/evaluation/async_evaluation_core.rs:1150` | `evaluate_tool_call_async_with_session_context_scoped` | verify | verify_recovery_admission |  | w3a |
| `src/kernel/evaluation/evaluation_entry.rs:74` | `validate_non_tool_capability` | verify | verify_capability_full_pre_admit |  | w3a |
| `src/kernel/evaluation/evaluation_entry.rs:166` | `sign_planned_deny_response` | sign | sign_planned_deny_response |  | w3a |
| `src/kernel/evaluation/evaluation_entry.rs:238` | `sign_planned_deny_response_with_manifest_security` | sign | sign_planned_deny_response_with_manifest_security |  | w3a |
| `src/kernel/evaluation/evaluation_entry.rs:426` | `evaluate_plan_step` | verify | verify_capability_full_pre_admit |  | w3a |
| `src/kernel/evaluation/nested_flow_evaluation.rs:248` | `evaluate_tool_call_with_nested_flow_client_async_scoped` | verify | verify_capability_full_pre_admit |  | w3a |
| `src/kernel/evaluation/nested_flow_evaluation.rs:358` | `evaluate_tool_call_with_nested_flow_client_async_scoped` | verify | verify_dpop_for_permission_preview |  | w3a |
| `src/kernel/evaluation/nested_flow_evaluation.rs:765` | `evaluate_tool_call_with_nested_flow_client_async_scoped` | verify | verify_purchase_admission |  | w3a |
| `src/kernel/evaluation/nested_flow_evaluation.rs:788` | `evaluate_tool_call_with_nested_flow_client_async_scoped` | verify | verify_recovery_admission |  | w3a |
| `src/kernel/governed_validation.rs:278` | `verify_governed_approval_signature` | verify | verify_governed_approval_signature |  | w3a |
| `src/kernel/governed_validation.rs:285` | `verify_governed_approval_signature` | verify | verify_integrity_embedded_key |  | w3a |
| `src/kernel/governed_validation.rs:301` | `verify_persisted_parent_session_anchor` | verify | verify_persisted_parent_session_anchor |  | w3a |
| `src/kernel/governed_validation.rs:371` | `verify_governed_runtime_attestation` | verify | verify_governed_runtime_attestation |  | w3a |
| `src/kernel/governed_validation.rs:376` | `verify_governed_runtime_attestation` | verify | verify_governed_runtime_attestation_record |  | w3a |
| `src/kernel/governed_validation.rs:383` | `verify_governed_request_runtime_attestation` | verify | verify_governed_request_runtime_attestation |  | w3a |
| `src/kernel/governed_validation.rs:392` | `verify_governed_request_runtime_attestation` | verify | verify_governed_runtime_attestation |  | w3a |
| `src/kernel/governed_validation.rs:476` | `validate_governed_approval_token_pure` | verify | verify_governed_approval_signature |  | w3a |
| `src/kernel/governed_validation.rs:609` | `validate_threshold_approval_set` | verify | verify_threshold_approval_set_with_requirement |  | w3a |
| `src/kernel/governed_validation.rs:852` | `validate_governed_call_chain_upstream_proof` | verify | verify_integrity_embedded_key |  | w3a |
| `src/kernel/governed_validation.rs:875` | `validate_governed_call_chain_upstream_proof` | key-encoding | subject.to_hex |  | w3a |
| `src/kernel/governed_validation.rs:969` | `validate_governed_call_chain_upstream_proof` | verify | verify_signature,verify_signature_with_floor |  | w3a |
| `src/kernel/governed_validation.rs:1020` | `validate_governed_call_chain_upstream_proof` | verify | verify_persisted_parent_session_anchor |  | w3a |
| `src/kernel/governed_validation.rs:1074` | `validate_governed_call_chain_upstream_proof` | verify | verify_integrity_embedded_key |  | w3a |
| `src/kernel/governed_validation.rs:1165` | `validate_governed_autonomy_bond` | verify | verify_signature |  | w3a |
| `src/kernel/governed_validation.rs:1222` | `validate_governed_autonomy_bond` | key-encoding | subject.to_hex |  | w3a |
| `src/kernel/governed_validation.rs:1396` | `validate_governed_transaction_pure` | verify | verify_governed_request_runtime_attestation |  | w3a |
| `src/kernel/governed_validation/tool_approval.rs:32` | `set_governed_approval_policy` | key-encoding | ed25519,PublicKey,is_weak_ed25519 |  | w3a |
| `src/kernel/governed_validation/tool_approval.rs:57` | `bind_tool_approval_intent` | verify | verify_capability_full_pre_admit |  | w3a |
| `src/kernel/governed_validation/tool_approval.rs:126` | `validate_tool_approval_context` | verify | verify |  | w3a |
| `src/kernel/kernel_drop_guard.rs:444` | `record_pre_dispatch_cleanup_fault_receipt` | sign | sign_receipt_with_handle |  | w3a-0 |
| `src/kernel/market_disabled.rs:32` | `verify_purchase_admission` | verify | verify_purchase_admission |  | w3a-0 |
| `src/kernel/market_disabled.rs:44` | `verify_recovery_admission` | verify | verify_recovery_admission |  | w3a-0 |
| `src/kernel/market_disabled.rs:56` | `verify_recovery_status_admission` | verify | verify_recovery_status_admission |  | w3a-0 |
| `src/kernel/mod.rs:823` | `verify_signature_with_floor` | verify | verify_signature,verify_signature_with_floor |  | w3a |
| `src/kernel/mod.rs:839` | `verify_signature_with_floor` | verify | verify_signature,verify_signature_with_floor |  | w3a |
| `src/kernel/mod.rs:846` | `verify_signature_with_floor` | verify | verify_signature,verify_signature_with_floor |  | w3a |
| `src/kernel/nested_flow_bridge.rs:209` | `complete_child_request_with_receipt` | sign | sign |  | w3a-0 |
| `src/kernel/nonce_admission.rs:74` | `mint_execution_nonce_for_allow_reserving` | key-encoding | subject.to_hex |  | w3a |
| `src/kernel/nonce_admission.rs:82` | `mint_execution_nonce_for_allow_reserving` | sign | sign_execution_nonce |  | w3a |
| `src/kernel/nonce_admission.rs:94` | `sign_execution_nonce` | sign | sign_execution_nonce |  | w3a |
| `src/kernel/nonce_admission.rs:119` | `verify_presented_execution_nonce` | verify | verify_presented_execution_nonce |  | w3a |
| `src/kernel/nonce_admission.rs:144` | `verify_presented_execution_nonce` | verify | verify_execution_nonce |  | w3a |
| `src/kernel/nonce_admission.rs:263` | `validate_execution_nonce_non_consuming` | key-encoding | subject.to_hex |  | w3a |
| `src/kernel/purchase_gate.rs:56` | `validate_verified_purchase_binding` | key-encoding | subject.to_hex |  | w3a |
| `src/kernel/purchase_gate.rs:199` | `verify_finding_status_for_pool` | verify | verify_finding_status_for_pool |  | w3a |
| `src/kernel/purchase_gate.rs:206` | `verify_finding_status_for_pool` | verify | verify_status_proof_carrier |  | w3a |
| `src/kernel/purchase_gate.rs:227` | `verify_status_proof_carrier` | verify | verify_status_proof_carrier |  | w3a |
| `src/kernel/purchase_gate.rs:249` | `verify_status_proof_carrier` | verify | verify_status_proof |  | w3a |
| `src/kernel/purchase_gate.rs:253` | `verify_status_proof_carrier` | verify | verify_status_admission |  | w3a |
| `src/kernel/purchase_gate.rs:269` | `verify_purchase_context_for_pool` | verify | verify_purchase_context_for_pool |  | w3a |
| `src/kernel/purchase_gate.rs:279` | `verify_purchase_context_for_pool` | verify | verify_purchase |  | w3a |
| `src/kernel/purchase_gate.rs:284` | `verify_purchase_context_for_pool` | key-encoding | subject.to_hex |  | w3a |
| `src/kernel/purchase_gate.rs:293` | `verify_purchase_admission_for_pool` | verify | verify_purchase_admission_for_pool |  | w3a |
| `src/kernel/purchase_gate.rs:305` | `verify_purchase_admission_for_pool` | verify | verify_purchase_admission |  | w3a |
| `src/kernel/purchase_gate.rs:316` | `verify_purchase_context` | verify | verify_purchase_context |  | w3a |
| `src/kernel/purchase_gate.rs:362` | `verify_purchase_context` | verify | verify_purchase |  | w3a |
| `src/kernel/purchase_gate.rs:375` | `verify_purchase_context` | verify | verify_status_proof_carrier |  | w3a |
| `src/kernel/purchase_gate.rs:557` | `verify_purchase_admission` | verify | verify_purchase_admission |  | w3a |
| `src/kernel/purchase_gate.rs:563` | `verify_purchase_admission` | verify | verify_purchase_context |  | w3a |
| `src/kernel/purchase_gate.rs:603` | `verify_purchase_admission` | verify | verify_purchase_admission |  | w3a |
| `src/kernel/purchase_gate.rs:622` | `verify_purchase_admission` | verify | verify_status_admission |  | w3a |
| `src/kernel/purchase_gate.rs:660` | `revalidate_completed_purchase_status` | verify | verify_current_status_admission |  | w3a |
| `src/kernel/purchase_gate.rs:695` | `validate_finding_pool_receipt_authority` | key-encoding | SigningAlgorithm::Ed25519 |  | w3a |
| `src/kernel/purchase_gate.rs:696` | `validate_finding_pool_receipt_authority` | key-encoding | ed25519,is_weak_ed25519 |  | w3a |
| `src/kernel/reconciliation.rs:225` | `reconcile_reserved_authorization_by_nonce` | verify | verify_execution_nonce_without_consume |  | w3a-0 |
| `src/kernel/recovery_gate.rs:34` |  | schema | _SCHEMA: &str =,"chio.finding.recovery-request-binding.v1" | `chio.finding.recovery-request-binding.v1` | w3a-0 |
| `src/kernel/recovery_gate.rs:248` | `validate_frozen_recovery_binding` | key-encoding | subject.to_hex |  | w3a-0 |
| `src/kernel/recovery_gate.rs:258` | `verify_recovery_context` | verify | verify_recovery_context |  | w3a-0 |
| `src/kernel/recovery_gate.rs:298` | `verify_recovery_context` | verify | verify_recovery |  | w3a-0 |
| `src/kernel/recovery_gate.rs:324` | `verify_recovery_context` | key-encoding | subject.to_hex |  | w3a-0 |
| `src/kernel/recovery_gate.rs:334` | `verify_recovery_admission` | verify | verify_recovery_admission |  | w3a-0 |
| `src/kernel/recovery_gate.rs:341` | `verify_recovery_admission` | verify | verify_recovery_status_admission |  | w3a-0 |
| `src/kernel/recovery_gate.rs:372` | `verify_recovery_status_admission` | verify | verify_recovery_status_admission |  | w3a-0 |
| `src/kernel/recovery_gate.rs:378` | `verify_recovery_status_admission` | verify | verify_recovery_context |  | w3a-0 |
| `src/kernel/recovery_gate.rs:390` | `verify_recovery_status_admission` | verify | verify_status_proof |  | w3a-0 |
| `src/kernel/recovery_gate.rs:393` | `verify_recovery_status_admission` | verify | verify_status_admission |  | w3a-0 |
| `src/kernel/recovery_gate.rs:623` | `revalidate_completed_recovery_status` | verify | verify_current_status_admission |  | w3a-0 |
| `src/kernel/responses/allow_responses.rs:217` | `build_execution_nonce_preflight_allow_response_with_metadata` | key-encoding | issuer.to_hex |  | w3a |
| `src/kernel/responses/allow_responses.rs:245` | `build_execution_nonce_preflight_allow_response_with_metadata` | key-encoding | issuer.to_hex |  | w3a |
| `src/kernel/responses/allow_responses.rs:455` | `validate_finding_memory_write_admission` | verify | verify_integrity_embedded_key |  | w3a |
| `src/kernel/responses/allow_responses.rs:611` | `revalidate_finding_memory_write_status_before_dispatch` | verify | verify_integrity_embedded_key |  | w3a |
| `src/kernel/responses/allow_responses.rs:706` | `revalidate_finding_memory_write_status_before_dispatch` | verify | verify_current_status_admission |  | w3a |
| `src/kernel/responses/allow_responses.rs:798` | `record_finding_memory_write_lineage` | verify | verify_integrity_embedded_key |  | w3a |
| `src/kernel/responses/allow_responses.rs:932` | `record_finding_memory_write_lineage` | schema | "chio.finding.memory-write-anchor.v1" | `chio.finding.memory-write-anchor.v1` | w3a |
| `src/kernel/responses/allow_responses.rs:958` | `record_finding_memory_write_lineage` | sign | sign |  | w3a |
| `src/kernel/responses/deny_responses.rs:32` | `monetary_deny_metadata` | key-encoding | issuer.to_hex |  | w3a-0 |
| `src/kernel/responses/deny_responses.rs:174` | `pre_execution_financial_metadata` | key-encoding | issuer.to_hex |  | w3a-0 |
| `src/kernel/responses/receipt_persistence.rs:130` | `build_and_sign_receipt_with_authority` | sign | sign_receipt_with_handle |  | w3a |
| `src/kernel/session_ops.rs:622` | `signed_session_anchor_for_snapshot` | sign | sign |  | w3a |
| `src/kernel/session_ops/protocol_refusal.rs:232` | `record_session_protocol_refusal` | schema | "chio.session.protocol-refusal.v1" | `chio.session.protocol-refusal.v1` | w3a-0 |
| `src/kernel/session_ops/protocol_refusal.rs:272` | `record_session_protocol_refusal` | sign | sign_receipt_with_handle |  | w3a-0 |
| `src/kernel/session_ops/reports.rs:107` | `record_session_report` | schema | "chio.session.report.v1" | `chio.session.report.v1` | w3a-0 |
| `src/kernel/session_ops/reports.rs:147` | `record_session_report` | sign | sign_receipt_with_handle |  | w3a-0 |
| `src/kernel/session_ops/threshold_binding.rs:9` |  | schema | _SCHEMA: &str =,"chio.session-threshold-approval.v1" | `chio.session-threshold-approval.v1` | w3a-0 |
| `src/kernel/session_ops/threshold_binding.rs:116` | `validate_session_threshold_intent` | verify | verify |  | w3a-0 |
| `src/kernel/session_ops/threshold_continuation.rs:31` | `continuation_binding` | schema | "chio.session.threshold-continuation.v1" | `chio.session.threshold-continuation.v1` | w3a-0 |
| `src/kernel/settlement_observer.rs:28` |  | schema | _SCHEMA: &str =,"chio.settle.observer-status.v1" | `chio.settle.observer-status.v1` | w3a |
| `src/kernel/settlement_observer.rs:180` | `build_observation` | verify | verify_integrity_embedded_key |  | w3a |
| `src/kernel/signing_authority.rs:175` | `sign_bytes` | sign | sign_bytes |  | w3a |
| `src/kernel/signing_authority.rs:179` | `sign_bytes` | sign | sign_bytes |  | w3a |
| `src/kernel/signing_authority.rs:182` | `sign_bytes_with_identity` | sign | sign_bytes_with_identity |  | w3a |
| `src/kernel/signing_authority.rs:186` | `sign_bytes_with_identity` | sign | sign_bytes_with_identity |  | w3a |
| `src/kernel/signing_authority.rs:189` | `sign_bytes_for_identity` | sign | sign_bytes_for_identity |  | w3a |
| `src/kernel/signing_authority.rs:194` | `sign_bytes_for_identity` | sign | sign_bytes_for_identity |  | w3a |
| `src/kernel/signing_authority.rs:197` | `sign_wrapped` | sign | sign_wrapped |  | w3a |
| `src/kernel/signing_authority.rs:202` | `sign_wrapped` | sign | sign_wrapped |  | w3a |
| `src/kernel/signing_authority.rs:205` | `sign_wrapped_for_identity` | sign | sign_wrapped,sign_wrapped_for_identity |  | w3a |
| `src/kernel/signing_authority.rs:211` | `sign_wrapped_for_identity` | sign | sign_wrapped,sign_wrapped_for_identity |  | w3a |
| `src/kernel/signing_task.rs:652` | `sign_inline` | sign | sign_inline |  | w3a-0 |
| `src/kernel/signing_task.rs:657` | `sign_inline` | sign | sign_one_with_backend |  | w3a-0 |
| `src/kernel/signing_task.rs:711` | `sign` | sign | sign_inline_if_open |  | w3a-0 |
| `src/kernel/signing_task.rs:730` | `sign` | sign | sign_inline |  | w3a-0 |
| `src/kernel/signing_task.rs:746` | `sign_inline_if_open` | sign | sign_inline_if_open |  | w3a-0 |
| `src/kernel/signing_task.rs:759` | `sign_inline_if_open` | sign | sign_inline |  | w3a-0 |
| `src/kernel/signing_task.rs:781` | `try_sign` | sign | try_sign |  | w3a-0 |
| `src/kernel/signing_task.rs:982` | `run_signing_task` | sign | sign_one_with_backend |  | w3a-0 |
| `src/kernel/signing_task.rs:1000` | `sign_one_with_backend` | sign | sign_one_with_backend |  | w3a-0 |
| `src/kernel/signing_task.rs:1026` | `sign_one_with_backend` | sign | sign_receipt_with_handle |  | w3a-0 |
| `src/kernel/threshold_issuance.rs:62` | `sign_threshold_proposal` | sign | sign_threshold_proposal |  | w3a |
| `src/kernel/threshold_issuance.rs:69` | `sign_threshold_proposal` | sign | sign_with_backend |  | w3a |
| `src/kernel/validation.rs:336` | `verify_capability_full_pre_admit` | verify | verify_capability_full_pre_admit |  | w3a |
| `src/kernel/validation.rs:342` | `verify_capability_full_pre_admit` | verify | verify_capability_full_pre_admit_typed |  | w3a |
| `src/kernel/validation.rs:348` | `verify_active_response_immutable_capability_pre_admit` | verify | verify_active_response_immutable_capability_pre_admit |  | w3a |
| `src/kernel/validation.rs:357` | `verify_active_response_immutable_capability_pre_admit` | verify | verify_capability_full_pre_admit_with_clock |  | w3a |
| `src/kernel/validation.rs:623` | `validate_delegation_admission` | key-encoding | subject.to_hex |  | w3a |
| `src/kernel/validation.rs:715` | `validate_delegation_admission` | key-encoding | subject.to_hex |  | w3a |
| `src/kernel/validation.rs:771` | `local_budget_event_authority` | key-encoding | public_key().to_hex |  | w3a |
| `src/kernel/validation/caller_budget.rs:76` | `admit_capability_budget_for_dispatch` | verify | verify_child_admission |  | w3a-0 |
| `src/kernel/validation/caller_budget.rs:80` | `admit_capability_budget_for_dispatch` | verify | verify_child_admission |  | w3a-0 |
| `src/kernel/validation/capability_evidence.rs:28` | `verify_capability_full_pre_admit_typed` | verify | verify_capability_full_pre_admit_typed |  | w3a |
| `src/kernel/validation/capability_evidence.rs:34` | `verify_capability_full_pre_admit_typed` | verify | verify_capability_full_typed_with_clock |  | w3a |
| `src/kernel/validation/capability_evidence.rs:45` | `verify_capability_full_pre_admit_with_clock` | verify | verify_capability_full_pre_admit_with_clock |  | w3a |
| `src/kernel/validation/capability_evidence.rs:52` | `verify_capability_full_pre_admit_with_clock` | verify | verify_capability_full_typed_with_clock |  | w3a |
| `src/kernel/validation/capability_evidence.rs:56` | `verify_capability_full_typed_with_clock` | verify | verify_capability_full_typed_with_clock |  | w3a |
| `src/kernel/validation/capability_evidence.rs:79` | `verify_capability_full_typed_with_clock` | verify | verify_capability_full_with_evidence |  | w3a |
| `src/kernel/validation/cumulative.rs:53` | `cumulative_approval_request_for_grant` | verify | verify_cumulative_approval_constraints |  | w3a-0 |
| `src/kernel/validation/cumulative.rs:184` | `ensure_cumulative_approval_proposal` | sign | sign_threshold_proposal | `chio.threshold-approval-proposal.v1` | w3a-0 |
| `src/kernel/validation/cumulative.rs:250` | `validate_cumulative_threshold_proposal` | verify | verify_threshold_approval_proposal |  | w3a-0 |
| `src/kernel/validation/issuance.rs:39` | `issue_capability` | key-encoding | subject.to_hex |  | w3a-0 |
| `src/kernel/validation/issuance.rs:41` | `issue_capability` | key-encoding | issuer.to_hex |  | w3a-0 |
| `src/kernel/validation/issuance.rs:67` | `issue_capability_with_security_context` | key-encoding | subject.to_hex |  | w3a-0 |
| `src/kernel/validation/issuance.rs:134` | `issue_capability_with_security_context` | key-encoding | subject.to_hex |  | w3a-0 |
| `src/kernel/validation/issuance.rs:136` | `issue_capability_with_security_context` | key-encoding | issuer.to_hex |  | w3a-0 |
| `src/kernel/validation/lineage.rs:9` | `verify_retained_capability_liveness` | verify | verify_retained_capability_liveness |  | w3a-0 |
| `src/kernel/validation/lineage.rs:33` | `verify_retained_capability_liveness` | key-encoding | subject.to_hex |  | w3a-0 |
| `src/kernel/validation/lineage.rs:129` | `register_delegation_parent` | key-encoding | subject.to_hex |  | w3a-0 |
| `src/kernel/validation/tool_output.rs:62` | `prepare_unmeasured_cost_provisional_allow` | key-encoding | issuer.to_hex |  | w3a-0 |
| `src/kernel/validation/tool_output.rs:248` | `prepare_budgeted_tool_output_with_cost_and_metadata` | key-encoding | issuer.to_hex |  | w3a-0 |
| `src/kernel/validation/tool_output.rs:501` | `prepare_budgeted_tool_output_with_cost_and_metadata` | key-encoding | issuer.to_hex |  | w3a-0 |
| `src/kernel/validation/tool_output.rs:564` | `prepare_budgeted_tool_output_with_cost_and_metadata` | key-encoding | subject.to_hex |  | w3a-0 |
| `src/kernel/validation/tool_output.rs:571` | `prepare_budgeted_tool_output_with_cost_and_metadata` | sign | sign_execution_nonce |  | w3a-0 |
| `src/kernel/verified_treaty.rs:82` | `verify` | verify | verify_chio_bilateral_dsse_envelope |  | w3a |
| `src/kernel/verified_treaty/evidence.rs:62` | `reverify` | verify | verify |  | w3a-0 |
| `src/memory_provenance.rs:46` |  | schema | _SCHEMA: &str =,"chio.memory_provenance_entry.v1" | `chio.memory_provenance_entry.v1` | w3a-0 |
| `src/operator_report/comptroller_surface.rs:16` |  | schema | _SCHEMA: &str = | `COMPTROLLER_SURFACE_REPORT_SCHEMA,chio.comptroller.surface-report.v1` | w3a |
| `src/operator_report/constants.rs:16` |  | schema | _SCHEMA: &str =,"chio.oauth.authorization-profile.v1" | `CHIO_OAUTH_AUTHORIZATION_CONTEXT_REPORT_SCHEMA,chio.oauth.authorization-profile.v1,chio.oauth.sender-constraint.v1` | w3a-0 |
| `src/operator_report/constants.rs:18` |  | schema | _SCHEMA: &str =,"chio.oauth.sender-constraint.v1" | `CHIO_OAUTH_AUTHORIZATION_CONTEXT_REPORT_SCHEMA,chio.oauth.authorization-context-report.v1,chio.oauth.sender-constraint.v1` | w3a-0 |
| `src/operator_report/constants.rs:20` |  | schema | _SCHEMA: &str = | `CHIO_OAUTH_AUTHORIZATION_CONTEXT_REPORT_SCHEMA,chio.economic-completion-flow.v1,chio.oauth.authorization-context-report.v1` | w3a-0 |
| `src/operator_report/constants.rs:21` |  | schema | "chio.oauth.authorization-context-report.v1" | `chio.economic-completion-flow.v1,chio.oauth.authorization-context-report.v1,chio.oauth.authorization-metadata.v1` | w3a-0 |
| `src/operator_report/constants.rs:23` |  | schema | _SCHEMA: &str =,"chio.economic-completion-flow.v1" | `CHIO_OAUTH_AUTHORIZATION_REVIEW_PACK_SCHEMA,chio.economic-completion-flow.v1,chio.oauth.authorization-metadata.v1` | w3a-0 |
| `src/operator_report/constants.rs:25` |  | schema | _SCHEMA: &str =,"chio.oauth.authorization-metadata.v1" | `CHIO_OAUTH_AUTHORIZATION_REVIEW_PACK_SCHEMA,chio.oauth.authorization-metadata.v1,chio.oauth.authorization-review-pack.v1` | w3a-0 |
| `src/operator_report/constants.rs:27` |  | schema | _SCHEMA: &str = | `CHIO_OAUTH_AUTHORIZATION_REVIEW_PACK_SCHEMA,chio.oauth.authorization-review-pack.v1` | w3a-0 |
| `src/operator_report/constants.rs:28` |  | schema | "chio.oauth.authorization-review-pack.v1" | `chio.oauth.authorization-review-pack.v1` | w3a-0 |
| `src/operator_report/constants.rs:54` |  | schema | _SCHEMA: &str =,"chio.behavioral-feed.v1" | `chio.behavioral-feed.v1` | w3a-0 |
| `src/otel.rs:8` |  | schema | _SCHEMA_URL: &str = | `OTEL_SEMCONV_SCHEMA_URL` | w3a-0 |
| `src/otel.rs:12` |  | schema | _SCHEMA_URL: &str = | `OTEL_SEMCONV_SCHEMA_URL` | w3a-0 |
| `src/payment.rs:471` |  | schema | _SCHEMA: &str =,"chio.payment.acp-authorize-request.v1" | `ACP_TERMINAL_OPERATION_REQUEST_SCHEMA,ACP_TERMINAL_OPERATION_RESPONSE_SCHEMA,chio.payment.acp-authorize-request.v1,chio.payment.acp-authorize-response.v1,chio.payment.acp-terminal-operation-request.v1` | w3a-0 |
| `src/payment.rs:472` |  | schema | _SCHEMA: &str =,"chio.payment.acp-authorize-response.v1" | `ACP_TERMINAL_OPERATION_REQUEST_SCHEMA,ACP_TERMINAL_OPERATION_RESPONSE_SCHEMA,chio.payment.acp-authorize-response.v1,chio.payment.acp-terminal-operation-request.v1,chio.payment.acp-terminal-operation-response.v1` | w3a-0 |
| `src/payment.rs:473` |  | schema | _SCHEMA: &str = | `ACP_TERMINAL_OPERATION_REQUEST_SCHEMA,ACP_TERMINAL_OPERATION_RESPONSE_SCHEMA,chio.payment.acp-settlement-state-request.v1,chio.payment.acp-terminal-operation-request.v1,chio.payment.acp-terminal-operation-response.v1` | w3a-0 |
| `src/payment.rs:474` | `execute_terminal_operation` | schema | "chio.payment.acp-terminal-operation-request.v1" | `ACP_TERMINAL_OPERATION_RESPONSE_SCHEMA,chio.payment.acp-settlement-state-request.v1,chio.payment.acp-settlement-state-response.v1,chio.payment.acp-terminal-operation-request.v1,chio.payment.acp-terminal-operation-response.v1` | w3a-0 |
| `src/payment.rs:475` |  | schema | _SCHEMA: &str = | `ACP_TERMINAL_OPERATION_RESPONSE_SCHEMA,chio.payment.acp-settlement-state-request.v1,chio.payment.acp-settlement-state-response.v1,chio.payment.acp-terminal-operation-response.v1` | w3a-0 |
| `src/payment.rs:476` | `execute_terminal_operation` | schema | "chio.payment.acp-terminal-operation-response.v1" | `chio.payment.acp-settlement-state-request.v1,chio.payment.acp-settlement-state-response.v1,chio.payment.acp-terminal-operation-response.v1` | w3a-0 |
| `src/payment.rs:477` |  | schema | _SCHEMA: &str =,"chio.payment.acp-settlement-state-request.v1" | `chio.payment.acp-settlement-state-request.v1,chio.payment.acp-settlement-state-response.v1` | w3a-0 |
| `src/payment.rs:478` |  | schema | _SCHEMA: &str =,"chio.payment.acp-settlement-state-response.v1" | `chio.payment.acp-settlement-state-response.v1` | w3a-0 |
| `src/payment/x402.rs:645` | `authorize` | verify | verify |  | w3a-0 |
| `src/post_invocation.rs:164` | `from_canonical_config` | schema | "chio.post-invocation-hook-identity.v1" | `chio.post-invocation-hook-identity.v1` | w3a-0 |
| `src/post_invocation.rs:323` | `evaluate_durable_with_context_and_evidence` | schema | "chio.durable-post-invocation-step-result.v1" | `chio.durable-post-invocation-step-result.v1` | w3a-0 |
| `src/receipt_store.rs:1142` | `as_any_mut` | schema | "chio.admission.terminal-projection.v1" | `chio.admission.terminal-projection.v1` | w3a |
| `src/receipt_store.rs:1170` | `new` | verify | verify_integrity_embedded_key |  | w3a |
| `src/receipt_store.rs:1207` | `new` | verify | verify_integrity_embedded_key |  | w3a |
| `src/receipt_support/receipt_metadata.rs:248` | `verify_governed_runtime_attestation_record` | verify | verify_governed_runtime_attestation_record |  | w3a |
| `src/receipt_support/receipt_metadata.rs:253` | `verify_governed_runtime_attestation_record` | verify | verify_runtime_attestation_record |  | w3a |
| `src/receipt_support/receipt_metadata.rs:290` | `governed_runtime_assurance_receipt_metadata` | verify | verify_governed_runtime_attestation_record |  | w3a |
| `src/receipt_support/receipt_metadata.rs:711` | `receipt_attribution_metadata` | key-encoding | subject.to_hex |  | w3a |
| `src/receipt_support/receipt_metadata.rs:712` | `receipt_attribution_metadata` | key-encoding | issuer.to_hex |  | w3a |
| `src/receipt_support/signing.rs:38` | `allowed_signing_algorithms` | key-encoding | SigningAlgorithm::Ed25519 |  | w3a-0 |
| `src/receipt_support/signing.rs:43` | `allowed_signing_algorithms` | key-encoding | SigningAlgorithm::Ed25519 |  | w3a-0 |
| `src/receipt_support/signing.rs:113` | `sign_receipt_body_with_backend` | sign | sign_receipt_body_with_backend |  | w3a-0 |
| `src/receipt_support/signing.rs:118` | `sign_receipt_body_with_backend` | sign | sign_receipt |  | w3a-0 |
| `src/receipt_support/signing.rs:246` | `sign_receipt_body_hybrid_canonical` | sign | sign_receipt_body_hybrid_canonical |  | w3a-0 |
| `src/receipt_support/signing.rs:331` | `sign_receipt_body_hybrid_canonical` | sign | sign_shared_wrapped | `chio.receipt.v1` | w3a-0 |
| `src/receipt_support/signing.rs:445` | `kernel_signing_backend` | key-load | from_seed |  | w3a-0 |
| `src/recovery/ports.rs:61` | `verify_reservation` | verify | verify_reservation |  | w3a-0 |
| `src/recovery/ports.rs:71` | `verify_original_request` | verify | verify_original_request |  | w3a-0 |
| `src/recovery/ports.rs:120` | `verify_for` | verify | verify_for |  | w3a-0 |
| `src/recovery/records.rs:412` | `recovery_flow_key` | schema | "chio.recovery.support-issue-effect.v1" | `chio.recovery.support-issue-effect.v1` | w3a-0 |
| `src/request_matching.rs:194` | `check_subject_binding` | key-encoding | subject.to_hex |  | w3a-0 |
| `src/response_simulation_report.rs:155` | `verify_response_simulation_receipt` | verify | verify_response_simulation_receipt |  | w3a |
| `src/response_simulation_report.rs:163` | `verify_response_simulation_receipt` | verify | verify_integrity_embedded_key |  | w3a |
| `src/rng.rs:4` |  | key-gen | OsRng |  | w3a-0 |
| `src/rng.rs:13` | `fill_bytes` | key-gen | OsRng |  | w3a-0 |
| `src/runtime/invocation_context.rs:34` | `from_request` | key-encoding | subject.to_hex |  | w3a-0 |
| `src/stop.rs:23` |  | schema | _SCHEMA: &str =,"chio.stop-epoch.v1" | `chio.stop-epoch.v1` | w3a-0 |
| `src/stop.rs:169` | `verify_successor` | verify | verify_successor |  | w3a-0 |
| `src/stop.rs:250` | `verify_stop_chain` | verify | verify_successor |  | w3a-0 |
| `src/stop/config.rs:20` |  | schema | _SCHEMA: &str =,"chio.stop-operator-config.v1" | `chio.stop-operator-config-approval.v1,chio.stop-operator-config.v1` | w3a |
| `src/stop/config.rs:21` |  | schema | _SCHEMA: &str =,"chio.stop-operator-config-approval.v1" | `chio.stop-operator-config-approval.v1` | w3a |
| `src/stop/config.rs:163` | `sign` | sign | sign_wrapped | `chio.stop-operator-config-approval.v1` | w3a |
| `src/stop/config.rs:302` | `sign` | sign | sign_wrapped | `chio.stop-operator-config.v1` | w3a |
| `src/stop/config.rs:339` | `verify` | verify | verify_wrapped,verify_wrapped_bytes | `chio.stop-operator-config.v1` | w3a |
| `src/stop/config.rs:376` | `verify` | verify | verify_roster |  | w3a |
| `src/stop/config.rs:383` | `verify` | verify | verify_succession |  | w3a |
| `src/stop/config.rs:396` | `verify_roster` | verify | verify_roster |  | w3a |
| `src/stop/config.rs:445` | `verify_succession` | verify | verify_succession |  | w3a |
| `src/stop/config.rs:478` | `verify_succession` | verify | verify_wrapped,verify_wrapped_bytes | `chio.stop-operator-config-approval.v1` | w3a |
| `src/stop/config.rs:512` | `require_strong` | key-encoding | ed25519,SigningAlgorithm::Ed25519,is_weak_ed25519 |  | w3a |
| `src/supplemental_quota.rs:18` |  | schema | "chio.broker-capability-execution.v1" | `chio.broker-capability-execution.v1` | w3a-0 |
| `src/supplemental_quota.rs:28` |  | schema | "chio.supplemental-quota-request-binding.v1" | `chio.admission-revocation-set.v1,chio.supplemental-quota-request-binding.v1` | w3a-0 |
| `src/supplemental_quota.rs:29` |  | schema | "chio.admission-revocation-set.v1" | `chio.admission-revocation-set.v1` | w3a-0 |
| `src/supplemental_quota.rs:645` | `verify_supplemental_quota` | verify | verify |  | w3a-0 |
| `src/threshold_approval/collector_validation.rs:121` | `validate_restored` | verify | verify_integrity_embedded_key |  | w3a |
| `src/threshold_approval/collector_validation.rs:230` | `validate_token_binding` | verify | verify_integrity_embedded_key |  | w3a |
| `src/threshold_approval/verification.rs:134` | `verify_threshold_approval_set` | verify | verify_threshold_approval_set |  | w3a |
| `src/threshold_approval/verification.rs:148` | `verify_threshold_approval_set` | verify | verify_threshold_approval_set_with_requirement |  | w3a |
| `src/threshold_approval/verification.rs:153` | `verify_threshold_approval_set_with_requirement` | verify | verify_threshold_approval_set_with_requirement |  | w3a |
| `src/threshold_approval/verification.rs:175` | `verify_threshold_approval_set_with_requirement` | verify | verify_threshold_approval_proposal |  | w3a |
| `src/threshold_approval/verification.rs:181` | `verify_threshold_approval_set_with_requirement` | key-encoding | _key.to_hex |  | w3a |
| `src/threshold_approval/verification.rs:210` | `verify_threshold_approval_set_with_requirement` | verify | verify_integrity_embedded_key |  | w3a |
| `src/threshold_approval/verification.rs:247` | `verify_threshold_approval_proposal` | verify | verify_threshold_approval_proposal |  | w3a |
| `src/threshold_approval/verification.rs:270` | `verify_threshold_approval_proposal` | verify | verify_integrity_embedded_key |  | w3a |
| `src/tool_outcome.rs:23` |  | schema | _SCHEMA: &str =,"chio.raw-invocation-outcome.v1" | `chio.raw-invocation-outcome.v1` | w3a-0 |
| `src/tool_outcome.rs:31` |  | schema | _SCHEMA: &str =,"chio.tool-outcome.v1" | `chio.post-return-evaluation.v1,chio.post-return-exact-inputs.v1,chio.tool-outcome.v1` | w3a-0 |
| `src/tool_outcome.rs:32` |  | schema | _SCHEMA: &str =,"chio.post-return-evaluation.v1" | `chio.post-return-evaluation.v1,chio.post-return-exact-inputs.v1` | w3a-0 |
| `src/tool_outcome.rs:33` |  | schema | _SCHEMA: &str =,"chio.post-return-exact-inputs.v1" | `chio.post-return-exact-inputs.v1` | w3a-0 |
| `src/tool_outcome.rs:76` |  | schema | _SCHEMA: &str =,"chio.monetary-release-evidence.v1" | `chio.monetary-release-evidence.v1` | w3a-0 |
| `src/tool_outcome.rs:945` | `outcome_lifecycle_digest` | schema | "chio.tool-outcome.lifecycle.v1" | `chio.tool-outcome.lifecycle.v1` | w3a-0 |
| `src/tool_outcome.rs:1032` | `record_tool_returned` | verify | verify |  | w3a-0 |
| `src/tool_outcome.rs:1049` | `record_tool_returned` | schema | "chio.tool-outcome.identity.v1" | `chio.tool-outcome.identity.v1` | w3a-0 |
| `src/tool_outcome.rs:1209` | `validate` | schema | "chio.tool-outcome.identity.v1" | `chio.tool-outcome.identity.v1` | w3a-0 |
| `src/tool_outcome.rs:1716` | `validate_terminal_store_pair` | verify | verify |  | w3a-0 |
| `src/tool_outcome/caller_delivery.rs:23` | `validate_caller_delivery_evidence` | verify | verify |  | w3a-0 |
| `src/tool_outcome/original_security_dispatch.rs:6` |  | schema | "chio.original-security-dispatch-binding.v1" | `chio.original-security-dispatch-binding.v1` | w3a-0 |
| `src/tool_outcome/post_return.rs:578` | `evaluation_lifecycle_digest` | schema | "chio.post-return-evaluation.lifecycle.v1" | `chio.post-return-evaluation.lifecycle.v1` | w3a-0 |
| `src/tool_outcome/post_return.rs:681` | `prepare` | schema | "chio.post-return-plan.v1" | `chio.post-return-plan.v1` | w3a-0 |
| `src/tool_outcome/post_return.rs:691` | `prepare` | schema | "chio.post-return-evaluation.identity.v1" | `chio.post-return-evaluation.identity.v1` | w3a-0 |
| `src/tool_outcome/post_return.rs:778` | `step_result_root` | schema | "chio.post-return-step-results.v1" | `chio.post-return-step-results.v1` | w3a-0 |
| `src/tool_outcome/post_return.rs:854` | `validate` | schema | "chio.post-return-plan.v1" | `chio.post-return-plan.v1` | w3a-0 |
| `src/tool_outcome/post_return.rs:869` | `validate` | schema | "chio.post-return-evaluation.identity.v1" | `chio.post-return-evaluation.identity.v1` | w3a-0 |
| `src/tool_outcome/receipt_signing.rs:31` | `validate` | key-encoding | SigningAlgorithm::Ed25519 |  | w3a |
| `src/tool_outcome/receipt_signing.rs:70` | `supports_compacted_value_replay` | key-encoding | SigningAlgorithm::Ed25519 |  | w3a |
| `src/tool_outcome/receipt_signing.rs:97` | `supports_compacted_value_receipt` | verify | verify_signature,verify_signature_with_floor |  | w3a |
| `src/tool_outcome/release.rs:195` | `from_qualified_operation` | schema | "chio.qualified-predispatch-participant-query.v1" | `chio.qualified-predispatch-participant-query.v1` | w3a-0 |
| `src/tool_outcome/release.rs:308` | `from_verified_source` | schema | "chio.participant-no-effect-evidence.v1" | `chio.participant-no-effect-evidence.v1` | w3a-0 |
| `src/tool_outcome/release.rs:357` | `validate_for` | schema | "chio.participant-no-effect-evidence.v1" | `chio.participant-no-effect-evidence.v1` | w3a-0 |
| `src/tool_outcome/release.rs:1299` | `verify_economic_cancellation_binding` | verify | verify_economic_cancellation_binding |  | w3a-0 |
| `src/tool_outcome/release/persistence.rs:280` | `new` | schema | "chio.monetary-release-evidence.identity.v1" | `chio.monetary-release-evidence.identity.v1` | w3a-0 |
| `src/tool_outcome/release/persistence.rs:410` | `validate` | schema | "chio.monetary-release-evidence.identity.v1" | `chio.monetary-release-evidence.identity.v1` | w3a-0 |
| `src/tool_outcome/release/terminal.rs:191` | `sign_channel_terminal_outcome_commitment_for_test` | sign | sign_channel_terminal_outcome_commitment_for_test |  | w3a-0 |
| `src/tool_outcome/release/terminal.rs:199` | `sign_channel_terminal_outcome_commitment_for_test` | sign | sign_channel_terminal_outcome_commitment |  | w3a-0 |
| `src/tool_outcome/release/terminal.rs:209` | `sign_channel_terminal_outcome_commitment` | sign | sign_channel_terminal_outcome_commitment |  | w3a-0 |
| `src/tool_outcome/release/terminal.rs:255` | `sign_channel_terminal_outcome_commitment` | sign | sign |  | w3a-0 |
| `src/tool_outcome/release/terminal.rs:261` | `sign_channel_terminal_outcome_commitment` | verify | verify_channel_terminal_outcome_commitment |  | w3a-0 |
| `src/tool_outcome/release/terminal.rs:272` | `verify_terminal_outcome` | verify | verify_terminal_outcome |  | w3a-0 |
| `src/tool_outcome/security_release.rs:34` |  | schema | "chio.security-release-checkpoint.v1" | `chio.security-release-checkpoint.v1` | w3a-0 |
| `src/tool_outcome/test_support.rs:38` | `returned_value` | key-load | Keypair,from_seed,Keypair::from_ |  | w3a-0 |
| `src/tool_outcome/test_support.rs:39` | `returned_value` | sign | sign |  | w3a-0 |
| `src/tool_outcome/test_support.rs:56` | `returned_value` | key-encoding | public_key().to_hex |  | w3a-0 |
| `src/tool_outcome/test_support.rs:86` | `returned_value` | key-load | Keypair,from_seed,Keypair::from_ |  | w3a-0 |

### 2.4 Lines naming `cosign` in production code

All are federation bilateral cosign (`apply_federation_cosign` and its callers), not Sigstore.

| file | lines | count | functions | owner |
|---|---|---|---|---|
| `src/kernel/admission_coordinator/federation_context.rs` | 77-77 | 1 | `freeze_federation_return_context` | w3a |
| `src/kernel/admission_coordinator/refusal.rs` | 362-362 | 1 | `deliver_durable_refusal` | w3a-0 |
| `src/kernel/admission_coordinator/terminal.rs` | 619-1793 | 2 | `completed_durable_tool_response`, `finalize_durable_tool_return_with_security_release` | w3a-0 |
| `src/kernel/construction.rs` | 414-1618 | 9 | `new_with_clock`, `set_federation_cosigner`, `apply_federation_cosign` | w3a |
| `src/kernel/effect_obligation.rs` | 740-740 | 1 | `deliver` | w3a |
| `src/kernel/responses/receipt_persistence.rs` | 288-325 | 5 | `record_chio_receipt_with_federation`, `apply_federation_cosign_for_admitted_request`, `apply_federation_cosign_for_admitted_request_with_snapshot` | w3a |
| `src/kernel/verified_treaty.rs` | 225-225 | 1 | `validate_cosign_participants` | w3a |

### 2.5 Test, fuzz and bench sites (counted per file)

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `benches/fixtures/dispatch_request_fixture.rs` | test | 5 | 6 | 0 | 3 | 4 | 0 |  |
| `benches/paper_security_components.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `benches/receipt_verify.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/admission_operation/authority_profile/tests.rs` | test | 0 | 0 | 0 | 1 | 0 | 2 | `chio.admission-authority-profile.v2`, `chio.admission-authority-profile.v3` |
| `src/admission_operation/dpop_claim/tests.rs` | test | 1 | 1 | 0 | 1 | 0 | 0 |  |
| `src/admission_operation/execution_nonce/coordinator_identity_tests.rs` | test | 1 | 1 | 3 | 0 | 0 | 0 |  |
| `src/admission_operation/execution_nonce/profile.rs` | test (inline mod) | 2 | 8 | 0 | 2 | 1 | 1 | `chio.operation_execution_nonce.v1`, `chio.operation_execution_nonce.v2` |
| `src/admission_operation/projection/channel_terminal_tests.rs` | test | 15 | 22 | 14 | 0 | 0 | 5 | `chio.signed-admission-terminal-projection.v1` |
| `src/admission_operation/projection/channel_terminal_tests/authority.rs` | test | 0 | 1 | 3 | 0 | 0 | 0 |  |
| `src/admission_operation/projection/channel_terminal_tests/checkpoint_rebase.rs` | test | 1 | 4 | 2 | 0 | 0 | 0 |  |
| `src/admission_operation/projection/factor_assignment_tests.rs` | test | 0 | 6 | 4 | 0 | 0 | 0 |  |
| `src/admission_operation/remote_projection.rs` | test (cfg(test) fn) | 1 | 0 | 0 | 0 | 0 | 0 |  |
| `src/admission_operation/remote_projection.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `src/admission_operation/retained_request/tests.rs` | test | 1 | 0 | 0 | 2 | 1 | 1 | `chio.tool-admission-request.v1` |
| `src/admission_operation_tests.rs` | test | 1 | 1 | 0 | 0 | 0 | 1 | `chio.admission-operation.v9` |
| `src/admission_operation_tests/attachment_capacity.rs` | test | 1 | 0 | 1 | 0 | 0 | 0 | `chio.threshold-approval-proposal.v1` |
| `src/admission_operation_tests/receipt_qualification.rs` | test | 1 | 2 | 0 | 3 | 0 | 0 |  |
| `src/admission_operation_tests/terminal_projection.rs` | test | 8 | 24 | 0 | 20 | 0 | 3 | `chio.signed-admission-terminal-projection.v1` |
| `src/approval.rs` | test (inline mod) | 1 | 6 | 0 | 18 | 1 | 0 |  |
| `src/authority.rs` | test (inline mod) | 6 | 1 | 0 | 29 | 1 | 0 |  |
| `src/authority/aggregate.rs` | test (inline mod) | 1 | 2 | 0 | 7 | 0 | 0 | `chio.capability.v1` |
| `src/authority/expiry_tests.rs` | test | 2 | 0 | 0 | 5 | 0 | 0 |  |
| `src/authority/replication/clock_policy_tests.rs` | test | 2 | 7 | 4 | 0 | 1 | 0 |  |
| `src/caller_delivery/tests.rs` | test | 10 | 8 | 2 | 0 | 0 | 0 | `chio.caller-delivery-report.v1`, `chio.caller-dispatch-authorization.v1` |
| `src/compliance_certificate/tests.rs` | test | 0 | 3 | 3 | 0 | 0 | 0 |  |
| `src/custody.rs` | test (inline mod) | 0 | 5 | 2 | 0 | 0 | 0 |  |
| `src/dispatch_status_tests.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.test-provider-status.v1` |
| `src/dpop.rs` | test (inline mod) | 2 | 1 | 0 | 1 | 0 | 0 | `chio.dpop_proof.v1` |
| `src/dpop/accounting_tests.rs` | test | 2 | 1 | 0 | 1 | 0 | 0 | `chio.dpop_proof.v1` |
| `src/dpop/authority/tests.rs` | test | 9 | 2 | 4 | 5 | 0 | 3 | `chio.dpop_proof.v1`, `chio.dpop_proof.v2` |
| `src/execution_nonce.rs` | test (inline mod) | 1 | 12 | 2 | 8 | 0 | 0 |  |
| `src/finding_pool_tests.rs` | test | 0 | 1 | 12 | 0 | 6 | 0 |  |
| `src/kernel/active_response_admission/wrapper_refusal_tests.rs` | test | 1 | 2 | 1 | 0 | 0 | 0 |  |
| `src/kernel/active_response_artifact/wrapper_refusal_tests.rs` | test | 1 | 2 | 2 | 0 | 0 | 0 |  |
| `src/kernel/active_response_executor.rs` | test (inline mod) | 0 | 0 | 2 | 0 | 2 | 0 |  |
| `src/kernel/active_response_executor/dispatch_identity.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 2 | `chio.active-response-dispatch.v1` |
| `src/kernel/active_response_proof/cross_binding_tests.rs` | test | 8 | 7 | 4 | 0 | 0 | 3 |  |
| `src/kernel/admission_cleanup.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 2 | `chio.admission-cleanup.active-response-approval.v1`, `chio.admission-cleanup.approval.v1` |
| `src/kernel/admission_coordinator/return_context/caller/tests.rs` | test | 0 | 0 | 0 | 2 | 0 | 1 | `chio.kernel-caller-return-context.v1` |
| `src/kernel/admission_coordinator/return_context/caller/tests/fixture.rs` | test | 0 | 0 | 0 | 2 | 1 | 0 |  |
| `src/kernel/admission_coordinator/terminal/resolved_snapshot_wire_tests.rs` | test | 0 | 0 | 0 | 0 | 0 | 2 | `chio.kernel-terminal-snapshot.v1` |
| `src/kernel/admission_coordinator/terminal_tests.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.delivery-mismatch.redacted.v1` |
| `src/kernel/admission_terminal_receipt/pending_outbox_cursor_tests.rs` | test | 0 | 0 | 0 | 1 | 0 | 0 |  |
| `src/kernel/delegation.rs` | test (inline mod) | 2 | 0 | 0 | 3 | 0 | 0 |  |
| `src/kernel/effect_obligation/preparation/tests.rs` | test | 9 | 0 | 0 | 1 | 0 | 0 |  |
| `src/kernel/evaluation/replayed_cancellation_tests.rs` | test | 1 | 0 | 0 | 0 | 0 | 0 |  |
| `src/kernel/governed_validation.rs` | test (cfg(test) fn) | 0 | 0 | 0 | 0 | 1 | 0 |  |
| `src/kernel/governed_validation/verified_outcome.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 1 | `chio.outcome.request.v9` |
| `src/kernel/purchase_gate.rs` | test (inline mod) | 0 | 3 | 2 | 0 | 2 | 0 |  |
| `src/kernel/recovery_gate.rs` | test (inline mod) | 1 | 10 | 2 | 0 | 3 | 0 |  |
| `src/kernel/settlement_observer.rs` | test (inline mod) | 32 | 0 | 1 | 1 | 0 | 0 | `chio.channel.receipt-metadata.v1` |
| `src/kernel/signing_authority/forwarding_tests.rs` | test | 15 | 2 | 2 | 0 | 1 | 0 |  |
| `src/kernel/tests/approval_deadlines.rs` | test | 1 | 1 | 0 | 1 | 0 | 0 |  |
| `src/kernel/tests/approval_flow.rs` | test | 7 | 5 | 1 | 22 | 1 | 1 | `chio.threshold-approval-proposal.v1`, `chio.tool-approval-context.v1` |
| `src/kernel/tests/approval_reservation_cleanup.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/automatic_active_response_fence.rs` | test | 0 | 0 | 0 | 1 | 0 | 1 |  |
| `src/kernel/tests/boot_receipts.rs` | test | 12 | 17 | 2 | 0 | 0 | 0 |  |
| `src/kernel/tests/budget.rs` | test | 0 | 0 | 0 | 15 | 28 | 0 |  |
| `src/kernel/tests/budget/non_durable_financial_dispatch.rs` | test | 0 | 3 | 0 | 2 | 1 | 0 |  |
| `src/kernel/tests/budget_cross_currency.rs` | test | 0 | 0 | 0 | 2 | 2 | 0 |  |
| `src/kernel/tests/budget_governed_assurance.rs` | test | 2 | 1 | 0 | 19 | 17 | 3 | `chio.payment.acp-authorize-request.v1`, `chio.payment.acp-terminal-operation-request.v1`, `chio.runtime-attestation.enterprise-verifier.json.v1`, `chio.threshold-approval-proposal.v1` |
| `src/kernel/tests/budget_governed_call_chain.rs` | test | 0 | 0 | 0 | 8 | 35 | 0 |  |
| `src/kernel/tests/budget_governed_call_chain/continuation_tokens.rs` | test | 2 | 0 | 0 | 0 | 7 | 0 |  |
| `src/kernel/tests/capability_liveness.rs` | test | 5 | 12 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/capability_validation.rs` | test | 13 | 15 | 0 | 13 | 7 | 0 |  |
| `src/kernel/tests/chio_runtime.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/chio_runtime/admission_gates.rs` | test | 0 | 1 | 0 | 2 | 4 | 0 |  |
| `src/kernel/tests/chio_runtime/child_receipts.rs` | test | 0 | 0 | 0 | 0 | 12 | 0 |  |
| `src/kernel/tests/chio_runtime/post_dispatch_retention.rs` | test | 0 | 3 | 0 | 0 | 4 | 0 |  |
| `src/kernel/tests/chio_runtime/pre_dispatch_cleanup.rs` | test | 2 | 2 | 0 | 4 | 4 | 0 |  |
| `src/kernel/tests/chio_runtime_url_elicitation.rs` | test | 0 | 0 | 0 | 0 | 2 | 0 |  |
| `src/kernel/tests/constraint_variants.rs` | test | 1 | 0 | 0 | 0 | 1 | 0 |  |
| `src/kernel/tests/continuation_session_anchor.rs` | test | 3 | 0 | 0 | 1 | 4 | 1 | `chio.receipt-session-anchor.v2` |
| `src/kernel/tests/dispatch_credentials.rs` | test | 0 | 5 | 0 | 0 | 4 | 0 |  |
| `src/kernel/tests/dpop_required_authority.rs` | test | 1 | 2 | 0 | 0 | 0 | 0 | `chio.dpop_proof.v1` |
| `src/kernel/tests/drop_guard_proptest.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/admitted_metadata.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/authority_profile.rs` | test | 0 | 0 | 0 | 0 | 0 | 5 | `chio.admission-authority-profile.v1`, `chio.retained-tool-admission-request.v2`, `chio.retained-tool-admission-request.v3`, `chio.retained-tool-admission-request.v4`, `chio.tool-admission-request.v1` |
| `src/kernel/tests/durable_admission/cleanup_fault_ownership.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/clock_ownership.rs` | test | 0 | 1 | 0 | 2 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/cumulative_budget.rs` | test | 9 | 1 | 0 | 5 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/delivery_revalidation.rs` | test | 1 | 3 | 1 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/dispatch_commit_failure.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/dispatch_commit_failure/mustprepay.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/dpop_acquisition.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/dpop_acquisition/fixture.rs` | test | 1 | 0 | 0 | 0 | 0 | 0 | `chio.dpop_proof.v1` |
| `src/kernel/tests/durable_admission/federation_context.rs` | test | 0 | 1 | 0 | 2 | 0 | 3 | `chio.frozen-federation-admission.v1`, `chio.raw-invocation-outcome-with-federation-context.v1`, `chio.raw-invocation-outcome-with-request.v1` |
| `src/kernel/tests/durable_admission/federation_context/evidence.rs` | test | 0 | 0 | 0 | 2 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/federation_context/recovery_isolation.rs` | test | 0 | 2 | 0 | 3 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/federation_context/refusal.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/governed_acquisition.rs` | test | 0 | 3 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/identity_disposition.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/native_dispatch_ledger/wire_contract.rs` | test | 0 | 0 | 0 | 0 | 0 | 3 | `chio.native-dispatch-preparation-ledger.v1`, `chio.native-dispatch-preparation-ledger.v2` |
| `src/kernel/tests/durable_admission/native_egress/capture_once.rs` | test | 0 | 2 | 0 | 0 | 0 | 1 | `chio.native-flow-dispatch-policy.v1` |
| `src/kernel/tests/durable_admission/native_egress/capture_once/direct.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/native_egress/capture_once/retained.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/nonce_signing_identity.rs` | test | 0 | 0 | 1 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/operation_store.rs` | test | 0 | 0 | 2 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/output_finalization.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/payment_recovery.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/payment_recovery/continuation_controls.rs` | test | 0 | 0 | 0 | 1 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/payment_recovery/fx_clock.rs` | test | 0 | 0 | 0 | 1 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/payment_recovery/publication.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 | `chio.dpop_proof.v1` |
| `src/kernel/tests/durable_admission/payment_recovery/publication_support.rs` | test | 0 | 5 | 0 | 0 | 1 | 0 |  |
| `src/kernel/tests/durable_admission/payment_recovery/session_cancellation.rs` | test | 0 | 1 | 0 | 0 | 2 | 0 |  |
| `src/kernel/tests/durable_admission/payment_recovery/terminal_native_cause.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/recovery.rs` | test | 0 | 0 | 0 | 1 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/recovery/returned_output_guard.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/recovery_actor.rs` | test | 8 | 2 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/return_context.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/return_signing.rs` | test | 0 | 2 | 0 | 1 | 0 | 1 | `chio.raw-invocation-outcome-with-request.v1` |
| `src/kernel/tests/durable_admission/return_signing/callbacks.rs` | test | 6 | 1 | 0 | 1 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/return_signing/recovery_classification.rs` | test | 2 | 0 | 0 | 3 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/return_signing/replay.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/review_boundaries.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/review_boundaries/publication_cleanup_progress.rs` | test | 0 | 0 | 0 | 3 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/review_regressions.rs` | test | 1 | 2 | 5 | 0 | 2 | 0 | `chio.capability.v1` |
| `src/kernel/tests/durable_admission/security_binding.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/security_binding/native_authority.rs` | test | 0 | 0 | 0 | 0 | 0 | 3 | `chio.retained-tool-admission-request.v1` |
| `src/kernel/tests/durable_admission/security_binding/native_authority/codec.rs` | test | 0 | 0 | 0 | 0 | 0 | 7 | `chio.admission-security-binding.v1`, `chio.retained-tool-admission-request.v1`, `chio.retained-tool-admission-request.v2`, `chio.tool-admission-request.v1` |
| `src/kernel/tests/durable_admission/security_binding/retention.rs` | test | 0 | 0 | 0 | 0 | 0 | 4 | `chio.retained-tool-admission-request.v1`, `chio.retained-tool-admission-request.v4`, `chio.tool-admission-request.v1` |
| `src/kernel/tests/durable_admission/signer_pins.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/stop_output.rs` | test | 1 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/terminal_refusal.rs` | test | 0 | 3 | 0 | 1 | 0 | 0 |  |
| `src/kernel/tests/durable_admission/unknown_incident_assertions.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/emergency.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/emergency/clock.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/evidence_recovery.rs` | test | 5 | 3 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/execution_nonce.rs` | test | 0 | 0 | 0 | 1 | 3 | 0 |  |
| `src/kernel/tests/execution_nonce/receipt_and_reaper.rs` | test | 0 | 0 | 0 | 6 | 2 | 0 |  |
| `src/kernel/tests/execution_nonce/reservations.rs` | test | 0 | 0 | 0 | 10 | 5 | 1 | `chio.mediated_spend.v1` |
| `src/kernel/tests/execution_nonce/signing_authority.rs` | test | 2 | 4 | 0 | 1 | 1 | 0 |  |
| `src/kernel/tests/execution_nonce/verification.rs` | test | 0 | 7 | 0 | 5 | 4 | 0 |  |
| `src/kernel/tests/execution_nonce_support.rs` | test | 0 | 0 | 0 | 0 | 1 | 0 |  |
| `src/kernel/tests/execution_nonce_transient_settle.rs` | test | 0 | 0 | 0 | 1 | 0 | 0 |  |
| `src/kernel/tests/federation_cosign.rs` | test | 1 | 2 | 0 | 9 | 0 | 0 |  |
| `src/kernel/tests/financial_accounting.rs` | test | 0 | 2 | 0 | 2 | 0 | 0 |  |
| `src/kernel/tests/fixtures/receipt_store.rs` | test | 0 | 0 | 0 | 0 | 2 | 0 |  |
| `src/kernel/tests/formal_closure.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/guard_pipeline.rs` | test | 0 | 0 | 0 | 4 | 2 | 0 |  |
| `src/kernel/tests/immediate_dispatch_revalidation.rs` | test | 0 | 1 | 0 | 0 | 10 | 0 |  |
| `src/kernel/tests/inbound_authority.rs` | test | 0 | 0 | 0 | 2 | 3 | 0 |  |
| `src/kernel/tests/invocation_context.rs` | test | 0 | 0 | 0 | 0 | 4 | 0 |  |
| `src/kernel/tests/invocation_dispatch.rs` | test | 0 | 0 | 0 | 0 | 2 | 0 |  |
| `src/kernel/tests/memory_provenance.rs` | test | 1 | 6 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/multi_tenant_receipt.rs` | test | 0 | 3 | 0 | 0 | 6 | 0 |  |
| `src/kernel/tests/nested_url_side_effects.rs` | test | 0 | 2 | 0 | 0 | 10 | 0 |  |
| `src/kernel/tests/obligation_capacity.rs` | test | 0 | 0 | 0 | 0 | 1 | 0 |  |
| `src/kernel/tests/payment_ambiguity.rs` | test | 0 | 7 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/payment_outcomes.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/plan_evaluation.rs` | test | 0 | 0 | 0 | 0 | 6 | 0 |  |
| `src/kernel/tests/post_effect_receipts.rs` | test | 0 | 1 | 0 | 0 | 4 | 0 |  |
| `src/kernel/tests/post_payment_revalidation.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/prepared_dispatch_credentials.rs` | test | 1 | 0 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/prepay_custody.rs` | test | 0 | 5 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/protocol_refusal.rs` | test | 0 | 2 | 0 | 0 | 0 | 1 | `chio.session.protocol-refusal.v1` |
| `src/kernel/tests/receipt_identity.rs` | test | 1 | 3 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/receipt_scope_isolation.rs` | test | 0 | 3 | 0 | 0 | 6 | 0 |  |
| `src/kernel/tests/receipts.rs` | test | 1 | 4 | 0 | 6 | 13 | 0 |  |
| `src/kernel/tests/reserved_session_metadata.rs` | test | 0 | 0 | 0 | 0 | 1 | 0 |  |
| `src/kernel/tests/security_dispatch/clock.rs` | test | 1 | 3 | 0 | 3 | 0 | 0 |  |
| `src/kernel/tests/security_dispatch/credentials.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/session.rs` | test | 0 | 4 | 0 | 0 | 56 | 0 |  |
| `src/kernel/tests/session_nonce_binding.rs` | test | 0 | 0 | 0 | 0 | 2 | 0 |  |
| `src/kernel/tests/session_reports.rs` | test | 1 | 2 | 1 | 0 | 2 | 0 |  |
| `src/kernel/tests/session_sampling_elicitation.rs` | test | 0 | 0 | 0 | 0 | 4 | 0 |  |
| `src/kernel/tests/session_security_context.rs` | test | 0 | 0 | 0 | 0 | 2 | 0 |  |
| `src/kernel/tests/settlement_routing.rs` | test | 1 | 0 | 0 | 5 | 0 | 0 |  |
| `src/kernel/tests/settlement_routing_tests/drain_tests.rs` | test | 1 | 0 | 5 | 0 | 0 | 0 |  |
| `src/kernel/tests/sim_payment.rs` | test | 0 | 0 | 0 | 22 | 6 | 0 |  |
| `src/kernel/tests/support.rs` | test | 6 | 0 | 0 | 1 | 1 | 0 |  |
| `src/kernel/tests/support_delegation_plain.rs` | test | 1 | 0 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/support_monetary.rs` | test | 5 | 0 | 0 | 1 | 2 | 10 | `chio.call_chain_continuation.v1`, `chio.payment.acp-authorize-response.v1`, `chio.payment.acp-terminal-operation-response.v1`, `chio.runtime-attestation.aws-nitro-attestation.v1`, `chio.runtime-attestation.azure-maa.jwt.v1`, `chio.runtime-attestation.enterprise-verifier.json.v1`, `chio.runtime-attestation.google-confidential-vm.jwt.v1` |
| `src/kernel/tests/support_monetary_drop_durability.rs` | test | 0 | 0 | 0 | 2 | 5 | 0 |  |
| `src/kernel/tests/support_monetary_durability.rs` | test | 0 | 1 | 0 | 14 | 1 | 0 |  |
| `src/kernel/tests/swarm_required.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/threshold_crypto_floor.rs` | test | 3 | 17 | 3 | 0 | 3 | 0 | `chio.threshold-approval-proposal.v1` |
| `src/kernel/tests/threshold_issuance.rs` | test | 6 | 4 | 4 | 0 | 1 | 0 |  |
| `src/kernel/tests/threshold_issuance/reports.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/threshold_issuance/scope_binding.rs` | test | 0 | 0 | 0 | 0 | 0 | 2 | `chio.session-threshold-approval.v1`, `chio.tool-approval-context.v1` |
| `src/kernel/tests/threshold_issuance/session_boundary/pre_dispatch_cancellation.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/kernel/tests/threshold_issuance/session_continuation.rs` | test | 1 | 1 | 0 | 0 | 0 | 0 |  |
| `src/provider_verdict.rs` | test (inline mod) | 3 | 0 | 1 | 3 | 1 | 0 |  |
| `src/receipt_store/tests.rs` | test | 1 | 0 | 0 | 2 | 0 | 0 |  |
| `src/receipt_support/signing.rs` | test (inline mod) | 2 | 1 | 2 | 0 | 0 | 0 | `chio.receipt.v1` |
| `src/receipt_support/tests.rs` | test | 3 | 1 | 0 | 4 | 0 | 7 | `chio.delivery-contract.v1`, `chio.runtime-attestation.aws-nitro-attestation.v1`, `chio.runtime-attestation.azure-maa.jwt.v1`, `chio.runtime-attestation.v1` |
| `src/recovery/request_review_tests.rs` | test | 2 | 0 | 1 | 0 | 0 | 0 | `chio.dpop_proof.v1` |
| `src/request_matching.rs` | test (inline mod) | 2 | 0 | 0 | 2 | 0 | 0 |  |
| `src/runtime/attempt_identity_tests.rs` | test | 5 | 0 | 0 | 1 | 2 | 0 | `chio.dpop_proof.v1`, `chio.threshold-approval-proposal.v1` |
| `src/runtime/blocking_connection/cancellation_tests.rs` | test | 1 | 1 | 0 | 3 | 1 | 0 |  |
| `src/settlement_drain_trust.rs` | test (inline mod) | 0 | 0 | 5 | 0 | 0 | 0 |  |
| `src/settlement_routing.rs` | test (inline mod) | 0 | 0 | 2 | 1 | 0 | 1 | `chio.settle.outcome.v99` |
| `src/stop/config/tests.rs` | test | 9 | 10 | 3 | 0 | 2 | 2 | `chio.stop-operator-config-approval.v0`, `chio.stop-operator-config.v0` |
| `src/stop/tests.rs` | test | 0 | 6 | 0 | 0 | 0 | 1 | `chio.stop-epoch.v0` |
| `src/supplemental_quota_tests.rs` | test | 0 | 0 | 2 | 0 | 1 | 5 | `chio.broker-capability-execution.v1`, `chio.unknown.v1` |
| `src/threshold_approval.rs` | test (inline mod) | 3 | 0 | 0 | 5 | 0 | 0 | `chio.threshold-approval-proposal.v1` |
| `src/tool_outcome/release/tests.rs` | test | 0 | 12 | 4 | 0 | 0 | 3 | `chio.economy.effect-slot.v1`, `chio.monetary-release-evidence.identity.v1`, `chio.monetary-release-evidence.v9`, `chio.release-provider-status.v1` |
| `src/tool_outcome/security_release/context/tests.rs` | test | 1 | 0 | 1 | 0 | 1 | 0 |  |
| `src/tool_outcome_tests.rs` | test | 6 | 1 | 3 | 3 | 4 | 1 | `chio.dpop_proof.v1`, `chio.raw-invocation-outcome.v0` |
| `src/tool_outcome_tests/caller_delivery.rs` | test | 2 | 0 | 2 | 0 | 0 | 0 | `chio.caller-delivery-report.v1`, `chio.caller-dispatch-authorization.v1` |
| `src/tool_outcome_tests/original_security_dispatch.rs` | test | 1 | 1 | 1 | 0 | 1 | 0 |  |
| `src/tool_outcome_tests/original_security_dispatch/wire_shape.rs` | test | 0 | 0 | 0 | 0 | 0 | 3 | `chio.original-security-dispatch-binding.v0`, `chio.original-security-dispatch-binding.v1`, `chio.raw-invocation-outcome.v1` |
| `src/tool_outcome_tests/required_envelope.rs` | test | 0 | 0 | 0 | 0 | 0 | 8 | `chio.raw-invocation-outcome-with-caller-delivery.v1`, `chio.raw-invocation-outcome-with-federation-context.v1`, `chio.raw-invocation-outcome-with-original-security-dispatch.v1`, `chio.raw-invocation-outcome-with-request.v1`, `chio.raw-invocation-outcome-with-security-context.v1`, `chio.raw-invocation-outcome-with-security-release.v1`, `chio.raw-invocation-outcome-with-signing-identity.v1`, `chio.raw-invocation-outcome.v1` |
| `src/transport.rs` | test (inline mod) | 2 | 1 | 0 | 2 | 0 | 0 |  |
| `src/wrapper_refusals.rs` | test (cfg(test) module, lib.rs:174) | 3 | 0 | 0 | 0 | 0 | 1 | `chio.declassification-grant.v1` |
| `tests/adversarial_inputs.rs` | test | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/canonical_bytes_hybrid.rs` | test | 9 | 2 | 10 | 1 | 1 | 0 | `chio.receipt.v1` |
| `tests/compliance_certificate_hybrid.rs` | test | 0 | 6 | 1 | 2 | 2 | 0 |  |
| `tests/comptroller_surface_schema.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.comptroller.surface-report.v9` |
| `tests/delegation_freeze_public.rs` | test | 0 | 0 | 0 | 0 | 13 | 0 |  |
| `tests/delegation_freeze_public/support.rs` | test | 5 | 1 | 1 | 3 | 3 | 0 |  |
| `tests/dpop.rs` | test | 7 | 6 | 0 | 8 | 0 | 0 |  |
| `tests/dst/support.rs` | test | 0 | 0 | 2 | 2 | 1 | 0 |  |
| `tests/dst/support/durability_scenarios.rs` | test | 0 | 0 | 0 | 2 | 2 | 0 |  |
| `tests/dst_drop_injection.rs` | test | 0 | 0 | 2 | 0 | 0 | 2 | `chio.dst.regressions.v1`, `chio.dst.seeds.v1` |
| `tests/durable_admission_sqlite.rs` | test | 0 | 0 | 0 | 24 | 4 | 0 |  |
| `tests/durable_admission_sqlite/aggregate_budget.rs` | test | 1 | 2 | 1 | 2 | 0 | 0 |  |
| `tests/durable_admission_sqlite/dpop_replay.rs` | test | 1 | 1 | 0 | 2 | 1 | 0 | `chio.dpop_proof.v1` |
| `tests/durable_admission_sqlite/dpop_replay/inbound.rs` | test | 0 | 1 | 0 | 0 | 2 | 0 |  |
| `tests/durable_admission_sqlite/federation_context.rs` | test | 1 | 1 | 0 | 3 | 0 | 0 |  |
| `tests/durable_admission_sqlite/ordinary_operation.rs` | test | 0 | 4 | 1 | 0 | 0 | 0 |  |
| `tests/durable_admission_sqlite/ordinary_operation/rail_acknowledged_restart.rs` | test | 0 | 0 | 0 | 2 | 0 | 0 |  |
| `tests/durable_admission_sqlite/payment_recovery.rs` | test | 0 | 1 | 0 | 5 | 0 | 0 |  |
| `tests/durable_admission_sqlite/payment_recovery/advancing_clock.rs` | test | 0 | 0 | 0 | 3 | 0 | 0 |  |
| `tests/durable_admission_sqlite/payment_recovery/caller_revocation.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `tests/durable_admission_sqlite/payment_recovery/caller_revocation/fixture.rs` | test | 1 | 5 | 0 | 5 | 0 | 0 |  |
| `tests/durable_admission_sqlite/payment_recovery/prepay_restart.rs` | test | 0 | 1 | 0 | 2 | 0 | 0 |  |
| `tests/durable_admission_sqlite/payment_recovery/prepay_restart/fixture.rs` | test | 1 | 0 | 0 | 0 | 0 | 0 |  |
| `tests/durable_admission_sqlite/payment_recovery/pricing_restart.rs` | test | 0 | 1 | 0 | 2 | 0 | 0 |  |
| `tests/durable_admission_sqlite/payment_recovery/pricing_restart/resolved_cutpoint.rs` | test | 0 | 1 | 0 | 2 | 0 | 0 |  |
| `tests/durable_admission_sqlite/recovery_sweep/authority_time.rs` | test | 1 | 0 | 0 | 2 | 1 | 2 | `chio.retained-tool-admission-request.v1`, `chio.tool-admission-request.v1` |
| `tests/durable_admission_sqlite/recovery_sweep/signer_identity.rs` | test | 0 | 2 | 0 | 3 | 0 | 0 |  |
| `tests/durable_admission_sqlite/recovery_sweep/stopped.rs` | test | 0 | 2 | 0 | 2 | 0 | 0 |  |
| `tests/durable_admission_sqlite/review_boundaries.rs` | test | 1 | 2 | 0 | 6 | 2 | 0 |  |
| `tests/durable_admission_sqlite/security_release.rs` | test | 0 | 0 | 0 | 2 | 0 | 0 |  |
| `tests/durable_admission_sqlite/session_anchor_parent.rs` | test | 1 | 0 | 0 | 2 | 3 | 0 | `chio.call_chain_continuation.v1` |
| `tests/durable_admission_sqlite/settlement_drain.rs` | test | 1 | 1 | 1 | 0 | 0 | 0 |  |
| `tests/durable_admission_sqlite/unrecorded_dispatch.rs` | test | 0 | 0 | 0 | 2 | 0 | 0 |  |
| `tests/formal_projection.rs` | test | 1 | 1 | 1 | 0 | 0 | 0 |  |
| `tests/hybrid_receipt_sign.rs` | test | 5 | 6 | 0 | 11 | 5 | 0 | `chio.receipt.v1` |
| `tests/passkey_capability_dispatch.rs` | test | 0 | 7 | 2 | 0 | 0 | 0 |  |
| `tests/pq_key_load_after_self_quote.rs` | test | 0 | 3 | 1 | 7 | 1 | 0 |  |
| `tests/property_budget_store.rs` | test | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/provenance_otel.rs` | test | 0 | 1 | 0 | 2 | 1 | 0 |  |
| `tests/receipt_decision_equivalence.rs` | test | 0 | 0 | 1 | 0 | 0 | 0 |  |
| `tests/receipt_signing_async.rs` | test | 5 | 4 | 1 | 0 | 1 | 0 |  |
| `tests/recovery_original_scope.rs` | test | 0 | 0 | 3 | 0 | 0 | 0 |  |
| `tests/replay_proptest.rs` | test | 8 | 3 | 1 | 0 | 0 | 0 |  |
| `tests/retention.rs` | test | 3 | 3 | 0 | 13 | 2 | 0 |  |
| `tests/retention/archive.rs` | test | 0 | 1 | 0 | 0 | 1 | 0 |  |
| `tests/settlement_observer_byte_identity.rs` | test | 1 | 0 | 0 | 2 | 0 | 1 | `chio.settle.observer-status.v1` |
| `tests/settlement_routing_sqlite.rs` | test | 0 | 0 | 0 | 2 | 1 | 0 |  |
| `tests/signer_crash.rs` | test | 3 | 0 | 1 | 0 | 0 | 0 |  |
| `tests/signing_drop_counter.rs` | test | 2 | 1 | 1 | 0 | 0 | 0 |  |
| `tests/signing_queue_bound.rs` | test | 25 | 8 | 12 | 0 | 0 | 0 |  |
| `tests/support/treaty_dsse.rs` | test | 2 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/threshold_approval_records.rs` | test | 3 | 0 | 2 | 10 | 1 | 2 | `chio.threshold-approval-proposal.v1` |
| `tests/threshold_collector_recovery.rs` | test | 5 | 0 | 0 | 7 | 0 | 0 | `chio.threshold-approval-proposal.v1` |

## 3. `cutover-wave-items.md` entries naming this crate

- Line 22 (under line 15, "**Delete four federation export ids**"): "No match under ... `crates/kernel` ...". Nothing for this crate.
- Line 30, "**CR-6, finding-pool mutation receipt** (body freeze, then the wave holding `chio-kernel`)": site `src/kernel/responses/receipt_persistence.rs:49-60`. Taken by w3a (section 3.3, 7.6).
- Line 31, "**CR-7, authority recovery** (body freeze, then the wave holding `chio-kernel`)": site `src/authority/replication.rs:192-231, 262-272`. Taken by w3a.
- Line 52 (under line 51, "**Body freeze: a dedicated `ExemptDsse` key for the bilateral signer**"): "The kernel signs its half of the statement with `self.config.keypair` (`.../construction.rs:1608-1619`) ... `receipt_persistence.rs:81-91` ... `allow_responses.rs:678, 995` ... `construction.rs:1600-1605`". Taken by w3a (ExemptDsse slot). Line 240 adds tests `bilateral_dsse_statement_signed_by_the_kernel_receipt_key_is_refused`, `receipt_role_key_cannot_sign_the_bilateral_dsse_statement` (property row 35).
- Line 59, "**(a) Model cards** (wave that holds `chio-weights`; then `chio-policy`, `chio-kernel` weights binding, `chio-cli`)": "Not read: the kernel's weights binding call site". w3a 11.8 takes `src/weights_binding.rs`.
- Line 184 (heading line 182, "## Threshold issuance properties to restore on ML-DSA"), lines 186-190: the five tests. "Done condition of wave 3 (lead ruling 2026-12-12), not optional". Taken by w3a 7.4.
- Lines 220-226 (heading line 217, "## Callers of the new quorum API"), line 220 "**Wave 3 (`chio-kernel`):**": `threshold_approval/verification.rs:228`, `approval/collector.rs:826`, `receipt_store.rs:1241`, `runtime.rs:169-207`, `receipt_metadata.rs:318, 538, 549`; line 226 "**Reload carries the eligible requirement**" (`ThresholdApprovalReplayReservationV1`). w3a section 11 (now in w3a; "there is no w3b card").
- Line 230 (heading line 228, "## From w2c (kernel-core)"): subject possession in the adapters, "Closed 2026-12-12: specified in card w3c". Not this crate.
- Line 231, "**Revocation root identity.**" and line 287 (heading line 286), "**F10 (w3a):**". w3a F12.
- Line 241, "[CR-6]" tests `finding_pool_role_signs_the_mutation_receipt_and_receipt_role_refuses_it`; `finding_pool_mutation_receipt_signed_as_chio_receipt_v1_is_refused` (property row 37).
- Line 252 (heading line 250, "## Keys generated when a seed is missing (from w3a F9)"): outside this crate (`chio-control-plane`, `chio mcp wrap`); card w8k.
- Line 284 (heading line 277, "## Wave 5 findings from the chio-docs skeletons"), "**Comptroller rename.** The response schema string is in `chio-kernel`, so the rename belongs to `w3a`".
- General items that apply to every crate: lines 169-176 (callers of `PublicKey` hex and Ed25519 API), line 180 (whole-workspace generators are not run on intermediate waves), lines 196-198 (hedged signing and identity hashes), lines 204-209 (digests changed or kept: `ThresholdApprovalProposal` digest and economic `checkpoint_digest` kept), line 8 (Kani rebuild names only wave 2 and `chio-attest-verify` cards).

None of these items names a file in the w3a-0 remainder.

## 4. Role-table ids

174 distinct `chio.*.vN` strings appear in the crate (literals in any file, plus `chio-core-types` constants resolved on sign or verify rows). 18 are in `role-table-registry-dump.txt` or `role-table-ruled.md`; the table lists them. "Production sign or verify rows" are rows of section 2.3 whose schema column names the id.

| id | role (RT ruled class, else registry dump) | production sign or verify rows | production literal or constant sites | test literals | owner |
|---|---|---|---|---|---|
| `chio.active-response-artifact-authority-attestation.v1` | DELETE (spec 9.34) | none found | `src/kernel/active_response_artifact.rs:20`; `src/kernel/active_response_artifact.rs:199` | 0 | w3a-0 |
| `chio.active-response-submission.v1` | active_response | `src/kernel/active_response_admission.rs:100` sign; `src/kernel/active_response_admission.rs:108` verify; `src/kernel/active_response_admission.rs:132` verify | `src/kernel/active_response_admission.rs:22` | 0 | w3a |
| `chio.authority-lifecycle.v1` | capability | `src/authority/replication.rs:227` sign; `src/authority/replication.rs:272` verify | `src/authority/replication.rs:54` | 0 | w3a |
| `chio.authority-snapshot.v1` | capability | `src/authority/replication.rs:323` sign; `src/authority/replication.rs:419` verify | `src/authority/replication.rs:55` | 0 | w3a |
| `chio.behavioral-feed.v1` | Capability (D4) (RT line 50) | none found | `src/operator_report/constants.rs:54` | 0 | w3a-0 |
| `chio.caller-delivery-report.v1` | subject | `src/caller_delivery.rs:253` sign; `src/caller_delivery.rs:301` verify | `src/caller_delivery.rs:17` | 0 | w3a |
| `chio.caller-dispatch-authorization.v1` | dispatch | `src/caller_delivery.rs:141` sign; `src/caller_delivery.rs:180` verify | `src/caller_delivery.rs:16` | 0 | w3a |
| `chio.comptroller.surface-report.v1` | DELETE (spec 9.34); RT: DELETE (D1) | none found | `src/operator_report/comptroller_surface.rs:5` | 1 | w3a |
| `chio.dpop_proof.v1` | subject | `src/dpop.rs:133` sign; `src/dpop.rs:150` sign; `src/dpop.rs:543` verify | `src/dpop.rs:9`; `src/dpop.rs:26`; `src/dpop.rs:62` (+1) | 3 | w3a |
| `chio.execution_nonce.v1` | dispatch | none found | `src/admission_operation/execution_nonce.rs:154` | 0 | w3a-0 |
| `chio.finding.pool-debit-authorization.v1` | subject | none found | `src/finding_pool.rs:29` | 0 | w3a-0 |
| `chio.operation_execution_nonce.v1` | dispatch | `src/admission_operation/execution_nonce/profile.rs:79` sign; `src/admission_operation/execution_nonce/profile.rs:135` verify | `src/admission_operation/execution_nonce.rs:156`; `src/admission_operation/execution_nonce/profile.rs:12`; `src/admission_operation/execution_nonce/profile.rs:21` | 0 | w3a,w3a-0 |
| `chio.receipt.v1` | receipt | `src/receipt_support/signing.rs:331` sign | none | 0 | w3a-0 |
| `chio.session-compliance-certificate.v1` | receipt | `src/compliance_certificate.rs:156` sign; `src/compliance_certificate.rs:223` verify | `src/compliance_certificate.rs:33`; `src/compliance_certificate.rs:80` | 0 | w3a-0 |
| `chio.signed-admission-terminal-projection.v1` | receipt | `src/admission_operation/remote_projection.rs:299` verify; `src/admission_operation/remote_projection.rs:304` verify; `src/admission_operation/remote_projection.rs:512` sign | `src/admission_operation/remote_projection.rs:27` | 4 | w3a |
| `chio.stop-operator-config-approval.v1` | subject | `src/stop/config.rs:163` sign; `src/stop/config.rs:478` verify | `src/stop/config.rs:21`; `src/stop/config.rs:151` | 2 | w3a |
| `chio.stop-operator-config.v1` | stop_root | `src/stop/config.rs:302` sign; `src/stop/config.rs:339` verify | `src/stop/config.rs:1`; `src/stop/config.rs:20`; `src/stop/config.rs:234` | 2 | w3a |
| `chio.threshold-approval-proposal.v1` | capability | `src/kernel/validation/cumulative.rs:184` sign | none | 0 | w3a-0 |

- delete: `chio.active-response-artifact-authority-attestation.v1` (`src/kernel/active_response_artifact.rs:19-20` constant `ACTIVE_RESPONSE_ARTIFACT_AUTHORITY_ATTESTATION_SCHEMA`; schema check `:102`; signed `:146` via `sign_with_backend` `:138`; verified `:156, 176-182, 337, 396`; re-exported `src/kernel/mod.rs:67`, `src/lib.rs:706`; called by `src/kernel/active_response_coordinator.rs:802` and `src/kernel/active_response_simulation.rs:142`). Spec 9.34; RT line 361 and lead ruling Q-E (line 385). Not named by w3a.
- delete: `chio.comptroller.surface-report.v1` (`src/operator_report/comptroller_surface.rs:5` doc, `:7` import of `CHIO_COMPTROLLER_SURFACE_REPORT_V1_SCHEMA` from `chio-core-types`, `:16` constant `COMPTROLLER_SURFACE_REPORT_SCHEMA`, used `:65, 118, 148`; re-exported `src/operator_report/mod.rs:69`). Unsigned projection. w3a Added scope renames it to `chio.comptroller.surface-report-response.v1`; `cutover-wave-items.md` line 284.
- delete: `chio.call_chain_continuation.v1` (constant `CHIO_CALL_CHAIN_CONTINUATION_SCHEMA` lives in `chio-core-types` `capability/governance.rs:371`; kernel verifier path `src/kernel/governed_validation.rs:834-902` via `explicit_continuation_token`; `src/kernel/dispatch.rs:1071-1090`, `src/kernel/mod.rs:845-856` per w3a). w3a.
- delete: `chio.governed-upstream-call-chain-proof.v1` (`src/kernel/governed_validation.rs:1053, 1398, 1647`; `src/kernel/mod.rs:646`; `src/receipt_support/receipt_scopes.rs:5` imports `GovernedUpstreamCallChainProof`). w3a.
- delete: `chio.passkey-capability.v1` (`src/custody.rs:26-105` `PasskeyCapabilityVerifier`; re-exported `src/lib.rs:483`; type from `chio-custody-hw`). No id literal in this crate. w3a.
- delete: `chio.request_lineage_record.v1` (registry row only; constant `CHIO_REQUEST_LINEAGE_RECORD_SCHEMA` in `chio-core-types` `session/lineage.rs:14`; built at `src/kernel/session_ops.rs:665` and `src/kernel/responses/allow_responses.rs:937`; stored via `src/receipt_store.rs:961`). w3a says the stored JSON stays.

Ids the kernel signs that appear on no line of this crate because the id is set inside a `chio-core-types` function: not resolved by the script (for example the capability token, `chio.checkpoint_statement.v1`, `chio.execution_nonce.v1` signing; w3a section 3.4 lists the slot for each).

Other `chio.*` strings in this crate, not in `role-table-registry-dump.txt` (156; internal domain tags, digests, unsigned bodies and test-only strings; first site each): 
`chio.active-response-artifact-fingerprint.v1` `src/kernel/active_response_artifact.rs:282`; `chio.active-response-dispatch.v1` `src/kernel/active_response_executor.rs:27`; `chio.active-response-executor-authority.v1` `src/kernel/active_response_executor.rs:24`; `chio.active-response-operation-seed.v1` `src/kernel/active_response_operation_binding.rs:15`; `chio.active-response-policy-decision.v1` `src/kernel/active_response_policy.rs:22`; `chio.active-response-submission-proof-digest.v1` `src/kernel/active_response_artifact.rs:26`; `chio.admission-authority-profile.v1` `src/admission_operation/authority_profile.rs:10`; `chio.admission-authority-profile.v2` `src/admission_operation/authority_profile.rs:11`; `chio.admission-authority-profile.v3` `src/admission_operation/authority_profile.rs:12`; `chio.admission-caller-dispatch-context.v1` `src/admission_operation/caller_dispatch_context.rs:9`; `chio.admission-capture-qualification.v1` `src/admission_operation/capture.rs:18`; `chio.admission-capture-response.v1` `src/admission_operation/capture.rs:16`; `chio.admission-cleanup.active-response-approval.v1` `src/kernel/admission_cleanup.rs:19`; `chio.admission-cleanup.approval.v1` `src/kernel/admission_cleanup.rs:17`; `chio.admission-coordinator-signing-identity.v1` `src/admission_operation/execution_nonce.rs:17`; `chio.admission-execution-nonce-reservation.v1` `src/admission_operation/execution_nonce.rs:94`; `chio.admission-nonce-preflight-budget-identity.v1` `src/admission_operation/nonce_preflight.rs:35`; `chio.admission-operation.v1` `src/admission_operation.rs:91`; `chio.admission-operation.v9` (test only); `chio.admission-projection-manifest.v1` `src/admission_operation/projection.rs:323`; `chio.admission-receipt.v1` `src/admission_operation.rs:97`; `chio.admission-request-binding.v1` `src/admission_operation.rs:95`; `chio.admission-request-namespace.v1` `src/admission_operation.rs:93`; `chio.admission-revocation-set.v1` `src/supplemental_quota.rs:29`; `chio.admission-security-binding.v1` `src/admission_operation/retained_request/security_binding.rs:13`; `chio.admission-security-binding.v2` `src/admission_operation/retained_request/security_binding.rs:14`; `chio.admission-terminal-receipt.v1` `src/kernel/admission_terminal_receipt.rs:11`; `chio.admission.terminal-projection.v1` `src/receipt_store.rs:1142`; `chio.aggregate-capability-invocation.v1` `src/budget_store/model.rs:40`; `chio.aggregate-family-invocation.v1` `src/budget_store/model.rs:41`; `chio.attested-finding-admission-artifact-payload.v1` `src/kernel/active_response_artifact.rs:22`; `chio.authenticated-caller-observation.v1` `src/kernel/admission_coordinator/return_context/caller/report.rs:122`; `chio.authority-replication-anchor.v1` `src/authority/replication.rs:53`; `chio.broker-capability-execution.v1` `src/budget_store/model.rs:42`; `chio.caller-claim-history.v1` `src/kernel/admission_coordinator/return_context/caller/custody.rs:144`; `chio.caller-claim-intent.v1` `src/kernel/admission_coordinator/return_context/caller/custody.rs:126`; `chio.comptroller.surface-report.v9` (test only); `chio.delivery-contract.v1` (test only); `chio.delivery-mismatch.redacted.v1` `src/kernel/admission_coordinator/terminal.rs:134`; `chio.dispatch-status-provider-qualification.v1` `src/dispatch_status.rs:21`; `chio.dpop-invocation-binding.v1` `src/dpop/authority.rs:211`; `chio.dpop-replay-source-seal.v1` `src/dpop/replay_source/snapshot.rs:24`; `chio.dpop_proof.v2` (test only); `chio.dst.regressions.v1` (test only); `chio.dst.seeds.v1` (test only); `chio.durable-post-invocation-step-result.v1` `src/post_invocation.rs:323`; `chio.economic-cancellation-replay.v1` `src/admission_operation/projection/economic_cancellation.rs:9`; `chio.economic-completion-flow.v1` `src/operator_report/constants.rs:23`; `chio.finding.memory-write-anchor.v1` `src/kernel/responses/allow_responses.rs:932`; `chio.finding.pool-mutation.v1` `src/finding_pool.rs:27`; `chio.finding.purchase-replay-snapshot.v1` `src/finding_purchase.rs:51`; `chio.finding.recovery-replay-snapshot.v1` `src/finding_recovery.rs:50`; `chio.finding.recovery-request-binding.v1` `src/kernel/recovery_gate.rs:34`; `chio.finding.status-proof-input.v1` `src/finding_purchase.rs:157`; `chio.frozen-federation-admission.v1` `src/kernel/admission_coordinator/federation_context.rs:11`; `chio.frozen-tool-request-material.v1` `src/admission_operation/retained_request.rs:215`; `chio.grant-invocation.v1` `src/budget_store/model.rs:39`; `chio.kernel-caller-return-context.v1` `src/admission_operation/native_caller_custody.rs:7`; `chio.kernel-output-guard-decision.post-return.v1` `src/kernel/admission_coordinator/terminal.rs:1112`; `chio.kernel-output-materialization.v1` `src/kernel/admission_coordinator.rs:1231`; `chio.kernel-post-return-context.v1` `src/kernel/admission_coordinator/terminal/compacted_replay.rs:67`; `chio.kernel-pricing-verdict.v1` `src/kernel/admission_coordinator/terminal.rs:1158`; `chio.kernel-terminal-snapshot.v1` `src/kernel/admission_coordinator/terminal/resolved_snapshot.rs:7`; `chio.kernel.security-dispatch-context.v2` `src/kernel/dispatch/security_pre_dispatch.rs:49`; `chio.kernel.security-pre-dispatch.commitment.v2` `src/kernel/dispatch/security_pre_dispatch.rs:17`; `chio.local-tool-return-evidence.v1` `src/kernel/admission_coordinator/terminal/record_return.rs:96`; `chio.mediated_spend.v1` (test only); `chio.memory_provenance_entry.v1` `src/memory_provenance.rs:46`; `chio.monetary-release-evidence.identity.v1` `src/tool_outcome/release/persistence.rs:280`; `chio.monetary-release-evidence.v1` `src/tool_outcome.rs:76`; `chio.monetary-release-evidence.v9` (test only); `chio.native-dispatch-preparation-ledger.v1` `src/admission_operation/native_dispatch_binding.rs:10`; `chio.native-dispatch-preparation-ledger.v2` (test only); `chio.native-flow-dispatch-policy.v1` `src/kernel/admission_coordinator/native_egress/lifecycle.rs:292`; `chio.native-flow-dispatch-policy.v2` `src/kernel/admission_coordinator/native_egress/lifecycle.rs:292`; `chio.native-security-authority-binding.v1` `src/admission_operation/native_security_binding.rs:6`; `chio.native-security-input-join-request.v1` `src/admission_operation/native_input_join.rs:171`; `chio.native-security-nonce-preflight-join-request.v1` `src/admission_operation/native_input_join.rs:175`; `chio.native-security-output-join-request.v1` `src/admission_operation/native_output_join.rs:142`; `chio.oauth.authorization-context-report.v1` `src/operator_report/constants.rs:21`; `chio.oauth.authorization-metadata.v1` `src/operator_report/constants.rs:25`; `chio.oauth.authorization-profile.v1` `src/operator_report/constants.rs:16`; `chio.oauth.authorization-review-pack.v1` `src/operator_report/constants.rs:28`; `chio.oauth.sender-constraint.v1` `src/operator_report/constants.rs:18`; `chio.operation_execution_nonce.v2` (test only); `chio.original-security-dispatch-binding.v0` (test only); `chio.original-security-dispatch-binding.v1` `src/tool_outcome/original_security_dispatch.rs:6`; `chio.outcome-unknown-after-dispatch.v1` `src/admission_operation/projection/outcome_unknown.rs:3`; `chio.outcome.request.v9` (test only); `chio.participant-no-effect-evidence.v1` `src/tool_outcome/release.rs:308`; `chio.payment.acp-authorize-request.v1` `src/payment.rs:471`; `chio.payment.acp-authorize-response.v1` `src/payment.rs:472`; `chio.payment.acp-settlement-state-request.v1` `src/payment.rs:477`; `chio.payment.acp-settlement-state-response.v1` `src/payment.rs:478`; `chio.payment.acp-terminal-operation-request.v1` `src/payment.rs:474`; `chio.payment.acp-terminal-operation-response.v1` `src/payment.rs:476`; `chio.post-invocation-hook-identity.v1` `src/post_invocation.rs:164`; `chio.post-return-evaluation.identity.v1` `src/tool_outcome/post_return.rs:691`; `chio.post-return-evaluation.lifecycle.v1` `src/tool_outcome/post_return.rs:578`; `chio.post-return-evaluation.v1` `src/tool_outcome.rs:32`; `chio.post-return-exact-inputs.v1` `src/tool_outcome.rs:33`; `chio.post-return-plan.v1` `src/tool_outcome/post_return.rs:681`; `chio.post-return-step-results.v1` `src/tool_outcome/post_return.rs:778`; `chio.pre-dispatch-compensation-replay.v1` `src/admission_operation/projection/pre_dispatch_compensation.rs:4`; `chio.qualified-predispatch-participant-query.v1` `src/tool_outcome/release.rs:195`; `chio.raw-invocation-outcome-with-caller-delivery.v1` (test only); `chio.raw-invocation-outcome-with-federation-context.v1` (test only); `chio.raw-invocation-outcome-with-original-security-dispatch.v1` (test only); `chio.raw-invocation-outcome-with-request.v1` (test only); `chio.raw-invocation-outcome-with-security-context.v1` (test only); `chio.raw-invocation-outcome-with-security-release.v1` (test only); `chio.raw-invocation-outcome-with-signing-identity.v1` (test only); `chio.raw-invocation-outcome.v0` (test only); `chio.raw-invocation-outcome.v1` `src/tool_outcome.rs:23`; `chio.receipt-session-anchor.v2` (test only); `chio.recovery.support-issue-effect.v1` `src/recovery/records.rs:412`; `chio.release-provider-status.v1` (test only); `chio.response-affected-set.v1` (test only); `chio.response-effect.v1` (test only); `chio.response-simulation.identity.v1` `src/response_simulation_report.rs:49`; `chio.response-simulation.report.v1` `src/response_simulation_report.rs:107`; `chio.retained-tool-admission-request.v1` `src/admission_operation/retained_request.rs:61`; `chio.retained-tool-admission-request.v2` (test only); `chio.retained-tool-admission-request.v3` (test only); `chio.retained-tool-admission-request.v4` (test only); `chio.runtime-attestation.aws-nitro-attestation.v1` (test only); `chio.runtime-attestation.azure-maa.jwt.v1` (test only); `chio.runtime-attestation.enterprise-verifier.json.v1` (test only); `chio.runtime-attestation.google-confidential-vm.jwt.v1` (test only); `chio.runtime-attestation.v1` (test only); `chio.runtime-participant-claim-commit.v1` `src/admission_operation/runtime_participant.rs:132`; `chio.runtime-participant-claim.v1` `src/admission_operation/runtime_participant.rs:138`; `chio.security-admission-cleanup-action.v1` (test only); `chio.security-admission-operation.v1` (test only); `chio.security-admission-request-binding.v1` (test only); `chio.security-release-checkpoint.v1` `src/tool_outcome/security_release.rs:34`; `chio.session-threshold-approval.v1` `src/kernel/session_ops/threshold_binding.rs:9`; `chio.session.protocol-refusal.v1` `src/kernel/session_ops/protocol_refusal.rs:232`; `chio.session.report.v1` `src/kernel/session_ops/reports.rs:107`; `chio.session.threshold-continuation.v1` `src/kernel/session_ops/threshold_continuation.rs:31`; `chio.settle.observer-status.v1` `src/kernel/settlement_observer.rs:28`; `chio.settle.outcome.v99` (test only); `chio.stop-credential-id.v1` `src/stop.rs:111`; `chio.stop-epoch.v0` (test only); `chio.stop-epoch.v1` `src/stop.rs:1`; `chio.stop-operator-config-approval.v0` (test only); `chio.stop-operator-config.v0` (test only); `chio.stop-principal.v1` `src/stop/config.rs:31`; `chio.supplemental-quota-request-binding.v1` `src/supplemental_quota.rs:28`; `chio.test-provider-status.v1` (test only); `chio.tool-admission-request.v1` `src/admission_operation/retained_request.rs:154`; `chio.tool-approval-context.v1` `src/approval/tool_context.rs:11`; `chio.tool-outcome.identity.v1` `src/tool_outcome.rs:1049`; `chio.tool-outcome.lifecycle.v1` `src/tool_outcome.rs:945`; `chio.tool-outcome.v1` `src/tool_outcome.rs:31`; `chio.unknown.v1` (test only).

## 5. Doc references

Lines of `deleted-id-doc-references.md` for the deleted ids whose code is in this crate. The four w3a deletions and the comptroller rename are w3a's; only `chio.active-response-artifact-authority-attestation.v1` has no named owner in this crate.

**`chio.active-response-artifact-authority-attestation.v1`**

- `deleted-id-doc-references.md:162`: `spec/CHIO-PQ-1.md:1252:chio.active-response-artifact-authority-attestation.v1`
- `deleted-id-doc-references.md:453`: `spec/schemas/chio-wire/v1/README.md:69:chio.active-response-artifact-authority-attestation.v1`
- `deleted-id-doc-references.md:594`: `spec/schemas/chio-wire/v1/kernel/active-response-artifact-authority-attestation.schema.json:56:chio.active-response-artifact-authority-attestation.v1`
- `deleted-id-doc-references.md:732`: `spec/schemas/registry.json:2297:chio.active-response-artifact-authority-attestation.v1`
- `deleted-id-doc-references.md:825`: `spec/schemas/signed-artifact-examples/chio.active-response-artifact-authority-attestation.v1/captured-1.json:109:chio.active-response-artifact-authority-attestation.v1`
- `deleted-id-doc-references.md:1019`: `spec/schemas/signed-artifact-schemas.json:5:chio.active-response-artifact-authority-attestation.v1`
- `deleted-id-doc-references.md:1147`: `spec/wire-schemas.lock:68:chio.active-response-artifact-authority-attestation.v1`

**`chio.comptroller.surface-report.v1`**

- `deleted-id-doc-references.md:14`: `docs/adr/ADR-0016-authoritative-spend-contract.md:6:chio.comptroller.surface-report.v1`
- `deleted-id-doc-references.md:15`: `docs/adr/ADR-0016-authoritative-spend-contract.md:86:chio.comptroller.surface-report.v1`
- `deleted-id-doc-references.md:30`: `docs/reference/AGENT_ECONOMY.md:1336:chio.comptroller.surface-report.v1`
- `deleted-id-doc-references.md:31`: `docs/reference/AGENT_ECONOMY.md:1347:chio.comptroller.surface-report.v1`
- `deleted-id-doc-references.md:34`: `docs/reference/RECEIPT_QUERY_API.md:706:chio.comptroller.surface-report.v1`
- `deleted-id-doc-references.md:35`: `docs/reference/RECEIPT_QUERY_API.md:712:chio.comptroller.surface-report.v1`
- `deleted-id-doc-references.md:36`: `docs/reference/RECEIPT_QUERY_API.md:767:chio.comptroller.surface-report.v1`
- `deleted-id-doc-references.md:37`: `docs/reference/RECEIPT_QUERY_API.md:782:chio.comptroller.surface-report.v1`
- `deleted-id-doc-references.md:134`: `docs/standards/CHIO_OPERATOR_CONTROL_SURFACE_PROFILE.json:66:chio.comptroller.surface-report.v1`
- `deleted-id-doc-references.md:267`: `spec/CHIO-PQ-1.md:1352:chio.comptroller.surface-report.v1`
- `deleted-id-doc-references.md:368`: `spec/schemas/chio-comptroller/v1/surface-report.schema.json:18:chio.comptroller.surface-report.v1`
- `deleted-id-doc-references.md:697`: `spec/schemas/registry.json:1065:chio.comptroller.surface-report.v1`
- `deleted-id-doc-references.md:852`: `spec/schemas/signed-artifact-examples/chio.comptroller.surface-report.v1/captured-1.json:46:chio.comptroller.surface-report.v1`
- `deleted-id-doc-references.md:1170`: `spec/wire-schemas.lock:1163:chio.comptroller.surface-report.v1`

**`chio.call_chain_continuation.v1`**

- `deleted-id-doc-references.md:120`: `docs/standards/CHIO_BOUNDED_OPERATIONAL_PROFILE.md:44:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:278`: `spec/CHIO-PQ-1.md:1364:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:304`: `spec/PROTOCOL.md:1311:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:306`: `spec/PROTOCOL.md:1320:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:350`: `spec/ietf/CLAIMS.md:1048:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:351`: `spec/ietf/draft-whelan-chio-protocol-00.prepped.xml:4087:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:353`: `spec/ietf/draft-whelan-chio-protocol-00.prepped.xml:4247:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:354`: `spec/ietf/draft-whelan-chio-protocol-00.txt:3600:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:355`: `spec/ietf/draft-whelan-chio-protocol-00.txt:3691:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:356`: `spec/ietf/draft-whelan-chio-protocol-00.xml:3567:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:358`: `spec/ietf/draft-whelan-chio-protocol-00.xml:3727:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:359`: `spec/ietf/draft-whelan-chio-protocol.md:2747:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:361`: `spec/ietf/draft-whelan-chio-protocol.md:2787:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:466`: `spec/schemas/chio-wire/v1/README.md:90:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:551`: `spec/schemas/chio-wire/v1/capability/call-chain-continuation.schema.json:94:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:745`: `spec/schemas/registry.json:2427:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:844`: `spec/schemas/signed-artifact-examples/chio.call_chain_continuation.v1/captured-1.json:15:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:845`: `spec/schemas/signed-artifact-examples/chio.call_chain_continuation.v1/captured-2.json:23:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:846`: `spec/schemas/signed-artifact-examples/chio.call_chain_continuation.v1/captured-3.json:18:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:1034`: `spec/schemas/signed-artifact-schemas.json:180:chio.call_chain_continuation.v1`
- `deleted-id-doc-references.md:1166`: `spec/wire-schemas.lock:698:chio.call_chain_continuation.v1`

**`chio.governed-upstream-call-chain-proof.v1`**

- `deleted-id-doc-references.md:279`: `spec/CHIO-PQ-1.md:1365:chio.governed-upstream-call-chain-proof.v1`
- `deleted-id-doc-references.md:352`: `spec/ietf/draft-whelan-chio-protocol-00.prepped.xml:4088:chio.governed-upstream-call-chain-proof.v1`
- `deleted-id-doc-references.md:357`: `spec/ietf/draft-whelan-chio-protocol-00.xml:3568:chio.governed-upstream-call-chain-proof.v1`
- `deleted-id-doc-references.md:360`: `spec/ietf/draft-whelan-chio-protocol.md:2748:chio.governed-upstream-call-chain-proof.v1`
- `deleted-id-doc-references.md:498`: `spec/schemas/chio-wire/v1/README.md:260:chio.governed-upstream-call-chain-proof.v1`
- `deleted-id-doc-references.md:777`: `spec/schemas/registry.json:3546:chio.governed-upstream-call-chain-proof.v1`
- `deleted-id-doc-references.md:1079`: `spec/schemas/signed-artifact-schemas.json:2170:chio.governed-upstream-call-chain-proof.v1`
- `deleted-id-doc-references.md:1210`: `spec/wire-schemas.lock:2858:chio.governed-upstream-call-chain-proof.v1`

**`chio.passkey-capability.v1`**

- `deleted-id-doc-references.md:281`: `spec/CHIO-PQ-1.md:1366:chio.passkey-capability.v1`
- `deleted-id-doc-references.md:510`: `spec/schemas/chio-wire/v1/README.md:311:chio.passkey-capability.v1`
- `deleted-id-doc-references.md:789`: `spec/schemas/registry.json:3870:chio.passkey-capability.v1`
- `deleted-id-doc-references.md:1096`: `spec/schemas/signed-artifact-schemas.json:3144:chio.passkey-capability.v1`
- `deleted-id-doc-references.md:1223`: `spec/wire-schemas.lock:3878:chio.passkey-capability.v1`

**`chio.request_lineage_record.v1`**

- `deleted-id-doc-references.md:119`: `docs/standards/CHIO_BOUNDED_OPERATIONAL_PROFILE.md:43:chio.request_lineage_record.v1`
- `deleted-id-doc-references.md:290`: `spec/CHIO-PQ-1.md:1374:chio.request_lineage_record.v1`
- `deleted-id-doc-references.md:305`: `spec/PROTOCOL.md:1317:chio.request_lineage_record.v1`
- `deleted-id-doc-references.md:520`: `spec/schemas/chio-wire/v1/README.md:349:chio.request_lineage_record.v1`
- `deleted-id-doc-references.md:597`: `spec/schemas/chio-wire/v1/kernel/request-lineage-record.schema.json:51:chio.request_lineage_record.v1`
- `deleted-id-doc-references.md:799`: `spec/schemas/registry.json:4115:chio.request_lineage_record.v1`
- `deleted-id-doc-references.md:943`: `spec/schemas/signed-artifact-examples/chio.request_lineage_record.v1/captured-1.json:11:chio.request_lineage_record.v1`
- `deleted-id-doc-references.md:1111`: `spec/schemas/signed-artifact-schemas.json:3503:chio.request_lineage_record.v1`
- `deleted-id-doc-references.md:1246`: `spec/wire-schemas.lock:5023:chio.request_lineage_record.v1`

## 6. Facts the skeleton could not settle

- w3a cites line numbers on `origin/pq/a1a`; at `2949907fc5` some paths differ: w3a's `src/kernel/terminal.rs` does not exist on main (the closest files are `src/kernel/admission_coordinator/terminal.rs` and `src/tool_outcome/release/terminal.rs`); `src/kernel/admission_coordinator/nonce_admission.rs` is `src/kernel/nonce_admission.rs` on main; `src/receipt_namespace.rs` is `src/kernel/admission_coordinator/receipt_namespace.rs`; `src/kernel/receipt_persistence.rs` is `src/kernel/responses/receipt_persistence.rs`.
- The owner column is per file. Whether w3a-0 or w3a migrates the unnamed lines inside w3a-named files (for example the 9 `cosign` lines and other rows of `src/kernel/construction.rs`) is not stated in either card.
- Owner of deleting `chio.active-response-artifact-authority-attestation.v1` in this crate: no card names it (skel-w6-sweep lists the daemon side, `AR/protocol.rs:401-404`).
- `src/kernel/signing_task.rs`, `src/receipt_support/signing.rs` (`kernel_signing_backend`, `SigningBackend`-based), `src/compliance_certificate.rs`, `src/kernel/validation/cumulative.rs:184` and the receipt signers in `src/kernel/session_ops/*.rs`, `src/kernel/kernel_drop_guard.rs`, `src/kernel/nested_flow_bridge.rs` sign kernel artifacts but are not named in w3a; whether they move to the w3a slots in w3a or are converted mechanically in w3a-0 is open.
- `chio.session-compliance-certificate.v1` maps to `receipt` in the registry dump; w3a lists the compliance certificate under the Receipt slot. a1a edits `src/compliance_certificate/tests.rs`. The `signing_algorithm_label` at `src/compliance_certificate.rs:239` returns an Ed25519 label; its replacement is not stated.
- `verify_signature_with_floor` (`refusal.rs:523`, `terminal.rs:698, 709`) is a floor API that a1a deletes; at `2949907fc5` a1a is not merged (`src/boot.rs` and feature `pq` still exist), so what these lines look like on the w3a-0 base was not read.
- 2067 test, fuzz and bench rows (934 in `src/kernel/tests`, 421 in `tests/`). How many are deleted by a1a and how many need the w3a `KernelConfig::for_tests(seed)` helper (w3a 3.3: "the 18 other in-crate `KernelConfig {` sites") was not counted.
- The script matches `cosign` for federation bilateral cosign; no Sigstore, Rekor or Fulcio code is in the crate (one doc comment, `src/compliance_certificate.rs:11`, names `chio-acp-proxy`'s Sigstore certificate).
- 156 `chio.*` strings in this crate have no registry row; whether any is signed (and so needs a role) was not checked line by line.
- The map's 1094 hits use a different pattern set; the 622 production and 2067 test rows here are not comparable to it.
