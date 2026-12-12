# W7 formal verification (#2054)

## 1. Goal

Reconcile the formal contracts with the cutover and preserve every reachable proof, bounded check and negative control. Separate symbolic facts, cryptographic assumptions, runtime tests and archive evidence throughout the claim chain.

## 2. Branch

`pq/w7-formal` from `project/pq-cutover` after the owners in §5. Source baseline checked at origin/main `2949907fc5c777906839d5e9eb70dc89437fa073`. Reconcile the landed manifests before editing. [Skeleton](skel-w7-formal.md) supplies historical site references.

## 3. Files and crates

### Formal owner

- `formal/proof-manifest.toml`, `formal/theorem-inventory.json`, `formal/MAPPING.md`, `formal/adapter-source-inventory.toml`. Reconcile root imports (39), theorem rows (196), all ten required properties and their complete evidence lists, 14 covered Rust modules and 48 symbols at baseline. Review mirror source and semantics against its theorem before updating any normalized digest through its owner. Record before/after rows and justify changes individually. Do not equate the formal inventory with `spec/registries/{theorem-inventory,claim-registry}.v1.json`. Coordinate public claim changes with the spec owner.
- `formal/assumptions.toml:6,24` and `docs/reference/CLAIM_REGISTRY.md`. Submit the following replacement for approval and record the delta under whole-workspace generators in [cutover-wave-items](cutover-wave-items.md) at implementation. Replace ASSUME-ED25519 in both required and actual sets with ASSUME-MLDSA (ML-DSA-87 unforgeability under independently trusted role keys, P2/P3/P4 and P7 for archive use) and ASSUME-SLHDSA (SLH-DSA-SHA2-256s seal authenticity under valid scoped delegation, P4/P7). Keep SHA-256, canonical JSON and observer contracts separate. Preserve w2c's ASSUME-ROLE-SIGNER-REFUSAL with both named w1b tests by path. Baseline 15 required, expect 17 after these two changes alone. Track approval explicitly. No audit claim from adding rows.
- Update stale crypto and observation language in the manifest at 224,231,246, MAPPING at 440,470,574-581,729,735,745,762, theorem inventory at 438 and `docs/formal/plan/{FV-C1-receipt-trace-validation,FV-D1-distributed-revocation-model}.md`. Preserve `scripts/check-formal-proofs.sh` exact-set checks and the scope limits on canonicalization.
- In `formal/lean4/Chio/Chio/`, change `Core/Capability.lean:17,66-77`, `Core/Revocation.lean:30-36` and `Proofs/Evaluation.lean` to symbolic KeyId for issuer, subject, delegates and trust sets. Preserve the explicit issuer-membership abstraction. In `Core/Receipt.lean:11-14,464-478`, `Proofs/Receipt.lean:122-136` and `Treaty/BilateralAccept.lean:28-46,69-70`, distinguish opaque signatures from body identity. The sign/verify model abstracts the primitive. `formal/aeneas/verified_core.rs:35-42` consumes a boolean verdict only.
- Reconcile `Treaty/AdmissionBinding.lean:116,122,222,225,291-298,403,406,631-638` with w2d's `crates/trust/chio-federation/src/bilateral_dsse/{types,sign,verify,typestate_handlers}.rs`. Remove originAlg/localAlg, their pointers and classification leaves when the two predicate alg fields disappear. Bind KeyId in place of fingerprint where specified. Recompute coverage on the final T2-2 shape. If only those two leaves disappear, 55 total becomes 53, 13 statement-only becomes 11, 49 carried becomes 47 and 53 non-refused becomes 51. Recheck all equality, domain, receiver-uncompared, refused and absent paths against Rust and the bilateral conformance test. No constant algorithm substitution.
- Add `Proofs/ReceiptArchive.lean` and `Proofs/ChannelReservation.lean`, import through `formal/lean4/Chio/Chio.lean` and register named facts and explicit premises. Require review of the Rust projection before promoting either extension into proved coverage.

### Property ledger

W7 owns each proof and its evidence mapping. The last column identifies dependencies and the boundary to check. Representative existing IDs below never replace the full matrix.

| ID | Property | Existing witness | Runtime or contract boundary |
|---|---|---|---|
| P1 | capability attenuation | `spec.capability_monotonicity` | w2c grant subset after KeyId conversion |
| P2 | presented revocation coverage | `proof.revoke_marks_capability_revoked` | w2a/w2c presented revocation, observer delivery remains assumed |
| P3 | fail-closed evaluation | `proof.evalToolCall_total` | w2c invalid signature denies before effect |
| P4 | receipt integrity | `proof.canonical_inj` | w2c/w3a receipt body projection and wrapper |
| P5 | presented delegation-chain semantic validity | `proof.delegation_chain_integrity` | w2c attenuation at each authenticated edge |
| P6 | local parent-link soundness | `proof.observed_parent_edge_sound` | w3a local parent observation under storage assumption |
| P7 | receipt-lineage soundness | `proof.verified_receipt_lineage_sound` | w3a receipt lineage plus distinct S-S4 archive checks |
| P8 | session continuity soundness | `proof.session_continuity_sound` | Session binding and transport tests remain independent |
| P9 | delegation and provenance consistency | `proof.capability_lineage_consistency_sound` | w2d provenance and registry trust |
| P10 | report truthfulness | `proof.report_truthfulness_asserted_not_verified` | Claim gate separates asserted, observed and verified |

### Executable proof inventory

W7 reconciles `.kani/harnesses.toml` and `.loom/harnesses.toml` against the following baseline. Each named owner retains its crate source and associated row edits. Preserve the lane, features, bounds and timeout unless review documents the actual changed loop. Kani has 65 PR entries across 11 crates and no nightly entries. Loom has 17 nightly bounded abstract synchronization models using `--cfg chio_kernel_loom`.

| Tool | Crate | Owner | Count | Exact entries |
|---|---|---|---:|---|
| kani | chio-anchor | w4-sweep | 5 | `public_anchor_emergency_controls_allows_truth_table`, `public_ensure_anchor_operation_allowed_fail_closed`, `public_classify_anchor_lane_invariants`, `public_anchor_indexer_cursor_lag_classification`, `public_evaluate_witness_policy_advisory_fail_closed_model` |
| kani | chio-attest-verify | w2-trust | 4 | `public_expect_report_data_determinism_and_binding`, `public_nitro_verify_quote_rejects_report_data_mismatch`, `public_sev_snp_verify_quote_rejects_unacceptable_tcb`, `public_tdx_verify_quote_rejects_algorithm_mismatch` |
| kani | chio-credit | w2e | 2 | `public_convert_rounding_envelope`, `public_convert_overflow_fails_closed` |
| kani | chio-decision-model | w1-sweep | 3 | `verify_projection_total_and_admitted`, `verify_projection_idempotent_on_admitted`, `verify_select_in_envelope` |
| kani | chio-fixed | w1-sweep | 3 | `verify_q16_checked_mul_matches_i128_reference`, `verify_q16_checked_add_never_wraps`, `verify_ratio_cmp_total_order` |
| kani | chio-kernel-core | w2c | 34 | `public_verify_capability_rejects_untrusted_issuer_before_signature`, `public_normalized_scope_subset_rejects_widened_child`, `public_normalized_scope_subset_rejects_value_widened_child`, `public_normalized_scope_subset_rejects_identity_mismatch`, `public_resolve_matching_grants_rejects_out_of_scope_request`, `public_resolve_matching_grants_preserves_wildcard_matching`, `public_evaluate_rejects_untrusted_issuer_before_dispatch`, `public_sign_receipt_rejects_kernel_key_mismatch_before_signing`, `public_sign_receipt_accepts_matching_kernel_key`, `public_sign_receipt_refuses_content_hash_mismatch`, `public_sign_receipt_accepts_matching_content_hash`, `verify_scope_intersection_associative`, `verify_revocation_predicate_idempotent`, `verify_revocation_admission_projection`, `verify_delegation_chain_step`, `verify_receipt_roundtrip`, `verify_signing_wrapper_layout`, `verify_budget_checked_add_no_overflow`, `verify_budget_admission_projection`, `verify_reservation_ledger_terminal_classification`, `verify_reservation_ledger_conservation`, `verify_composite_quota_all_or_nothing`, `verify_quota_maximum_immutable`, `verify_captured_invocation_count_monotonic`, `verify_replay_fingerprint_uniqueness`, `verify_family_binding_preservation`, `verify_threshold_distinct_signers`, `verify_delegate_no_widen`, `verify_delegation_receipt_canonical`, `verify_revocation_view_freshness`, `verify_revocation_snapshot_timestamp_freshness`, `verify_inclusion_step_equivalence`, `verify_oracle_inclusion_walk_parity`, `public_delivery_contract_allow_implies_digest_match` |
| kani | chio-open-market | w2e | 1 | `public_challenge_outcome_envelope_is_bond_capped_and_exact_sum` |
| kani | chio-predicate-dag | w1-sweep | 4 | `verify_fill_is_zero_or_all_ones`, `verify_classify_respects_thresholds`, `verify_eval_matches_reference_small`, `verify_widen_uncertainty_never_admits_single_rule` |
| kani | chio-security-types | w1-sweep | 4 | `clock_fence_preserves_last_success_on_regression`, `authority_deadline_never_extends_on_retry`, `future_skew_uses_checked_full_width_arithmetic`, `response_terminal_states_and_clean_rollback_are_closed` |
| kani | chio-web3 | w2e | 1 | `public_settlement_state_id_fixed_point` |
| kani | chio-weights | w2-trust | 4 | `public_weights_hash_hex_bytes_determinism_and_shape`, `public_model_card_require_live_fail_closed`, `public_weights_error_urn_is_stable`, `public_model_card_new_pins_schema_version` |
| loom | chio-kernel | w3a-0 | 17 | `loom_concurrency::loom_session_create_lookup_terminal_same_id`, `loom_concurrency::loom_parent_signs_receipt_while_child_spawns`, `loom_concurrency::loom_revocation_race_eval`, `loom_concurrency::loom_receipt_channel_producer_drain`, `loom_concurrency::loom_inflight_increment_decrement_storm`, `loom_concurrency::loom_dashmap_session_insert_remove_concurrent`, `loom_concurrency::loom_emergency_stop_arcswap`, `loom_concurrency::protocol_primitives_last_unit_contention`, `loom_concurrency::protocol_primitives_three_key_all_or_nothing_admission`, `loom_concurrency::protocol_primitives_immutable_maximum_race`, `loom_concurrency::loom_cumulative_approval_serializes_concurrent_threshold_crossing`, `loom_concurrency::protocol_primitives_capture_versus_reverse`, `loom_concurrency::protocol_primitives_idempotent_compensation`, `loom_concurrency::loom_approval_attachment_and_pending_reverse_have_one_winner`, `loom_concurrency::loom_recovery_waits_for_acknowledged_publication_projection`, `loom_concurrency::loom_disarmed_drop_guard_is_noop`, `loom_concurrency::receipt_writer_liveness_no_lost_wakeup` |

- Review w2c's wrapper layout and trusted-issuer guards after conversion. Require byte 23 zero, 24-byte prefix, schema digest at [24,88), body digest at [88,152) and disjointness from DSSE and JWS inputs. Re-derive proposed unwind changes for memcmp, key equality and digest loops on the actual harness. The 41 at manifest line 558 belongs to the weights error URN. Keep all five anchor obligations, including fail-closed witness policy, pending batch disposition.
- Check `formal/rust-verification/{kani-public-harnesses,kani-harnesses,crypto-proof-scope}.toml` separately from the runner list. Keep mandatory `public_weights_hash_hex_bytes_determinism_and_shape` and `public_expect_report_data_determinism_and_binding` distinct from the two unproved ASSUME-SHA256 research obligations `public_weights_hash_of_determinism_and_tampering` and `public_expect_report_data_determinism_under_input_change` (1800-second limits). Verify both source hashes per pair after owner edits. Keep quote models explicitly bounded. `formal/rust-verification/creusot-core/Cargo.toml` has only creusot-std as a direct dependency. Preserve body sync.
- For approved unsigned tool output, update `formal/tla/trace/README.md`, `scripts/check-receipt-trace.sh:117,128,144,182` and `scripts/tests/check-receipt-trace-bindings.test.sh` together. Remove observer-key CLI use. Retire `formal/tla/trace/fixtures/{native-conformance-observer-key,trusted-observer-key}.txt` (#2054) once all readers switch. Wave 8 emits `{allow-after-revoke,revocation-good}.ndjson` there. Require closed records, sequence reconciliation, nested receipt verification and explicit unauthenticated origin. Preserve ASSUME-TRACE-OBSERVER for synchronous delivery and field fidelity (P2/P4/P10).

## 4. Plan corrections that apply

[Master](../MASTER-PLAN.md) §§5, 8, 12 and the subsequent B2 ruling govern. Use wrapper v2 except registered external formats, body-only identifiers and independently pinned authority. Preserve the 36 and 39 role checkpoints. B2 adds EconomicAnchor for target 40. Recheck all cross-role refusals against the landed table.

- S-S4. The existing projection at `formal/proof-manifest.toml:679-688` covers sequence and root only. Model both signatures over the canonical checkpoint including receipt_key_log (Receipt log_id, checkpoint_hash, positive u53 tree_size). At issuance require latest witnessed consistent local head. For archives prove that exact historical head in sealed history. Bind grant and revocation to the original delegation digest and log. Convert leaf index to tree size with checked addition of one. Require grant <= p, p < revoke if revoked and p <= artifact anchor in one log. Preserve the separate release branch without a log. Require independent exact artifact inclusion and key-status proofs before archive acceptance.
- B3 per [channel roles](w3e-channel-roles.md). Model reservation as one closed unsigned R with schema chio.channel.reservation.v1 and one canonical C containing R and exactly two ordered bindings (slot, signerId, keyEpoch, signer). Require distinct ids and keys. Require Subject under chio.channel.reservation-payer.v1 and ChannelReservation under chio.channel.reservation-authority.v1 over identical C bytes with distinct wrapper domains. Require both valid with independent state, expiry, sequence and lifecycle fence checks. Existing budget ledger properties cannot discharge this obligation.

## 5. Dependencies and overlaps

- Land w1a wrapper and durable checker correction in `scripts/formal/durable_lifecycle.py:45` with a8y coordination, w1b role verification, w2a/w3s key history, w2c core, w2d treaty, w3a kernel and w3e channel plus persistence changes first. Require durable verification to reconstruct v2 over the canonical body with independent key pin. Carry a1a's retired crypto_floor mirror removal and w2c/w3a receipt mirrors forward without restoring deleted symbols.
- w4-sweep owns `formal/diff-tests/tests/receipt_encoding_diff.rs` and `formal/diff-tests/src/counterexample.rs`, chio-anchor and chio-trace-validate. w5-tooling owns native conformance emission, w6-cli owns observer CLI consumers. Coordinate the trace transition atomically. Wave 8 owns vectors, fixture regeneration and coordinated hash refresh. Last buildable wave owns whole-workspace generation and report review per [cutover-wave-items](cutover-wave-items.md).
- Keep a separate record for each change to generated proof inputs. List deferred gates in the PR. No intermediate runs or manual edits of generated coverage or proof reports.

## 6. Must not change

Preserve bounds, proof residuals, exact theorem and assumption checks, mirror freshness, transport and storage assumptions, the 15-vector receipt floor and every independent denial. No new axioms, sorry, silent filters, vacuous implications, legacy readers or signature-only archive success. Leave vendored Lean, extracted FormalAeneas code and commit-specific `formal/mutation/evidence/*.json` intact. Historical evidence cannot certify this SHA.

## 7. Tests

Add named proof tests under the Lean root above. Include constructed success cases so an always-deny predicate fails review.

- `Proofs/ReceiptArchive.lean` add `archive_witness_accepts`, `missing_either_proof_denies`, `revocation_boundary_denies`, `foreign_log_same_size_and_key_denies`, `substituted_newer_head_denies`, `anchor_before_bound_position_denies`, `leaf_position_overflow_denies`. Check equality at grant and anchor, signature-only versus archive, wrong delegation and missing witnessed head against runtime fixtures.
- `Proofs/ChannelReservation.lean` add `reservation_witness_accepts`, `partial_reservation_denies`, `swapped_slots_deny`, `same_key_denies`, `foreign_payer_or_epoch_denies`, `different_canonical_objects_deny`, `stale_fence_denies`, `resigning_preserves_identity`. Pair with w3e's replay, wrong-role and atomic consumption tests.
- `scripts/tests/check-receipt-trace-bindings.test.sh` add `unsigned_good_trace_projects`, `signed_shape_refused`, `bad_nested_receipt_refused` and `gap_refused`. Retain all four runtime negatives in `formal/tla/trace/negative-registry.toml`. Require the intended failedConjunct and false Apalache evaluation for NoAllowAfterRevoke, MonotoneLog, AttenuationPreserving and RevocationFreshness. A parse failure cannot count.
- No guarded regression test deletion authorized here.

## 8. Acceptance evidence

Build lane only. On the assembled buildable branch after regeneration, run every baseline manifest command and additional lane checks below with the pinned CI tools and workflow trace inputs. Intermediate waves run only independently buildable scoped gates. Preserve the exact SHA, tool revisions, every exit status, executed names, bounds and residuals.

```sh
set -eu
export CHIO_RUST_VERIFICATION_METADATA_ONLY=0
cargo xtask gen proof-coverage --check
./scripts/check-formal-proofs.sh
./scripts/check-aeneas-pilot.sh
./scripts/check-aeneas-production.sh
./scripts/check-aeneas-equivalence.sh
./scripts/tests/aeneas-equivalence.test.sh
./scripts/check-rust-verification-gates.sh
cargo xtask check formal-mirrors
./scripts/run-kani-manifest.sh --lane pr --crate chio-kernel-core
./scripts/run-kani-manifest.sh --lane pr --crate chio-open-market
./scripts/check-adapter-no-bypass.sh
cargo test -p chio-formal-diff-tests
./scripts/check-portable-kernel.sh
./scripts/check-receipt-trace.sh
./scripts/check-distributed-revocation-refinement.sh
./scripts/check-proof-report.sh
./scripts/run-kani-manifest.sh --lane pr
./scripts/run-loom-manifest.sh --lane all
./scripts/tests/check-receipt-trace-bindings.test.sh
python3 scripts/tests/check-durable-lifecycle.test.py --trace target/formal/response-lifecycle/durable-trace.json
./scripts/tests/check-apalache-negative.test.sh
./scripts/check-apalache-negative.sh
python3 scripts/check-security-ci-contract.py
```

Require exit 0 from each, no generated drift or missing mirrors, all root proofs elaborated, no unauthorized assumptions, all ten property rows reconciled, all three Aeneas lanes and their regression tests green, strict Creusot and Kani execution with the two research residuals still disclosed unless independently discharged. Require runner logs matching every accepted entry, no timeouts or skipped models, green differential and portable checks, durable positive and refusal cases and the expected trace counterexamples. Review the final proof report, coverage and lock pins together.

## 9. Unverified

Hold final claims for approved assumption wording and mapping, actual T2-2 projection, channel and archive mirrors and independently reproduced build-lane evidence. Confirm the external unsigned trace API disposition and anchor witness replacement with lead before deleting consumers or changing any obligation. Reconcile the 40-role registry and exact harness count at integration. The baseline inventory is static evidence only.
