# w4-sweep | Anchor, evidence consumers and integration packages

Implementation owner card for the 16 entries assigned to `w4-sweep`. [V] means static source at ARC `2949907fc5c777906839d5e9eb70dc89437fa073` unless another object is given. [R] means a plan or lead decision. [P] marks an implementation proposal. [U] means unverified. No build or devnet result is claimed. Apply section 9 holds only to the affected units.

## 1. Goal

Migrate all 16 packages to the cutover APIs, retaining distinct trust decisions for receipts, checkpoints, operator bindings, evidence transport and chain observations. Prove the consumers reject substituted identities and pass the settlement and formal back-edge runs on the committed stack.

## 2. Branch

Start each unit on `project/pq-cutover` after its dependencies. Use `pq/w4-sweep-1` through `pq/w4-sweep-6`, one author per branch. Split these by the following boundaries. The map's 172 grep hits measure neither test count nor implementation size.

| Unit | Owned packages | Entry conditions |
|---|---|---|
| 1 | chio-anchor | w2e-4 Web3 binding layer, w3a checkpoint and receipt APIs, c7 bindings, S-S4 and operator pins. Coordinate the joint run with w3e-4. |
| 2 | chio-mercury-core, chio-siem | migrated core evidence and kernel, S-S4, a1a/a1b and a7e. |
| 3 | chio-otel-receipt-exporter, otel-genai | kernel receipt store and signer APIs. Migrate the sink first. |
| 4 | chio-security-kernel, chio-trace-validate | w1-sweep, w2-sweep decoy and flow, w3a, signed-event and trace disposition. Separate commits for security and trace. |
| 5 | chio-formal-diff-tests, chio-e2e | unit 1, runtime-core, kernel-core, kernel, guards and WASM guards. E2E can run independently of unit 1. |
| 6 | chio-mcp-adapter-integration, hello-mcp, hello-a2a, hello-acp, hello-tool, cross-provider-policy, chio-three-vendor-example | w4 protocol edges, manifest and provider conformance. Split three-vendor into a final commit after the workflow buyer proof. |

For each row, check the current graph against `crate-migration-order.md`. An unmet normal dependency blocks that package. Do not stack unrelated units on held work. Use the lane's shared lock queue for any dependency edit.

## 3. Files and crates

The source index in `skel-w4-sweep.md` section 2 supplies the per-file mechanical census. Use `plan/tools/codemods/{backend_to_signer,ed25519_predicates,key_hex}.py` on the package in hand. Review every replacement. A KeyId names a key, a `pk1.` value carries key bytes, and a `sig1.` value carries a signature. Leave ordinary digest hex intact. Reject unsigned, duplicate, missing, unpinned and wrong-role keys wherever a signature is required. No signer supplied by an artifact can enlarge the verifier's trust set.

### 3.1 chio-anchor

Root `crates/economy/chio-anchor`. The default feature is web3. Its `kani` and `fuzz` features each imply web3. A no-default-features build alone establishes no coverage.

- [V] `src/lib.rs:156-224`, `src/bundle.rs:70-184`, `src/evm/verification.rs:17-76`. Preserve `chio.anchor-inclusion-proof.v1` and `chio.anchor-proof-bundle.v1` as unsigned containers per `4a714068aa`, `chio-core-types/src/signed_artifact.rs:360-361`. Both signing paths must refuse both ids. Nested receipts, checkpoints and bindings still require verification. Update the functions that build from evidence bundles, direct calls, test fixtures and `src/fuzz.rs` together. At the pin, bundle verification does not take a trust set. The separate a8u layer `49e39fabd0` adds pinned kernel keys. Reconcile that layer by content before converting the pins to KeyIds.
- Use independent trusted inputs for Receipt, Checkpoint and the expected operator under Subject. Before any signature verification, validate the exact IDs and roles against the pinned sets, including the operator of the intended target. Reject a valid signature from an unrelated set member. Resolve actual keys through the role resolver. Check the receipt identity, body, policy context and signed checkpoint, the receipt inclusion path and checkpoint root, checkpoint sequence and tree size, and the signed Web3 binding's key and target scope. Compare the builder's expected operator against its caller's configuration even on self-check. Never derive the expected ID from the object being checked.
- In the checkpoint conversion pair preserve `receipt_key_log` with the Receipt log's `log_id`, `checkpoint_hash` and positive u53 `tree_size`. Verify the exact canonical checkpoint covered by both required signatures. Enforce S-S4 witnessed consistency and seal authorization including delegation log identity. A second log at the same tree size with the same seal key cannot substitute. Retain the distinction between local proof integrity and independently confirmed publication. No advisory report may qualify an absent checkpoint.
- [R c7 section 3.6] `src/evm/{hashing,types,validation,preparation,publication,verification}.rs`, `src/evm.rs`, `src/automation.rs`, `src/lib.rs`. Use the verified operator KeyId bytes directly. Rename the hash helpers to `operator_key_id` and `operator_key_id_hex`. Remove the operator account from the target, the delegate gate, registration call/type and re-exports. The transaction sender pays for publication only. Emit `IChioAnchorRegistry::anchorCall` with operatorKeyId, checkpointSeq, merkleRoot, treeSize. Recompute the c7 typehash and anchor id with ABI encoding. Confirm the intended chain, contract, receipt success and matching event for submitted transactions. Read nonzero `anchoredAt(id)` at a canonical finalized block. Preserve egress limits and block-hash checks. An already recorded id is a distinct outcome from a fresh publish. Contract state supplies a timestamp. Enforce log continuity and conflicting-root refusal locally. Delete `verifyInclusionDetailedForKeyHashCall` at verification.rs:48 and the old root and identity registry lookups. Verify SHA-256 inclusion locally. A valid event alone is insufficient.
- [V] `src/functions.rs:150-237,437-457` embeds receipt-key verification, emits key and signature hex and tests a hand-built v1 wrapper. Require independently trusted Receipt IDs before preparing any items. Replace key and signature hex with signer KeyId and strict signature text, preserve body bytes and supply authenticated resolution at the verifier. Generate signing inputs from the frozen receipt body and wrapper v2. Check serialized byte limits after expansion. Keep the direct-fund-release prohibition. Until the matching Functions consumer and vectors are demonstrated, refuse this lane explicitly. Do not advertise compatible verification.
- [V] `src/discovery.rs:125-133,210-301` accepts an unsigned lane policy. [P] Remove `verify_proof_bundle_with_discovery` and its exports. Keep informational builders only if approved. Require independently pinned bindings and configured target IDs at construction. Local trust policy supplies freshness, pause and lane requirements. A remote healthy descriptor cannot override a local refusal. Coordinate the final API with f2-edge-guards section 3.10 and the docs owner.
- [R] Remove `src/witness/rekor.rs`, public signing helpers, Rekor client variants, exports and the direct `p256` dependency from `Cargo.toml`. Separate `src/batch.rs`, `src/witness.rs` and `src/witness/ots.rs` from the independent Bitcoin proof module. [V] The public batch builder signs with the caller's key at batch.rs:95-105. Gate its deletion on section 9. On an explicit cut, retire the signed batch and batch-only APIs, schema and examples together. Preserve fail-closed semantics of surviving witness policy and the independent `src/bitcoin.rs` OTS path. Never turn an advisory timestamp into positive signature evidence.
- Keep `src/solana.rs:57-95` limited to preparing an external memo and checking supplied record fields (master section 7 row 2). A nonempty transaction signature string is not a verified transaction. No Chio signing or settlement there.

### 3.2 Evidence and telemetry

- `crates/products/chio-mercury-core/src/proof_package.rs:428-480,658-686,1243-1277,1454-1503,1708`. Resolve receipt and checkpoint keys separately before verification. Delete embedded-key verification and hex pin sets. An integrity-only inspection must carry `IntegrityOnly` and `verifier_equivalent=false`, with no authorization or publication claim. If the required verification material is absent, return an incomplete result or error. Only the independently pinned path can assert authenticity. Keep manifest coverage, receipt ordering, query scope and completeness checks. No wrapper registrations for the descriptive Mercury schema tags.
- [V] `derive_proof_package_id` at lines 758-795 hashes the entire serialized Chio bundle into `chioBundleSha256`. Re-signing a nested receipt can therefore change package identity. [P] Freeze a canonical projection with the existing ordered receipt ids and context, ordered signer-bound body references per w2e, canonical checkpoint and transparency references and manifest content references. Resolve nested signed statements recursively before hashing. Exclude signatures, side keys and exact-envelope evidence hashes even through the outer manifest. Sort only existing set-valued fields. Keep exact-byte commitments checked separately. Recompute the dependent inquiry id and export at lines 964-1003. Block the new identity until the producer and verifier agree on one domain and shared vectors.
- `crates/observability/chio-siem/src/{event,alerting,sink_projection,manager}.rs`. Replace the optional hex comparison at event.rs:70 and embedded verification at event.rs:143 and alerting.rs:136,742 with one authenticated receipt result. Check receipt body id, action hash, signer pin, signature, semantics and decision before deriving authorization or paging. Preserve explicitly untrusted audit output for unknown sources. No alerting bypass through routing or retries. Project only the approved redacted signer reference at sink_projection.rs:211. Update exporter tests under `src/exporters/`, OCSF, manager, DLQ and alerting fixtures. Keep a7e transport policy and disclosure limits.
- `crates/observability/chio-otel-receipt-exporter/src/sink.rs:26-37,249-285`, `src/ingress.rs`, and `examples/otel-genai/tests/{support/mod,bidirectional_lookup}.rs`. [P] Require an injected dedicated Receipt signer authorized for trace ingress. Pin its KeyId separately and exclude it from kernel decision trust. Supply no implicit key, generated production fallback or shared kernel seed. Set the body signer from that validated key and sign via the Receipt role. Preserve `TraceObservation`, `DetectOnly`, `Observed`, `decision=None`, store idempotence, tenant isolation, redaction, span limits and shutdown safety. A span's allow string cannot authorize execution. The example pins the same ephemeral signer it provides to the sink and verifies both lookup directions.

### 3.3 Security and trace tools

- `crates/security/chio-security-kernel/src/{lib,tripwire}.rs`. [V] lib.rs:43-44 exports `TripwireEventPublisher`. Its constructor takes a caller-provided backend at tripwire.rs:67-81. A match reaches `append_detection_event` at 559, `append_security_event` at 729 and the signing operation at 737. The control-plane constructor at security.rs:379 is in tests. This distinction matters for a public cut. Remove watermark-only branches with w2-sweep's decoy change. Keep ordinary pre-dispatch denials, missing-context handling, bounded inspection, redaction and explicit receipt failures. Never downgrade a match, outage or unsupported required detector to allow. Preserve the independently signed security observation receipt path at 756-817.
- [P] If the product cut is confirmed, delete the signed producer, its backend parameters and its authenticated ingress interface together. Do not feed unsigned local evidence into an API that previously authenticated event sources. Unavailable required event persistence is explicit and fail-closed. Coordinate the core signed event type, pending row, control-plane verifier and conformance consumers. If retained, stop at the role and body freeze, neither inferred from Receipt nor reachable under arbitrary Subject. The remainder of the package (flow, suspension, containment, freeze, throttle, egress and dispatch revalidation) follows the surviving port contracts and caller pins.
- `crates/tooling/chio-trace-validate/src/{capture,observation,decode,lib,main,report}.rs` and `src/map/revocation.rs`. [V] Caller-supplied keys can reach `RuntimeTraceRecorder::new` at capture.rs:99 and signing at 361, observation.rs:206-227. [R] The role table calls for unsigned tool output. Move the observation to a closed unsigned record with sequence, context and body. Delete the signer, trusted observer flag and authenticity assertions together. Reject the old signed shape. Keep canonical decoding, source ordering, single-trace membership, lineage, epoch, revocation, bounded allocation, ITF and Apalache checks. Use KeyIds for referenced authorities. Verify nested receipts with separately pinned Receipt keys at map/revocation.rs:185. An internally consistent trace is never a trusted execution claim. In w5-tooling, change `chio-conformance/src/native_suite.rs:889` together with the producer fixture. In w6-cli remove observer-key arguments and verification claims. Regenerate formal traces in wave 8. Do not remove a still-consumed registry body without the unsigned-body ruling.

### 3.4 Differential, E2E and integration packages

- `formal/diff-tests/src/counterexample.rs:153-259` and `tests/{anchored_root,anchored_root_tamper,receipt_encoding_diff,regression_formal_receipt_before_allow_c01406cfbbeb}.rs`. Give the counterexample replay independent role keys, agent KeyId and a pinned verifier. Keep the action sequence, receipt-before-allow invariant and failing replay. Exercise real canonical receipt bytes, strict signing encoding, wrapper v2, independently pinned roots and malformed proofs across Rust and SDKs. Update fixture consumers now, leave baseline writes to wave 8.
- `tests/e2e/tests/full_flow.rs:83-932`, `tests/guard_platform_e2e.rs:156-204`. Replace the single test key with explicit kernel role fixtures. Separate capability issuer, delegation subject, Receipt signer and GuardModule signer. Serialize IDs in the request and trust key bytes through the fixture configuration only. Convert all embedded receipt assertions including denial cases into pinned verification. Keep the expired capability, rogue issuer, cascade, budget, native guards, WASM swap and rollback coverage.
- `integrations/mcp-adapter/src/prm.rs:21,43` [P]. Omit the unsupported resource-signing algorithm property from metadata. There is no matching signer in this package. Preserve OAuth, PKCE, header transport, scopes and well-known path. A Chio receipt signature is not a resource-signing capability.
- `examples/{hello-mcp,hello-a2a,hello-acp,hello-tool}/src/lib.rs`. Supply separate Manifest, Capability, Subject and Receipt keys only where required. Replace public-key hex with the exact post-freeze manifest member type, and derive `agent_id` from the subject KeyId. The fixed seeds at hello-a2a:22 and hello-acp:22 leave the binaries. Construct one ephemeral manifest signer per demo and pass its trusted identity through registry construction and execution. Do not generate a different signer on each call. hello-tool:100-101,218-219 uses a server key, preserve the server check separately from agent identity. Maintain transport framing, malformed input refusal and surface-specific receipt semantics.
- `examples/cross-provider-policy/src/lib.rs:321-487`. No mechanical hits. Migrate any changed provider types. Preserve the dry-run-only command, per-provider replay and equality checks with the same provenance exclusions. Never make mismatched verdicts equal by dropping signed semantic fields.
- `examples/chio-3vendor/Cargo.toml`, `src/{commands,main,generate_chio_three_vendor_fixtures}.rs`, `src/lib.rs`. Remove all three pheromone dependencies, transit-policy signing at commands.rs:169-182 and fixture paths at 366-928 including hashes over signatures. Remove their command variants, parser, help and `fixtures/pheromone/`. Separate the surviving buyer/auditor generation from `chio-attest-loopback` before the latter is removed. No release binary may contain the fixture keys at 174,249,371-374,965-977. Generate only under a fixture-scoped test harness with isolated trust. No implicit fixture issuer in the public verification path.
- [R] The workflow carrier remains unsigned. Verify one Subject-signed `chio.workflow.vendor-attestation.v1` per required vendor against independent vendor pins, canonical workflow result digest excluding signatures and sidecars, vendor identity, signer KeyId, expected workflow and capability. Enforce the full required set and thresholds. No any-match acceptance. Keep buyer verification positive and negative before removing the original route. Coordinate `fixtures/{buyer-auditor-proof-package,negative-cases,verification-context,verifier-report,verifier-trust-bundle}.json`, runtime-spine and selective disclosure with wave 8. Retire artifacts of deleted formats, never regenerate them as purportedly authenticated.

## 4. Plan corrections that apply

Master sections 3, 5.1, 5.5, 5.6, 7, 10 and 12 govern. WS1 supplies the closed wrapper suite. WS2 receipt key log and sealing rules supersede the original checkpoint sketch. WS3 uses the quorum cutover. WS4 transport and WS5 opaque handles apply to clients. WS6 uses c3/c4/c7 and the named chain boundaries. WS7 follows the actual merge gates. Ignore superseded unsigned-container deletion instructions in the skeleton. [V] `c18fb537ed` retains both unsigned anchor rows and maps checkpoint statement to Checkpoint and key binding to Subject. Its pending list still assigns security-event to wave 5 and trace to the CLI. The map owns implementation here. Coordinate pending-row changes with the registry owner based on the final live consumer.

## 5. Dependencies and overlaps

1. Unit 1 owns anchor changes and the rerun of **all** chio-settle tests. w3e owns edits to `crates/economy/chio-settle/tests/{runtime_devnet,web3_e2e_qualification}.rs`, c6 owns contract parity and c7 owns ABI. Check that w3e-3 removed the kernel dev edge as planned, or include the migrated kernel. `scripts/qualify-web3-runtime.sh` also invokes control-plane and CLI cases, so its entire release gate remains outstanding until those owners land. Do not substitute a filtered run.
2. The B8 test at this boundary binds the configured bond operator to the verified **bond** offer and finalized vault terms. Independently pin observer and seller. Bind the authenticated hold to the same chain, contract, vault, allocation, denomination and finalized snapshot. No default zero. See `f2-bond-snapshot.md`. A changed immutable operator refuses even during recovery. A local policy-only rotation can confirm an already settled liability under retained historical trust, never redispatch. An anchor timestamp cannot supply any missing hold, operator or settlement evidence.
3. Unit 5 owns all `xtask` tests after chio-formal-diff-tests. w3x owns xtask source. Wave 7 owns cross-runtime parity toolchains. Wave 8 regenerates vectors. A missing SDK or retained stale expected bytes stays a named hold.
4. `chio-security-kernel` has a dev edge to `chio-store-sqlite`. Until w5-store-sqlite lands, run lib and clippy in the committed tree. On the lane only, use a scratch manifest without the later dev edge for the unaffected tests in section 8. Record manifest delta, command, head and counts. No conditional compilation to bypass the edge. w5-store-sqlite reruns every package target on the committed stack.
5. Check deletion Step 1 against `deleted-id-reachability.md`, symbols and external consumers on the candidate head. Keep the original vector and test inventory with the review. w5-tooling owns the anchor_batch conformance cases, metrics registry and active-defense adapters. Wave 7 owns standalone fuzz targets and formal property files. Keep the five anchor proof obligations tracked below. Coordinate schema generator changes with freeze, inventory and public cuts with OQ19, and baseline regeneration with wave 8.

## 6. Must not change

No compatibility reader, feature-gated old protocol, enrollment bypass, fabricated chain result, implied production signer, or promotion of informational observations to verified authority. Retain privacy and resource limits, idempotence and replay controls, independent trust provisioning, exact role separation and all applicable claim boundaries. No modification to CI permissions or external release configuration.

## 7. Tests

The following are required **new tests**, relative to the package root unless named otherwise. For every positive test, mutate one binding while keeping all other inputs valid. A no-op early return does not count as execution.

| File | Tests and expected behavior |
|---|---|
| chio-anchor `tests/integration_smoke.rs` | `binding_signed_by_an_unpinned_key_is_refused`, `empty_trusted_operator_key_set_is_refused`, `operator_key_id_mismatch_is_refused_before_any_signature_is_verified` (count zero signature calls across each retained builder and verifier), `foreign_receipt_log_with_same_size_and_seal_key_is_refused`, `unsigned_anchor_containers_cannot_be_signed`, `discovery_artifact_not_signed_by_the_pinned_operator_cannot_change_the_result`. |
| chio-anchor `src/evm.rs` | `finalized_anchor_matches_signed_checkpoint`, `event_without_finalized_anchor_is_refused`, `same_sequence_different_root_cannot_replace_checkpoint`, `wrong_network_contract_or_tree_size_is_refused`, `reorg_during_anchor_read_is_refused`. Require RPC mock setup to succeed. |
| chio-anchor `src/functions.rs` | `foreign_receipt_refused_before_functions_submission`, `encoded_batch_over_limit_is_refused`. Update `functions_items_carry_the_receipt_signing_wrapper_inputs` to compare independent v2 bytes and retain the fund-release refusal. |
| chio-mercury-core `src/proof_package/tests/completeness.rs` | `hedged_resigning_preserves_package_and_inquiry_ids`, `changed_receipt_order_or_signer_changes_identity`, `missing_checkpoint_coverage_refuses_trusted_result`, `integrity_only_cannot_grant_authority`. |
| chio-siem `tests/alerting_dispatch/authentication.rs` | `self_consistent_unpinned_allow_never_pages`, `detect_only_receipt_never_authorizes`, `trusted_receipt_with_mutated_action_is_refused`. |
| chio-otel-receipt-exporter `tests/otlp_to_receipt.rs` and otel-genai `tests/bidirectional_lookup.rs` | `wrong_role_refused_before_append`, `trace_ingress_cannot_issue_kernel_decisions`, `lookup_verifies_only_the_configured_ingress_key`. |
| chio-security-kernel `tests/adapters.rs` | `tripwire_match_denies_without_event_persistence`, `unsupported_required_detector_refuses_at_load`, `local_observation_cannot_enter_authenticated_ingress`. Maintain dispatch refusal on signer and sink errors. |
| chio-trace-validate `tests/observation_decode.rs`, `tests/projection.rs` | `unsigned_trace_never_reports_authenticated_origin`, `foreign_nested_receipt_refused`, `unsigned_sequence_gap_is_refused`, `signed_observation_shape_is_refused` after disposition. |
| formal/diff-tests `tests/receipt_encoding_diff.rs` | `hedged_receipt_identity_agrees_across_encoders`, `malformed_signature_encoding_refuses_before_key_lookup`. Keep both live subprocess differentials. |
| tests/e2e `tests/full_flow.rs` | `wrong_role_kernel_receipt_is_refused` and `substituted_delegation_subject_is_refused`. Retain the positive allow and independently verified deny flows. |
| integrations/mcp-adapter `tests/prm_resource_metadata.rs` | `unsigned_resource_omits_signing_algorithms`. |
| examples/chio-3vendor `src/commands.rs` | `buyer_requires_each_pinned_vendor_and_threshold`, `duplicate_vendor_and_cross_workflow_replay_are_refused`, `swapped_capability_or_vendor_key_is_refused`, `fixture_signers_cannot_authorize_public_inputs`. |
| examples/hello-mcp, hello-acp, hello-a2a and hello-tool `src/lib.rs` | `foreign_manifest_pin_is_refused` in each applicable registry and `foreign_server_key_is_refused` in hello-tool. Keep cross-provider-policy `run_with_args_validates_full_provider_policy_matrix` and add `mismatched_policy_verdict_is_refused` in its `src/lib.rs`. |
| w3e-owned `crates/economy/chio-settle/tests/web3_e2e_qualification.rs` | `bond_snapshot_matches_verified_offer_and_finalized_terms`, `anchor_cannot_replace_hold_evidence`, `immutable_operator_mismatch_refuses_even_on_recovery`, `historical_confirmation_never_redispatches`. Require the original transaction, exact amount and zero new signing calls on historical recovery. |

### Regression removals and rewrites

- #2054 `crates/economy/chio-anchor/src/evm.rs`: delete the two `prepare_delegate_registration_rejects_*` cases with the API. Replace cases at 440-472 and 1067-1246 for Ed25519, address authorization and registry sequence with operator ID, finalized timestamp and locally enforced consistency tests. Preserve redirect, receipt validation and egress regressions.
- #2054 `crates/economy/chio-anchor/src/automation.rs`: replace `builds_anchor_automation_job_with_delegate` with a permissionless sender case, independently bound to the intended checkpoint.
- #2054 `crates/economy/chio-anchor/src/witness/rekor.rs`, `tests/witness_egress.rs`: delete Rekor unit tests and `rekor_lookup_never_dials_a_redirect_target_outside_the_log`. Preserve applicable OTS egress refusal coverage.
- #2054 `crates/economy/chio-anchor/src/batch.rs`, `tests/witness_refusals.rs`, `src/kani_public_harnesses.rs`: batch-specific removals held. Require an explicit decision on any obsolete harness and a reviewed replacement for the fail-closed witness obligation before changing the proof manifest.
- #2054 `crates/observability/chio-siem/tests/alerting_dispatch/authentication.rs`: a1a owns removal of ignored `pinned_p256_receipt_pages`. Check it is gone. Keep negative classic-encoding rejection.
- #2054 `crates/security/chio-security-kernel/tests/adapters/post_output_watermark.rs`: remove watermark-only cases with the w2-sweep deletion. Preserve ordinary post-output refusal and fail-closed unsupported-config tests.
- #2054 `crates/tooling/chio-trace-validate/tests/observation_decode.rs`: replace signed observer acceptance, untrusted-key and signature tamper tests with unsigned shape, lineage and nested receipt checks after decision. Do not delete the trace reachability tests.

## 8. Acceptance evidence

Run on the authorized build lane only. The following Bash commands are the integrated acceptance after prerequisites. Per-unit runs use only their listed packages. Every command must exit zero. Capture the commit, full logs, named tests and actual counts. No filtered-out mandatory case, silent skip, stale manifest, substitute key or partial matrix clears a gate.

```bash
set -euo pipefail
git rev-parse HEAD
git diff --check
cargo fmt --all -- --check
packages=(
  chio-anchor chio-mercury-core chio-siem
  chio-otel-receipt-exporter otel-genai chio-trace-validate
  chio-formal-diff-tests chio-e2e chio-mcp-adapter-integration
  hello-mcp hello-a2a hello-acp hello-tool cross-provider-policy
  chio-three-vendor-example
)
for package in "${packages[@]}"; do
  cargo build --locked -p "$package" --all-targets
  cargo test --locked -p "$package" --all-targets
  cargo clippy --locked -p "$package" --all-targets -- -D warnings
done
cargo build --locked -p chio-security-kernel --lib
cargo clippy --locked -p chio-security-kernel --lib -- -D warnings
cargo check --locked -p chio-anchor --features fuzz
cargo kani -p chio-anchor --features kani
RUSTFLAGS="--cfg loom" cargo test --locked -p chio-otel-receipt-exporter --test loom_ring_sender_vs_shutdown
cargo test --locked -p chio-e2e --test guard_platform_e2e -- publish_pull_verify_swap_rollback_and_metrics_gate --ignored --exact
cargo test --locked -p xtask --all-targets
python3 scripts/check-self-key-verify.py
python3 scripts/check-security-ci-contract.py
```

Require all five anchor harnesses in `.kani/harnesses.toml`: `public_anchor_emergency_controls_allows_truth_table`, `public_ensure_anchor_operation_allowed_fail_closed`, `public_classify_anchor_lane_invariants`, `public_anchor_indexer_cursor_lag_classification`, `public_evaluate_witness_policy_advisory_fail_closed_model`. If the batch decision changes the last subject, hold until the manifest owner approves the corresponding replacement. A build with no Kani proofs is insufficient. Require nonzero Loom execution and the explicit guard gate to run exactly once.

Security probe only in the scratch manifest described above. At the pin `active_defense_containment`, `adapters` through its watermark submodule, `decoy_argument_port` and `session_throttle_kernel` depend on SQLite. Re-evaluate after the watermark change. Run every additional target freed by it. Run the first command in the scratch copy and the final three on the **committed tree** after w5-store-sqlite.

```bash
set -euo pipefail
cargo test -p chio-security-kernel --lib --test capability_set_suspension --test dispatch_revalidation --test egress_restriction --test issuance_freeze --test session_throttle
# Committed-tree rerun by w5-store-sqlite
cargo build --locked -p chio-security-kernel --all-targets
cargo test --locked -p chio-security-kernel --all-targets
cargo clippy --locked -p chio-security-kernel --all-targets -- -D warnings
```

Settlement ledger closure requires the c6 artifacts, working node dependencies and actual local devnet deployment. [V] At the pin both integration targets can print a skip and return success. Require the tests to fail on missing prerequisites in the qualification lane. Always use a unique output subdirectory because the qualification test clears its output root. Require the complete c5 scenario set (including refund, reorg, bond settlement and expiry) and deployment evidence from this run and inspect the logs for real case execution. A nonempty directory with a partial set fails review. A positive test count alone cannot clear the gate.

```bash
set -euo pipefail
logs=$(mktemp -d)
export CHIO_WEB3_E2E_OUTPUT_DIR="$logs/all-qualification"
(cd contracts && node --input-type=module -e "await import('ethers'); await import('ganache');")
./scripts/check-web3-contract-parity.sh
cargo test --locked -p chio-settle --all-targets -- --nocapture 2>&1 | tee "$logs/all.log"
cargo test --locked -p chio-settle --test runtime_devnet -- --nocapture 2>&1 | tee "$logs/devnet.log"
export CHIO_WEB3_E2E_OUTPUT_DIR="$logs/qualification"
cargo test --locked -p chio-settle --test web3_e2e_qualification -- --nocapture 2>&1 | tee "$logs/qualification.log"
if grep -Ei 'skipping .*devnet|prerequisites are unavailable' "$logs"/*.log; then exit 1; fi
for out in "$logs/all-qualification" "$logs/qualification"; do
  test -s "$out/partner-qualification.json"
  test -d "$out/scenarios"
  for scenario in "$out"/scenarios/*.json; do
    test -s "$scenario"
    python3 -m json.tool "$scenario" >/dev/null
  done
done
```

Do not run the public qualification workflow against the old root and identity codehash configuration. After the CLI, control plane and c6 owners have updated their inputs, the integration lane runs `./scripts/qualify-web3-runtime.sh` on a clean output directory. Record that result separately. Once both SDKs and regenerated vectors are available, require both named live tests and inspect subprocess output for actual calls:

```bash
set -euo pipefail
CHIO_LIVE_SDK_DIFFERENTIAL=1 cargo test --locked -p chio-formal-diff-tests --test receipt_encoding_diff -- live_ --ignored --nocapture
```

Coordinate lock changes with the lock owner. Record the deferred proof-coverage generator in the PR. Wave 9 runs whole-workspace generators, reviews the generated diff and rechecks the security CI contract after all crates build. Never hand-edit coverage. Keep the map ledger open until the corresponding committed rerun succeeds.

## 9. Unverified and decision gates

- **U1.** Reconcile a8u with the actual cutover head. c7, c6, c5 and S-S4 are design dependencies here. The authorized hold source and real verifier interoperability remain unverified. A binding, a timestamp or a complete test fixture alone cannot clear these.
- **U2.** Lead decision required for discovery API disposition, public anchor batch and security-event removals, and final confirmation of unsigned trace migration for external API callers. Current grep evidence establishes public, callable library surfaces and test or fixture consumers in-tree. No deployment claim. The map assigns the code here even where the stale pending list says otherwise.
- **U3.** Confirm the isolated OTEL Receipt signer and the PRM omission. Confirm Mercury identity projection with its evidence producer and freeze the new domain before implementation. No live external Functions verifier was established.
- **U4.** The original core, runtime, SDK, formal and devnet outputs were not built for this authoring pass. Preserve every upstream block and any new test failure in the lane ledger. No merge or release is authorized by this card.
