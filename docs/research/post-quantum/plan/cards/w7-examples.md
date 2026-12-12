# W7 examples and independent consumers

## 1. Goal

Each runnable example exercises the supported signer and verifier contracts using independently provisioned trust. A rejected or unresolved artifact cannot produce a successful demo, an authorized action or a claim of independent verification.

## 2. Branch

Use `pq/w7-examples-N` from the lead-selected `project/pq-cutover` revision for each numbered slice. Keep held consumers separate. Recheck against the integrated head and wave 8 outputs.

## 3. Files and crates

[V] Source checks below use ARC `2949907fc5` unless otherwise marked. [R] Use [the inventory](skel-w7-examples.md) section 2 for the remaining sites and the [migration map](../crate-migration-order.md) for workspace ownership. Paths below start at `examples/` unless qualified. [V] There are 44 directories there. Do not use the skeleton's aggregate site count as a completion check.

### 1. Shell, container and HTTP consumers

- [R] `_shared/hello-http-common.sh:64-83,104-119,142`, `hello-drogon/smoke.sh:61-62,88,100-102`, `hello-fastapi/smoke.sh:47,59`, `hello-trust-control/smoke.sh:102,121-125`. Provision private per-process role directories before service start via `chio key generate --role <ROLE> --out <PATH>`. Use externally enrolled handles where required. Replace raw seeds, single-key flags and the zero subject with actual enrolled identities. Compare the service response against independent issuer pins. Refuse stale enrollment, wrong presenter or missing role before issuing. Clean up private scratch even on errors.
- [R] `docker/mcp_demo_entrypoint.py:24,49-71,187-189,225,256`. Parse actual pk1 text strictly, resolve typed ids separately and match configured Manifest and policy authorities independently. At `istio-ext-authz/00-chio-sidecar-deployment.yaml:106-110,202-204` replace inline signing material and its placeholder with read-only role mounts scoped to the consuming process. No example secret in YAML.
- [V] `hello-receipt-verify/fixtures/minimal-evidence/export-envelope.json` has body schema `chio.evidence_export_commitment.v1`. `receipts.ndjson` contains seq and receipt with no receipt schema field. Use the registered Receipt verifier and verify the export commitment, manifest, lineage, checkpoints and trust separately. [R] Update `verify_artifacts.py:105-109`, `smoke.sh:20,31`, `verifier-trust.json` input contract and tamper checks. Remove reliance on `fixtures/kernel.seed`. Wave 8 replaces public fixture material and removes the obsolete seed together.

### 2. Python process consumers

[V] Migrate every old trusted-kernel flag below to the frozen w6 CLI contract. Keep an independent expected Receipt signer for each process and scenario. Require verified trust and integrity with exact identity and scope before accepting a report. Treat absent pins, stale status, invalid output, timeout and child failure as errors.

- `process-starter/run.py:266`, `postgres-job-swarm/host.py:170`, `mini-swe-recovery/{check_authorization.py:92,qualify.py:232,qualify_native.py:377}`.
- `shared-resource-swarm/{run.py:328,probe_dispatch.py:176,qualify_native.py:160,qualify_ownership.py:160,235}`. Keep the foreign-pin negative case.
- `repository-review/{adaptive/qualification_checks.py:141,adaptive/verification.py:77,review.py:410}`. Replace the private-column read at `adaptive/qualification_checks.py:153` with a controlled sentinel leak test over captured output. Never print the sentinel or query production key material.
- [R] `langchain/run.py:50-53,82-84` uses w7 Python MCP verification against a preconfigured pin. `eval-receipt-ingest/metr/ingest.py:77-84` retains the w2-sweep test-sha256 placeholder only under verify-fixture. Require production refusal and explicit fixture labeling. A matching eval digest never authorizes an action, including in fixture mode.
- [V] Only `agent-commerce-network/{pyproject.toml,uv.lock}` mention NaCl in that folder. Remove the dependency and refresh its own lock after confirming installed-client tests. Route README and matrix updates to the docs owner.

### 3. Network scenarios

- [V] `internet-of-agents-incident-network/orchestrate.py:294`, `services/coordinator.py:31,74` in that folder transport the coordinator seed. Remove this request field and reject attempts to supply it. [R] Update `incident_network/{capabilities.py:30-58,124-175,verify.py:80,103,159}`, `services/{approval.py:32,44,executor.py:119}`, `orchestrate.py:153` and `pyproject.toml`. Keep approver and coordinator custody local to each process. Replace the ad hoc approval with w6-protocol governed approval under the enrolled approver Subject (`c18fb537ed` roles.rs:173). Bind expected subject, request, intent, decision, audience and time, enforce one redemption and reject scope expansion. An incident hash commits to intent only. Never authorize on hash equality, a recomputed digest or an arbitrary signed dictionary.
- [V] `internet-of-agents-web3-network/internet_web3/{capabilities.py:10,28-43,chio_cli.py:70-80,135-142,277-297}` derives identities and inserts hand-signed receipts into SQLite. Replace the writer with actual kernel issuance and verify independently before use. Preserve the history scenario with fresh isolated state. Remove the Python seed writer, deterministic derivation and signature helpers. [R] Replace seed flags throughout `internet_web3/chio_cli.py` and `scenario/lib.sh:25-34,93-127`. Update `internet_web3/verify.py:190-192,268,289,521,527` and `pyproject.toml`. Per w2e, settlement dispatch and execution receipt remain validated unsigned bodies. Neither establishes signing authority. Remove reliance on the retired oracle-conversion signature. Wave 8 owns `app/tests/fixtures/good-bundle/`.
- Both networks use approved SDK or local CLI typed operations. Verify the entire delegation chain against independent roots and revocation status, parent links, time, scope and presenter before use. Reject cycles, missing parents and widened limits. Remove PyNaCl dependencies and refresh affected local locks. Hold any unsupported signing operation until the typed producer exists.

### 4. Rust package consumer

[R] `rust-runtime-consumer/{Cargo.toml,src/main.rs:52-53,89-91,103-123,146,154,176}`. Replace fixed kernel and random agent keys with preprovisioned authorities and a distinct enrolled Subject. Verify each receipt against an independent expected Receipt pin. Preserve durable restart and refusal checks. [V] `xtask/src/rust_packages.rs:199-216` copies this independent workspace and configures an offline bundled registry. Test the copied consumer outside the checkout with matching package versions. Keep registry dependencies and refuse any source-path shortcut.

### 5. Independent comparison

[V] `composed-baseline/src/{scenario.rs:67-81,request.rs:263-273,jose.rs:141-152,receiver.rs:406,outcome_ledger.rs:135,243}`, `tests/receiver_owned_issuer.rs`. [R] Include `Cargo.toml`, `src/bin/run_composed_baseline.rs:202` and the channel, token, record and ledger paths in skeleton section 2. Lead approval at 00:01 ET requires ML-DSA-87 with isolated test keys and separate domains for channel, token, record and outcome. Label the comparison non-JWS in code, report metadata and documentation. Remove EdDSA and JWS conformance claims. Preserve independent receiver-owned issuer policy, peer binding, replay and outcome verification. Exclude comparison keys and domains from Chio trust and production signing. Replace random key hashing for identifiers with the approved non-key id generator. Remeasure both profiles on the same corpora and record fresh measurements before making comparison claims. [V] Keep `.github/workflows/research-workspaces.yml:39` coverage.

## 4. Plan corrections that apply

MASTER-PLAN sections 5.1, 5.2, 5.4, 5.5 and 12 supersede workstreams 1, 2, 4, 5 and 6. Use the registered wrapper and role per id, mandatory trusted issuers, presenter-bound random handles, Dispatch for execution authorization and separate integrity and trust results. Distinguish lowercase hex KeyId from pk1 public text and sig1 signature text. Preserve canonical unsigned body identity across re-signing. No classical fallback, embedded trust, random kernel authority or new example-specific role. The target is 40 after EconomicAnchor, with 39 wrong-role negatives per signed id. `c18fb537ed` is a 39-role checkpoint only.

## 5. Dependencies and overlaps

Wait for w1a/b, w2c, w3a, w3x, affected w5 stores and identity boundaries, w6 CLI and protocol, w7 SDK and w8k provisioning contracts. Sequence final replay after wave 8. Coordinate shared shell edits with a8a and a8h and outcome ledger edits with a8c. Apply the README lock and coverage rules when triggered.

- w1-sweep owns both `guards/` crates. w2-sweep owns `bilateral-invocation` and `reference-swarm`. Require ExemptDsse exact payload type and sorted unique 1..16 independently pinned signer ids without ProofBundleIssuer reuse wherever DSSE applies.
- [V] Hand w2-sweep the additional `reference-swarm/` cases in `process-collect.py:66`, `process-run.py:135,165`, `process_matrix_evidence.py:563-588,662`, `process_native_observation.py:83`, `process_qualification.py:231`, `qualify-process-{authority,matrix,network}.py:164,205,217`. Matrix pins bind capture digest, scenario inventory, execution identity and scenario kernel key. Preserve all four independently.
- w4-sweep owns `hello-{a2a,acp,mcp,tool}`, `otel-genai`, `cross-provider-policy` and `chio-3vendor`. Require pinned Subject vendor attestations over canonical unsigned workflow results with expected workflow, vendor, capability and threshold before D2 teardown. Delete pheromone paths and retain only fixture-scoped generation. [V] `scripts/check-chio-authority-issuance.sh:16` invokes the generator and `xtask/src/fixtures_runtime.rs:287-288` stages verifier.seed. Hand these consumers to their owners before removing inputs.

**N6 handoff to w4-sweep and w4-trust, 00:01 ET.** [V] `chio-3vendor/src/commands.rs:276-277` emits the old disclosure proof. Hold buyer acceptance and fixture replacement until the following are wired and tested together. For N6-eligible receipts the issuer takes the subject KeyId from verified `capability.subject` and covers it in the signed receipt and receipt ID. Never infer a subject or grant presentation privileges on legacy or subjectless receipts. Verify workflow and grant independently, recompute the complete ordered set of whole receipts, verify each Receipt signature and ID, and require exact set and order equality with one common subject. Verify `chio.sd.presentation.v1` under an independent Subject pin for that subject, the expected audience and a verifier-issued nonce bound to a short verifier-controlled validity window. Atomically consume that nonce once in durable replay state before acceptance. Refuse unavailable replay storage.

## 6. Must not change

Preserve replay, denial, expiry, process isolation, transport TLS, offline verification, fixture-only boundaries and independent comparison methodology. Leave `arena/scenarios/` alone. [V] `SCHEMA.md:25` defines rng_seed for deterministic simulation. No baseline, fixture hash, generated manifest or release updates here. No guarded test removals.

## 7. Tests

Add the following cases with real valid controls, a distinct valid foreign signer and isolated temporary stores. Keep named existing tests.

| File under examples/ | Cases |
|---|---|
| `_shared/test_example_consumers.py` | `test_missing_role_fails_before_issue`, `test_zero_subject_refused`, `test_container_wrong_manifest_pin`, `test_process_verifiers_reject_foreign_and_missing_pins` parameterized over every slice 2 caller, `test_no_private_material_in_output`, `test_eval_placeholder_refused_in_production`, `test_matching_eval_digest_grants_no_authority` |
| `hello-receipt-verify/test_verify_artifacts.py` | Keep `test_valid_fixture_writes_and_revalidates_summary`, `test_rejects_manifest_hash_mismatch`, `test_rejects_receipt_lineage_mismatch`, `test_rejects_an_envelope_signer_outside_the_trust_file`. Add `test_untrusted_valid_receipt_refused` |
| `internet-of-agents-incident-network/tests/test_authority.py` | `test_coordinator_rejects_seed_field`, `test_delegation_refuses_cycle_missing_parent_and_widening`, `test_wrong_approver_or_intent_refused`, `test_approval_one_winner_under_race`, `test_matching_intent_hash_without_valid_approval_refused` |
| `internet-of-agents-web3-network/tests/test_chio_cli.py` | Keep `test_run_chio_records_portable_command_name`. Add `test_kernel_history_verifies_offline`, `test_wrong_issuer_and_tampered_receipt_refused`, `test_unsigned_dispatch_never_authorizes` |
| `rust-runtime-consumer/src/main.rs` | `missing_role_refused`, `valid_foreign_receipt_refused`, `restart_retains_authorized_identity` |
| `composed-baseline/tests/receiver_owned_issuer.rs` | Keep `receiver_owned_issuer_admits_and_caller_cannot_remint_a_spent_token`. Add `channel_signature_cannot_sign_outcome`, `resigning_does_not_reset_replay`, `comparison_rejects_foreign_keys_and_jws` |
| `chio-3vendor/src/commands.rs` (w4-sweep handoff) | `n6_accepts_complete_ordered_verified_receipts_once`, `n6_rejects_missing_or_mixed_subject_and_changed_receipt_id`, `n6_rejects_duplicates_subsets_and_reordering`, `n6_rejects_foreign_subject_pin_wrong_audience_invalid_grant_or_workflow`, `n6_nonce_expires_and_survives_race_and_restart` |

## 8. Acceptance evidence

Build lane only, from the integrated root with provisioned test identities, pinned CLI, SDK and each corresponding Python environment. Run each slice separately. Require zero exit, positive executed counts, named cases and expected refusals. Syntax checks alone do not certify smokes.

```bash
set -eu
for script in examples/_shared/hello-http-common.sh examples/hello-{drogon,fastapi,trust-control,receipt-verify}/smoke.sh examples/internet-of-agents-web3-network/scenario/lib.sh; do
  bash -n "$script"
done
python3 -m unittest discover -v -s examples/_shared -p test_example_consumers.py
(cd examples/hello-receipt-verify && python3 -m unittest -v test_verify_artifacts)
(cd examples/internet-of-agents-incident-network && python3 -m unittest discover -v -s tests)
(cd examples/internet-of-agents-web3-network && python3 -m unittest discover -v -s tests)
(cd examples/internet-of-agents-incident-network && for script in scenario/0[1-6]-*.sh; do bash "$script"; done)
(cd examples/internet-of-agents-web3-network && bash scenario/01-web3-service-order.sh --artifact-dir "${WEB3_SCRATCH:?}")
for demo in hello-drogon hello-fastapi hello-trust-control hello-receipt-verify; do
  bash "examples/$demo/smoke.sh"
done
```

Require all six incident scripts to report success including the expected rejection cases and offline review. The local Web3 bundle must verify without external promotion or chain operations.

For the package owner and, separately, the approved comparison lane, use fresh absolute scratch paths. The preview must report clean source and a bundled index, then run offline outside the source tree with no state reuse. [V] Require the JSON at `rust-runtime-consumer/src/main.rs:220-221` to report allowed, denied and restart_replayed_original true, receipts_verified 3 and tool_effects 1.

```bash
set -eu
cargo xtask release rust-preview --out "${PREVIEW_OUT:?}"
(cd "$PREVIEW_OUT/consumer" && cargo generate-lockfile --offline && cargo test --offline --locked && cargo run --locked --offline -- "${PRIVATE_STATE:?}")
cargo test --locked --manifest-path examples/composed-baseline/Cargo.toml --all-targets
cargo run --locked --release --manifest-path examples/composed-baseline/Cargo.toml --bin run-composed-baseline -- --work-dir "${COMPARISON_WORK:?}" --out "${COMPARISON_REPORT:?}" --calls "${CALLS:?}" --warmup "${WARMUP:?}"
```

Require a fresh ML-DSA-87 non-JWS report with both profiles, unchanged corpus coverage, checked denial outcomes and nonempty measurements. Record positive call count, warmup count, machine, configuration and input hashes. Require w4-sweep's `cargo test --locked -p chio-three-vendor-example n6_` receipt for all five cases with one winner across competing nonce redemptions, rejection after restart, and refusal of legacy and subjectless receipts.

Record exact head, environment, command exits, per-case counts and negative outcomes. Require actual process and network scenario replay against the integrated verifier, cross-role registry matrix and final fixture replay. Record missing dependencies as holds. Local package assembly confers no publication authority.

## 9. Unverified

The comparison format is approved. Fresh benchmark evidence and the coordinated N6 acceptance tests remain outstanding. Confirm SDK coverage, final CLI flags, local package versions, installed-client dependency behavior, CI invocation of the preview, individual smoke prerequisites and live replay on the selected head. The original receipt insertion and copied package paths establish no successful verification. The skeleton's no-hit directories require a final transitive client check, especially cognition-market-pilot. Confirm the retiring relay writer and member lock disposition with w4-sweep and wave 8. No build, live scenario or regenerated fixture evidence is claimed here.
