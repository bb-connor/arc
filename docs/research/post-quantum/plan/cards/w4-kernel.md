# W4-kernel: process custody, runtime admission and buyer evidence

Wave 4, proposed WS3. Two crates, 111 map hits. Split into three review units. The map estimate is M. Custody, durable replay and cross-crate evidence checks make the full change L. Evidence below is source review, not runtime acceptance. Main baseline `2949907fc5`, independent inputs `9fafb58834` (a8r), `9897f9d648` (36-role checkpoint) and candidate `da59ace017` (39 roles, source review only). Recheck their integration before editing.

## 1. Goal

A durable process can delegate without generating a private key or persisting one in SQLite. Launch attribution, runtime trust, treaty epochs and buyer receipts verify only under independently provisioned keys for the required role. **Destructive admission remains refused with `DestructiveAdmissionGateUnavailable` until a separately reviewed replacement lands** (OQ 19). This card grants no exception, including for a valid lease, prior operation, signed governance receipt or a previously accepted pheromone policy.

## 2. Branch

Use `pq/w4-kernel-1` (process), `pq/w4-kernel-2` (runtime denial and configuration), and `pq/w4-kernel-3` (treaty and buyer). Each uses the lead's current `project/pq-cutover` tip. Unit 3 follows 2. Units 2 and 3 share one runtime owner and integrate together if either leaves that crate uncompilable. Land unit 1 independently after its custody decisions. No separate frontend, CLI or runtime-wrapper implementation belongs to this card.

## 3. Files and crates

Paths below are relative to `crates/kernel/chio-process` (P) and `crates/kernel/chio-runtime-core` (R). Use `skel-w4-kernel.md` section 2 for the per-file inventory. Run the committed `plan/tools/codemods/{backend_to_signer,ed25519_predicates,key_hex}.py` only on these two crates where applicable. Review each hunk. A mechanical signer rewrite does not establish authority.

### 3.1 Unit 1, P

**Custody and replay.** On the pinned tree `src/store/children.rs:19-49,117-136` reads and inserts delegation seeds and generates a child key. `src/store/prepared.rs:55-59` reloads a seed. `src/store.sql:43-46` defines their table.

- Replace keypair-taking APIs in `src/registry.rs:90-115`, `src/store/children.rs` and `src/store/prepared.rs` with a host-injected, scoped signing provider. A process binding includes the trusted runtime namespace, process ID and enrolled Subject KeyId. Resolve only after verifying the persisted process and its running state. Expose a restricted signing operation, never an exportable private key, an arbitrary caller-selected path or a generic raw-sign callback.
- F9 requires provisioned role keys. Proposed allocation pending B1: the host selects distinct preprovisioned Subject keys through w8k RoleSeedDirectory instances, one per assigned identity. The store keeps public IDs and an allocation binding only. Resolve the parent Subject for the `chio.delegation-link.v1` hop. Bind an independently assigned child Subject to the new capability. The issuer remains the configured Capability signer for `chio.capability.v1`. Refuse missing, mismatched, inactive, exhausted, aliased or unexpectedly rotated keys before attachment. Never reuse one Subject for all children or derive a seed from a process ID.
- Keep the current immediate transaction, parent checks, request hash, sequence bound, child attachment, budget accounting and work insert atomic. Resolve a replay by the original request and binding before assigning a new identity. A conflicting retry fails. In prepared invocation replay retain the exact stored blob and verify its digest and binding. Do not re-sign or recompute a different blob on retry. A retained object cannot authorize new work after rotation. If identity provisioning cannot be made idempotent under abort and restart, hold unit 1.
- Delete the seed table definition and all secret reads and writes. At `src/store.rs:21,45-70,294` bump the journal version and preserve the pre-mutation namespace, kernel and authority checks. Refuse an old untrusted or unversioned store without modifying it. The lead requires a one-way cleanup removing `process_delegation_keys` including `seed_hex` in previously created stores. Perform that destructive schema step only on an explicitly identified, authorized store, with no read, import or fallback to the old secret. Do not turn an old binding into a new one. Distinguish SQL schema removal from physical media sanitization, including WAL and backups. No operator data is to be touched in implementation tests.
- Add `tests/no_seed_or_secret_column_in_any_store_schema_or_migration.rs` as the gate driver. Enumerate tracked store schema and migration inputs in the map's store owners, including embedded Rust DDL, report each inspected path and refuse empty coverage. Check column definitions and writes, allowing only the one-way removal of the obsolete table. Use disposable databases and inspect `sqlite_schema` and `pragma_table_xinfo` after clean initialization and cleanup. Include synthetic forbidden-column and missed-input controls. The real key directory belongs outside the store.

**Capability and launch.**

- `src/lib.rs:242-263,685-717`: replace both embedded-key checks. Verify issuer pin, direct delegation and every earlier link through the kernel's role-aware path. A delegator must match the trusted parent Subject, the final delegatee the child Subject. Preserve parent ID, prefix, scope, time, aggregate limit and sibling-share checks. Compare a validated chain by canonical hop identities, excluding randomized signatures. Reverify all signatures before comparing identities. Preserve request or blob digests whose purpose is exact retained bytes.
- `src/store.rs:117,158,319` and `src/store/children.rs:272`: replace whole-token identity comparisons with the same verified canonical capability body digest that the kernel supplies in `ToolInvocationContext`. Align the CLI connection binding at `provision.rs:362`. A re-signed identical body must match after independent verification, a changed body must fail even under a valid key.
- `src/lib.rs:368,477`, `src/mailboxes/mod.rs:71`, `src/registry.rs:69`, `src/store.rs:159`, `src/store/children.rs:271`: use the kernel binding format for identity (KeyId). Use canonical `pk1.` only where the consumer must decode a key. Refuse an alternate encoding. Recheck SQLite, protocol, mailbox and worker limits with fully populated ML-DSA fixtures. Keep existing bounds unless an independently reviewed bound change is required.
- `src/container_launch.rs:98-161`: apply `f2-cli-operator-config.md` section 3.2. Envelope `{record,signer,signature}`, signer KeyId under Receipt. Validate the closed body and state shape, resolve the expected host Receipt key and verify the signed body. Compute `LaunchRef.record_sha256` as lowercase SHA-256 hex of `"chio.process.container-launch.body-digest.v1" || 0x00 || JCS(record)`. Two valid randomized signatures yield one reference. Do not use a valid digest as proof of a signature.
- A decoded `WorkerProfile` is ordinary data. On the baseline `worker_profile()` checks only enforcement state and `src/lib.rs:205-215` accepts an ID and inserts the supplied profile. Bind only a verified launch for the expected running process, container and current attempt. Derive the profile from a private verified value, reject a mismatched or stale attempt before changing the binding and clear it when that attempt ends. Keep a stale cleanup from clearing a newer binding. The scoped CLI caller at `crates/products/chio-cli/src/cli/process_host/runner/container.rs:627-630,700-705` currently signs before binding. This read does not establish a caller-controlled path in production.

### 3.2 Unit 2, R

**00:51 ET hold.** Preserve both existing policy calls pending the [W1x classification review](w1x-pheromone-transit-deletion.md). The isolated `5a9476f553` local predicate accepts an unclassified false bundle. Keep treaties closed, retain both destructive vetoes and require independent verifier policy before admitting any routine local path. No deletion or integration.

**Refusal during the cut, after approval.** Replace both uses of `evaluate_runtime_pheromone_policy` with the same closed admission rule. Removing just the call sites would leave a path to success.

1. In `src/admission/preparation.rs:34-48,174-258`, apply the refusal in the shared loader used by direct and preloaded admission after verified request and host binding, before issuing prepared material, reserving resources or updating a floor. Refuse every destructive bundle, even with a lease and governance receipt present. Validate destructive classification against the trusted action and treaty context when applicable. A conflicting non-destructive flag, unknown class or missing required classification cannot downgrade an action. Require a separately authenticated exact routine classification for the positive local control.
2. In `src/admission_hook.rs:394,445-454,523` and `src/admission_hook/operation_owned.rs:98,194,281`, reapply the rule to the authoritative reloaded bundle and verified action before pre-dispatch acceptance. The a8r branch moves the policy call to about line 461. Reject stale prepared state, changed classification, missing provenance and old material rather than reconstructing permission from receipt metadata. Require no tool invocation.
3. Guard both commit and resume in `src/admission/operation_owned.rs:20,82,109` before any trust-floor or treaty-authority mutation. Do not change the custody of an already consumed resource, erase a durable claim, release a post-dispatch lease or fabricate a fresh Allow during recovery. Preserve exact prior-outcome retrieval where it cannot dispatch. The typed refusal maps consistently to a denied report or the existing kernel refusal boundary. Prove the diagnostic through a typed value or stable code, never a substring match.
4. Delete `src/pheromone_policy.rs`, associated inputs, loaders, setters, body members and hash helpers in `src/{types,schema,serde_io,admission,admission_hook,hash,lib}.rs` and the related prepared-material and receipt metadata. Remove the stale input projections at `src/admission_hook/preparation.rs:212`, the policy deadlines at `src/admission_hook/dispatch_validity.rs:26-63` and the retired report validation in `src/validation/common.rs`. Preserve the remaining trust, treaty and signer deadlines. Update `src/admission/preparation/tests{.rs,/trust.rs}`, `tests/support/runtime_admission.rs`, `tests/runtime_admission/{preparation,request_preparation}.rs` and `tests/runtime_admission/operation_owned/combined/{epoch_ordering,native_validity}.rs` (#2054) to test those independent deadlines with surviving evidence. Remove `chio.runtime.pheromone-policy.v1`, `chio.runtime.peer-weights.v1`, `chio.pheromone.query-report.v1` and the unsigned policy decision from active runtime production. Refuse retired fields at wire boundaries. The shared freeze owns receipt schema removal. Keep independent treaty, swarm, trust-floor and lease custody enforcement.
5. Keep underlying replay regression coverage executable despite the front-door denial. Exercise contention, process loss and consumed-resource behavior at the store or participant boundary with no production bypass. Preserve the typed a8aj assertions. An earlier gate refusal is insufficient evidence that the replay store refused reuse.

**Trust and reports.**

- Preserve the a8r nonempty `RuntimeVerifierConfiguration` constructor and private fields. In `src/admission.rs:46-116` select the active configured OperatorConfig key by verifier and signer KeyId before verifying `chio.runtime.verifier-trust-bundle.v1`. Reject caller keys, mismatched IDs, stale pins, wrong roles and missing configuration for any supplied artifact. Refuse unknown and obsolete `keyId` or `signerKey` members. Preserve issue/expiry, context, bundle, version, predecessor and persisted compare-and-swap checks including dispatch revalidation.
- `src/hash.rs:44-50`: SHA-256 of `"chio.runtime.verifier-trust-bundle.body-digest.v1" || 0x00 || JCS(body)` is the identity for the floor and predecessor. No signature-dependent rollback key. Require 1 to 16 unique revocation root KeyIds per section 3.5 of f2-cli. Baseline `admission.rs:101` checks only nonemptiness. See B2 before claiming authority verification.
- `src/serde_io.rs:108-148`, `src/types.rs:475-501`, `src/schema.rs:10,629`, `src/lib.rs`: remove the report's `SignedExportPayload` implementation, signed alias, signer, signed parser, signed serializer and verifier. Preserve the ordinary report used by `src/admission.rs:37` and its diagnostic serializer. Under the surviving-body rule `chio.runtime.admission-report.v1` becomes unsigned-body. Require registry agreement and refusal at every signing entry point. See B3. No report boolean constitutes authority.

### 3.3 Unit 3, R

- `src/treaty_epoch.rs:15-47`, `src/treaty_epoch/update.rs:44-126`, `src/store/sqlite/treaty_epochs.rs` and `src/store/sqlite/treaty_epochs/{storage,authorization}.rs`: use OperatorConfig for `chio.treaty-epoch.v1` per `9897f9d648`. Pin independently by verifier and treaty. Verify prior to constructing the private verified update, including after DB reload. Keep strictly linked positive u53 sequence, previous body digest, validity interval, participant uniqueness by kernel ID, KeyId and ladder digest, bounded input before decoding, and exact scope matching. Test 64 participants, 65 refused and the 1 MiB byte limit. No epoch signer may be inferred from the record. Preserve the frozen body hash definition consistently in storage, authorization and consumers. B4 gates wire changes.
- `src/treaty.rs:248-250`, `src/admission_hook/{dsse,treaty_evidence}.rs`, `src/buyer/strict_dsse.rs:103,140-180`: require exactly two distinct independently pinned ExemptDsse identities matching the exact treaty participants and verifier bundle. Use the dedicated participant keys in canonical public-key text where keys are carried. Verify both signatures with w2d's bilateral verifier, binding the expected subject, treaty, context, lineage, governance references and evidence. Neither Receipt nor FederationIdentity is an alternate bilateral key. A treaty scope is authenticated by the current verified epoch and exact binding, never by a new signature on the scope.
- `src/buyer/proof_package.rs:252-285,365-395`: require the authorized Receipt signer for the expected kernel from independently trusted buyer context in both receipt lookups. Verify the exact wire-to-parsed round trip and signature before releasing a receipt or DSSE subject. Keep proof-of-bytes commitments distinct from body identity. Test a valid foreign receipt whose package hash matches its own bytes. It must fail.
- D2 workflow consumption follows w3-sweep's `chio.workflow.vendor-attestation.v1` design. Require every configured vendor obligation and threshold, distinct pinned Subject identities and exact workflow, capability and canonical result binding without signature or sidecar bytes in the result. Do not delete the old path until positive and negative buyer-path evidence is recorded. No dual reader. The active Swarm ID is `chio.swarm.route-plan-receipt.v1` at `9897f9d648`. Its separate `-signature.v1` ID is deleted. Preserve real route verification and correct the skeleton's stale test disposition.

## 4. Plan corrections that apply

The map assigns these crates to wave 4, including the tests labeled wave 3 in f2-cli. Follow `cutover-wave-items.md` on F9, the process store cleanup, pheromone order and destructive refusal. The 39-role B3 checkpoint adds channel roles to the 36-role checkpoint. B2 separately adds EconomicAnchor for a 40-role target. Both source checkpoints map the launch, delegation, capability, trust bundle, epoch and route-plan receipt to the same six assignments. Reclassify the admission report as unsigned-body under the 23:43 ET ruling, subject to the issuer check in B3 below. Apply the w1a rule for unresolved signers: absent and wrong-role pins yield `UnresolvedSigner { role }` before any verifier invocation. A bad signature under a resolved key remains a distinct failure. Apply exact encoded length, expected label, canonical unpadded base64url and trailing bits, decoded length and key validity in that order.

The replacement destructive approval is a separate tranche 2 dependency, never enabled here. It requires GovernanceAuthority over the admission bundle body digest, closed action class, runtime KeyId audience, issuance and expiry within 15 minutes, 30 seconds not-before skew only, and a single-use nonce durable before grant. Require crash-before and crash-after write tests and separate owner disposition on OQ 22. No permission follows from design approval alone.

## 5. Dependencies and overlaps

- Unit 1 depends on migrated cage-plan, core-types, kernel, manifest and security-types. w6-cli owns the process host call sites in `provision.rs:228,362-369`, `native_broker.rs:102`, `native_broker/preparation.rs:130`, `runner/container.rs:627-705` and `runner/journal.rs:93` beneath `crates/products/chio-cli/src/cli/process_host/`. Pass constrained role providers and verified launch evidence. Retain exact artifact digests only for byte commitments.
- Units 2 and 3 depend on migrated core-types, kernel, security-types, attest-buyer-core, federation, runtime-proof-parity, sqlite-file-identity, swarm-authority, weights and workflow with `work`. Require w1x, w2d, a8r-equivalent safeguards and the shared receipt freeze. w4-trust owns attest-buyer. w5-sweep removes stale builders, report signing exports and harness signers from chio-runtime and chio-runtime-harness. w6-cli removes the three runtime policy, weight and query-report signers. w3x and w8 own their vectors and regeneration.
- Both crates have a dev edge to w5-store-sqlite. Follow amended map rule 4 and the deferred target ledger. No frontier assertion based on a probe alone. Never edit another owner's files to make an interim build pass.

## 6. Must not change

Preserve envelope bounds, canonical decoding, verifier-owned trust, transaction atomicity, activation windows, authorization lineage, child attenuation, budgets, recovery fencing, replay and terminal outcome semantics. No new role, legacy parser, empty key fallback, trusted report flag, generated production identity, implicit destructive approval, extra migration reader or unauthenticated persisted state. No signing seed in a database, journal payload, receipt, trace or diagnostic.

## 7. Tests

| Location | Required checks |
|---|---|
| P `tests/child_submission.rs`, `tests/worker_protocol.rs` | `child_signer_pin_mismatch_is_refused`, `child_key_exhaustion_leaves_no_attachment`, `concurrent_children_cannot_share_subject`, `retry_reuses_prepared_bytes_without_resigning`. Check missing and rotated signer, changed request, invalid earlier hop, invalid last link, changed scope and share overflow. |
| P `src/store/schema_bounds_tests.rs`, `tests/no_seed_or_secret_column_in_any_store_schema_or_migration.rs` | `no_seed_column_in_the_process_store`, `no_seed_or_secret_column_in_any_store_schema_or_migration`, `untrusted_journal_is_unchanged_on_refusal`. Scan the catalog and assert no raw test seed was written. |
| P `src/container_launch_tests.rs` | All five f2-cli section 3.2(g) vectors, `unverified_profile_cannot_bind`, `launch_attempt_mismatch_preserves_current_binding`, `stale_clear_cannot_remove_newer_launch`. Test a valid fully enforced launch as the positive control. |
| R `src/admission/preparation/tests/pheromone_policy.rs` (#2054) | Replace obsolete tests with `destructive_admission_without_a_gate_is_refused` and non-destructive control in `tests/destructive_gate.rs` under the same preparation module. Include complete lease and governance evidence, invalid downgrade, stale signed policy input and missing required classification. |
| R `tests/runtime_admission/operation_owned.rs`, `tests/runtime_admission/operation_owned/combined/{contention,crash}.rs` | `destructive_resume_and_revalidation_are_refused_before_dispatch`, `unavailable_gate_cannot_advance_trust_floor`. Assert unchanged claim history, no extra dispatch, zero new lease consumption. Preserve distinct lower-level replay assertions and crash cuts. |
| R `tests/runtime_admission/preparation_tests.rs` (#2054) | Replace `signed_runtime_admission_report_detects_tampering` with `unsigned_admission_report_cannot_authorize_or_be_signed`. Retain unsigned round trip and reject a supplied signature. Run every f2-cli section 3.5(g) vector plus mismatched and duplicate roots and stale configured operator. |
| R `src/treaty_epoch/update.rs`, `tests/runtime_treaty.rs` | `operator_config_signs_the_treaty_epoch`, `receipt_and_capability_roles_refuse_the_treaty_epoch`, `epoch_rejects_duplicate_participant_key`, `epoch_pin_swap_and_rollback_are_refused_on_reload`. Test exact limit and over-limit, cache hit and canonical re-sign. |
| R `tests/runtime_buyer_review.rs` (#2054), `tests/runtime_admission.rs` | `buyer_rejects_foreign_receipt_with_matching_wire_hash`, `bilateral_requires_two_distinct_exempt_dsse_pins` plus wrong subject, participant swap, missing vendor, bad vendor threshold and valid buyer controls. Replace deleted BBS and workflow fixtures only after w3-sweep evidence. |

### Runtime policy selector review on the Phase A base

W4C verified [draft #2092](https://github.com/bb-connor/arc/pull/2092) at `c7e2f251db150b88f406be63d3ee51bf01d170d9` against its parent `2949907fc5`. The sole change in `ci-gates/runtime.toml:74-75` replaces two missing integration targets with `--lib`. The CLI selector, filters and all other bytes are unchanged. Do not import unrelated expiry changes from the earlier combined branch.

In `crates/kernel/chio-runtime-core/src`, the library loads `admission::preparation::tests` under `cfg(test)`. Require these exact matches on this base.

- `pheromone_policy.rs:138` in the tests directory supplies `chio_native_runtime_policy_material_emits_chio_decision`.
- `trust.rs:362,437,528,671` in the same directory supplies `runtime_trust_floor_rejects_rollback_after_restart`, `runtime_trust_floor_rejects_same_version_conflict_without_advancing_state`, `runtime_trust_floor_commit_propagates_store_error` and `runtime_trust_floor_store_reads_existing_json_and_normalizes_on_write`.

Static selection passed. W4D reports negative-only exit 0 in 455 seconds. The runner suppresses individual counts, so exact runtime counts remain unverified. The runner rejects zero matches (`xtask/src/fixtures.rs:831-857`). Full policy acceptance separately requires schema checks and the runtime spine (`xtask/src/fixtures_runtime.rs:705-726`). Reconcile selectors again when the Wave 4 pheromone cut changes the policy surface.

### Runtime spine coverage HOLD, 01:03 ET

W4C verified [draft #2100](https://github.com/bb-connor/arc/pull/2100) at `c9e55d2663c290e71fd9cb1ae1da46cec05155ef` on `2949907fc5`. The manifest parses identically. All five negative-only selectors have active definitions on Unix. The retired CLI parser refuses both commands. W4D queued spine negative-only then proof parity all, which includes spine all. Keep this pin separate from the lead's follow-up.

| Coverage | Independent findings and required evidence |
|---|---|
| Request binding | The active library regression changes only the argument digest from repeated a to repeated d, requires rejected `request_binding_mismatch` and no verifier floor. Preserve it outside the retiring pheromone module. The integration target does not mount the old preparation file. |
| Report and advisory | The standalone CLI is retired. The operation-owned report still exists at `src/admission/operation_owned.rs:109–139`. Assert accepted report, schema, admission ID, destructive flag and matching observe-only advisory in the report and signed receipt. Schema probes rejected explicit false in the top-level advisory but accepted its omission, missing metadata fields and nested false. Synthetic kernel `observe_only` is a different field. |
| Store and floor | `layered_store_keeps_trust_floor_separate_from_admission_state` checks one bundle, no inline trust floors or consumed lease IDs, one separate floor entry and rollback on reopen. The v1 store schema still requires `consumedLeaseIds`. A shape probe with the actual bundle failed on precisely that property. Reconcile the schema and check produced bytes. Retain the advanced-floor dispatch refusal. |
| Retry and separate reuse | Exact retry and restart return the same canonical receipt with unchanged history and one invocation. A separate operation must fail against a committed lease. Combined crash and contention tests share all three resources. Isolate the lease as the only collision, assert the resource conflict, no further invocation and unchanged custody. Exercise release before dispatch separately. |
| W1x | At `69d8535314` the local predicate refuses unclassified bundles. W4C's unchanged predicate with field stubs passed the veto and unclassified tests. Binding rejection remains before classification. The old qualified receipt selector disappears and combined dispatch still expects Allow. Replace selectors and retain equivalent lower-level custody and signed evidence controls before integration. An earlier denial cannot establish replay or floor coverage. |

## 8. Acceptance evidence

Record exact commit, dependency SHAs, build-lane log, command exits and executed test counts. No Mac builds. Wave 4 committed-tree checks on the worker lane:

```sh
git diff --check
cargo fmt --all -- --check
cargo check --locked -p chio-process -p chio-runtime-core --lib --all-features
cargo clippy --locked -p chio-process -p chio-runtime-core --lib --all-features -- -D warnings
python3 scripts/check-pq-cutover-frontier.py validate
```

These scoped searches must each exit 1 (no match). Exit above 1 is an error. Review all residual `Keypair`, `to_hex` and `from_hex` hits by type and test boundary. KeyId text remains legal.

```sh
git grep -nE 'verify_integrity_embedded_key|SigningBackend|Ed25519Backend|ed25519_bytes|is_weak_ed25519' HEAD -- crates/kernel/chio-process/src crates/kernel/chio-runtime-core/src
git grep -nE 'sign_runtime_admission_report|verify_signed_runtime_admission_report|SignedRuntimeAdmissionReport|evaluate_runtime_pheromone_policy' HEAD -- crates/kernel/chio-runtime-core/src
git grep -nE 'seed_hex|process_delegation_keys|Keypair::generate' HEAD -- crates/kernel/chio-process/src/store.sql crates/kernel/chio-process/src/store/children.rs crates/kernel/chio-process/src/store/prepared.rs
```

Before running tests, use current Cargo metadata to enumerate every target and feature. As a baseline, P has 15 integration targets and 3 examples, R has 15 integration targets and the `cross_boundary_admission` bench. Add the new store gate target. Record the exact deferred names and probe results in `crate-migration-order.md`. The w5-store-sqlite owner reruns all in the committed tree after its edge lands:

```sh
cargo test --locked -p chio-process -p chio-runtime-core
cargo test --locked -p chio-process -p chio-runtime-core --all-features --all-targets
cargo test --locked -p chio-process -p chio-runtime-core --all-features --doc
cargo clippy --locked -p chio-process -p chio-runtime-core --all-features --all-targets -- -D warnings
bash scripts/check-chio-live-treaty-buyer-closure.sh --matrix-only
bash scripts/check-chio-live-treaty-buyer-closure.sh --runtime-only
```

Run the tests named in section 7 with nonzero execution counts. Include the following feature-specific runs:

```sh
cargo test --locked -p chio-process --features worker-server
cargo test --locked -p chio-process --features mailboxes
cargo test --locked -p chio-runtime-core --features work
```

Verify the replay diagnostic at its own boundary, not through an unrelated early denial. Mark ledger rows cleared only on passing exact-SHA results.

## 9. Unverified and held decisions

- **B1, child custody.** Lead requires independent preprovisioned per-process role directories. Verify allocation with w8k and the CLI owner. A single directory with one `subject.seed` is insufficient. Confirm one-way secret cleanup ownership and the journal-version boundary before touching any existing store.
- **B2, revocation roots.** Lead requires independent roots. Compare the exact unique set to independently configured revocation authorities for this verifier and authenticate the referenced checkpoint under that policy. If no trusted source exists, refuse rather than credit a nonempty array. Require integrated F9 verification evidence before releasing that path.
- **B3, admission report.** Lead 23:43 ET approves unsigned diagnostics absent a production issuer. The scoped baseline search for `sign_runtime_admission_report(` in runtime-core, CLI and control-plane source found only the definition at `src/serde_io.rs:114`. Repeat against the integrated parent and inspect re-exports and indirect uses. If an active issuer exists, hold removal and escalate with the caller. Otherwise remove the D1 signing surface and retain the live body. Confirm `unsigned-body` in the registry, spec and removal inventory before clearing the pending entry. No evidence or admission use is granted to the unsigned report.
- **B4, treaty epoch.** The registry role is verified. Require the freeze owner to pin the body, identity digest, signer and participant representations, and the store reload vectors. Only harness and test provisioning is established by the baseline review. Do not claim production provisioning.
- **B5, execution.** No lane result, deployed behavior, integration SHA or independent acceptance is asserted here. The replacement gate, D2 deletion and wave 5 replay remain separately held.

## Review bar

Independent review must exercise known-good and known-bad controls for custody, binding, replay, denial and role resolution. Reject any path granting destructive permission from a surviving report or a removed policy, any unresolved signer that reaches verification, or any deferred target missing from the ledger.

## Broker transport and durable admission (W5-security joint acceptance)

**P5 approved at 00:01 ET. Hold integration pending joint W3a/W4/W5 end-to-end tests.** The map assigns `crates/kernel/chio-kernel` to w3a-0 and `crates/security/chio-secret-broker` to W5-security. Those owners implement the two sides. W4 checks the combined result before accepting dependent replay behavior. This adds no implementation ownership to P or R and grants no destructive admission. References below are pinned to `2949907fc5`, relative to those crates' `src/` directories.

1. **Transport.** Broker `kernel_admission.rs:122-137,190-200` requires canonical typed execute bytes equal to the signed extension and hashes them against the kernel's argument commitment. Kernel `kernel/admission_coordinator.rs:1296-1316` hashes the presented arguments. `supplemental_quota.rs:344-370,673-698` binds the argument hash to the supplemental request and independently checks the exact extension digest. Preserve those checks and original evidence for each presentation. Verify all nested signatures, pins, context, freshness, authorization and revocation before trusting a projected identity or returning a prior result. A new signature must never validate against the prior wire commitment.
2. **Durable identity.** At baseline `kernel/admission_coordinator.rs:808-875` builds the operation binding from immutable request, action arguments and capability before supplemental verification. `admission_operation/retained_request.rs:153-161,456-479` includes raw arguments and rehashes the signed capability and arguments on reload. `admission_operation/identity.rs:657-708` propagates these hashes into request binding and operation id. Broker `kernel_admission/registration.rs:171` copies the operation binding into authority metadata. Require a typed, verified broker projection shared with W5-security and f2-secret-broker before durable use. Preserve the exact wire checks separately. Break the ordering dependency by validating the broker inputs before deriving stable bindings and checking the completed context before any attachment or effect. A preliminary replay lookup may select candidate evidence only. Never accept an unverified caller-supplied identity or strip signatures generically from arbitrary tool arguments.
3. **Persistence.** Kernel `kernel/admission_coordinator.rs:758-765,1038-1055,1082-1091,1117-1125` derives, attaches and compares the raw extension digest. Lines 1433-1447 propagate it into budget bindings. Audit `admission_operation/capture.rs:210,727`, `admission_operation.part1.inc:419-432` and `kernel/admission_coordinator/terminal/compacted_replay.rs:103` for equality, capture commitments and compacted replay. Require verified body identities through prepared state, nonce, quota, authorization, registration, capture, restart and compaction, including every derived hash. Keep the original verified wire evidence immutable and separate. Preserve namespace, request, policy, role and holder, tenant, destination, constraints, participant requirements and applicable timing checks. No second effect, charge, fresh quota owner or replacement of a consumed nonce on re-signing.

**Required paired controls.** Add `broker_resigning_preserves_durable_binding_across_restart` and `broker_wire_substitution_fails_before_durable_mutation` to kernel `tests/durable_admission_sqlite.rs` using shared public vectors. Exercise the corresponding real verifier in broker `src/kernel_admission/tests/kernel.rs` without adding a reverse dependency. Use independently valid signatures over the same authorized body, with different wire bytes and recomputed transport commitments. Assert equal projected identities, authority metadata, operation and request binding, one nonce consumption and at most one dispatch and charge, including a race, reopen and compacted replay. A consumed live nonce stays refused. Assert zero additional mutations on exchanged commitments, invalid inner proof with identical body, revoked issuer or changed authority, destination, arguments or nonce under the original binding. Include a successful first dispatch and an ordinary non-broker tool control whose changed arguments still alter identity.

On the integrated worker SHA after W5 store and broker prerequisites, run both full targets and retain counts and exits alongside W5-security section 8.

```sh
cargo test --locked -p chio-kernel --test durable_admission_sqlite
cargo test --locked -p chio-secret-broker --all-targets --features kernel-admission
```

Require both exits zero, every paired case executed, no fixture-only substitute for the independent verifier and a reviewed comparison of all transport and durable digests. Missing projection freeze, missing restart proof or an untraced hash consumer keeps the joint gate closed.
