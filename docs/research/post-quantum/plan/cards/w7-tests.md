# w7-tests | Test migration and fixture acceptance

Design and acceptance card. No build or release evidence. Source locations use ARC `2949907fc5`. Recheck them on the assigned stack. The [owner map](../crate-migration-order.md) supersedes the [initial inventory](skel-w7-tests.md). Use the [role rulings](role-table-ruled.md) and [current deletion checks](../deleted-id-reachability.md). For each removal apply [Step 1](README.md#deletion-step-1-chio-lead-rule-2026-12-12) on the proposed tree. Record deleted tests, their replacements, issue and reviewer. Stop and refer live signers, production verification and supplied-key authorization or payment decisions to lead. Record public cuts in owner question 19.

## 1. Scope and order

| Baseline tree (tracked files) | Writer and handoff |
|---|---|
| `tests/abi` (1) | w3-sweep-5 changes exports and symbols with w3x. W7 verifies ABI 2 with [SDK owner](w7-sdks.md). |
| `tests/bindings` (120) | W7 tests owns both support modules, Kotlin qualification and fixture assertions. Coordinate matrix edits with SDK owner. Producer owners update generators before W8 writes the final corpus. |
| `tests/conformance` (48), `tests/corpora` (39), `tests/ci_guards` (1) | W7 tests owns scenarios, peers, canary, WIT fixtures and deletion guard tests. Keep non-signing fixtures unless their contract changes. |
| `tests/e2e` (4), `tests/replay` (225) | w4-sweep unit 5 and w2-sweep-2 respectively. [w5-sweep](w5-sweep.md) provides replay data and CLI handoff. W7 verifies both and coordinates B6 with workflow owner. |
| `fixtures/recovery-{confined,knowledge}-profile.rs` (2) | W7 tests owns the two shared Rust sources. Land changes with their first compiling core consumer. |
| `fixtures/proof-room` (7,312), `fixtures/econsim` (1) | Proof Room and CLI owners change families, catalog and producers together. W7 checks consumers including the 57 first-run single-call-authority files. Coordinate econsim with w5-tooling. |
| `crates/tooling/chio-conformance` (249, abbreviated CF) | [w5-tooling](w5-tooling.md) owns CF and its separate verdict_matrix workspace and lock. Require a rerun after w6-products chio-api-protect and w6-protocol chio-mcp-remote dev edges resolve. |

Land shared test edits with breaking APIs through the owning lane. W7 checks the integrated W6 producers, CLI and W7 peers against reviewed previews. W8 freezes the reviewed fixtures and reruns these checks from a clean checkout. No concurrent blesses. A blocked producer, missing peer, deferred dev edge or skipped control remains open.

## 2. Registry and generators

At the source pin, all 108 distinct JSON entries match `tests/bindings/vectors/MANIFEST.sha256`. The other files are that manifest and `eval/README.md`. The old `signing/wrapper/v1.json` has 705 wrapper ids and 41 signature cases (Ed25519 7 pass / 7 fail, P-256 7 / 6, P-384 7 / 7). Preserve each meaningful refusal in the replacement. These counts measure the old corpus only.

- Keep `9897f9d648` (36 roles) and `c18fb537ed` (B3, 39 roles, 288 single-role, two own-custody, 40 unsigned, 121 pending) immutable. Old wrapper ids intersect 120 pending ids (missing `chio.federation.transport.peer-auth.v1`), all 40 unsigned and one exempt DSSE id at B3. The skeleton's 153/155 and 2,761 Proof Room matches cannot determine deletions.
- B2 alone adds EconomicAnchor as role 40 and transfers three pending ids to signed (291 single-role, 118 pending, 117 in old wrappers). Compare exact sets and assignments again after D2, CR-1, w2e and each disposition. Require the w4D codegen fix. Test failure on invalid ids, absent metadata, unknown kind, duplicate ownership, silent omission and a role swap preserving counts. Compare wrapper ids absent from the JSON catalog explicitly to `PENDING_BODY_FREEZE_IDS`. Keep this exception set separate from pending removals. A passing count cannot clear codegen.
- Generate native positives only for live signed rows, exercising the two restricted own-custody paths exclusively through their permitted API. Refuse unsigned, pending, retired, unknown, exempt and cold-root-only inputs at the native API. Verify exempt PAE and seals separately. A missing or wrong-role signer yields UnresolvedSigner with zero verifier calls. A pinned invalid signature must reach verification and fail separately.
- Pair every valid vector with mutations of role, key id, schema, canonical body and signature. Include dual faults to establish encoded length before label, canonical unpadded base64url including trailing bits, decoded length and key validity. Reject normalization. Verify two fresh hedged signatures of one body, require stable body identity and distinct signature bytes. Deterministic KATs stay isolated from production.

Follow `xtask/src/signed_fixtures.rs` by step owner. Record each generated path, surviving consumer and replacement for any retired assertion.

| Source lines | Gate before freeze |
|---|---|
| 124-284 | w3x Rust KATs replace Python wrapper and committed receipt generation. Reconcile chio-binding-helpers vector_fixtures, chio-core-types wire_protocol_schema and protocol_primitives_generated, and chio-manifest manifest_admission with signing, capability, receipt, manifest and binding fixtures. |
| 287-427 | Recheck keyring semantic_vectors, broker, cage and signed-wire generators. Remove retired security-event mutations with their producer. The CF watermark files have a reader and writer in `crates/security/chio-decoy/tests/watermark_vectors.rs:16,18,148`. Coordinate both files and that test with w2-sweep and w5-tooling. |
| 430-581 | Rebuild surviving recovery vectors and retire FROST generation together with its tests and consumers. |
| 656-809 | Keep eval test-sha256 fixture-only and prove production refuses it. Remove minimal-passport steps with CLI and Proof Room. CLI replay regeneration does not refresh top-level replay goldens. |
| 942-954 | Refresh payload schemas first and the sorted manifest last. Compare exact repository-relative JSON membership per `xtask/src/vectors.rs:9-64` as well as hashes. |

The pinned `UNOWNED_SETS` contains `tests/bindings/fixtures/dpop-authority-v1.json` and `crates/core/chio-adversarial-suite/cases/**`. Keep the completeness gate blocked until the kernel and w1-sweep owners supply reviewed generator coverage through xtask. A passing DPoP consumer assertion alone cannot close ownership. Require one generator owner or reviewed closed-set entry for every signature-bearing fixture. Enforce convergence within four passes and separately verify the source-bound recursive-runtime-swarm fixtures against their SQLite sources.

W8 must replace actual primitive and wrapper verification in `scripts/check-security-wire-vectors.py:881-970,1089-1121` with the corpus. Keep independent verification and its mutation suite in enterprise-hardening CI. Schema validation alone cannot establish cryptographic parity.

## 3. Shared consumers

1. In `tests/bindings/support/authorization_projection.rs:29-135` replace arbitrary key substitutions, altered capability copies, reused approver material and raw agent identity with independently enrolled issuer, subject, approver, policy and executor fixtures. Distinguish intentionally broken projections from valid re-signed proofs. Test mixed issuers, swapped signer and unnegotiated aggregate, cumulative, threshold, active-plan and opaque extensions before execution. Exercise A2A, ACP, cross-protocol and MCP consumers. Preserve activated SQLite authority, directory locks, clocks and mutation fences in `support/dpop_authority.rs`. The DPoP wire vector alone grants no permit and consumes nothing.
2. In `tests/bindings/kotlin-mobile/src/main/kotlin/Qualification.kt:1-35` keep shape-only inspection non-authoritative, typed malformed rejection and missing-capability refusal. Split the all-zero key plus malformed-body case. Use a valid test signer for malformed input and a valid body for wrong-role rejection. If the public signing method is removed, assert API absence. No seed API or device claim. Reconcile `matrix/sdk-feature-matrix.json` with actual TS, Python, Go and C++ runs.
3. Verify removal of `chio_public_key_from_seed_ed25519` and `chio_sign_wrapped_json_ed25519` from `tests/abi/chio-bindings-ffi.symbols:6,9`, exports, headers and C++ checks (`sdks/cpp/chio-cpp/src/invariants.cpp:112-126`). Preserve 1-30, 32, 33 and 255. Retire 31 permanently. Assert 34 RoleRefusedSchema, 35 NotOwnCustodySchema, 36 SigningFailed, 37 EntropyUnavailable, 38 InvalidKeyId, 39 ExemptFormatRejected, 40 ThresholdApprovalRefused and 41 UnresolvedSigner across helper, Rust and native clients. Exercise null/free, malformed UTF-8, schema and custody refusals.
4. Migrate confined disclosure and endorsement at `fixtures/recovery-confined-profile.rs:108,110` and artifact certificate and archive manifest at `fixtures/recovery-knowledge-profile.rs:137,142` to distinct FlowRecovery test identities. Reject cross-use of SemanticRootRecovery, KeyLogRecovery, AuthorityRecovery and Capability. T2-10 requires sorted typed canonical unsigned body references including KeyIds under `chio.recovery.authority-coverage.v2`. Verify every proof before counting. Reject missing, extra, duplicate, ambiguous-order and wrong-domain references.
5. Keep `tests/conformance/native/scenarios` signature and DPoP assertions backed by verification in configured peers. Sample results and PKCE hashes establish no signer trust. Preserve example-guard and WIT canaries. In `tests/e2e/tests/full_flow.rs` audit all embedded checks including line 460. Replace the boolean in `guard_platform_e2e.rs:25,41,212` with independent SignedWasmModule pin and exact byte verification on each load, reload and rollback. Tampering must leave the last good state intact.

## 4. Required integration controls

Each row needs one valid end-to-end case and isolated negative controls on the same candidate. Record the exact producer, consumer, assertion and effect count. The names below are proposed test names.

| Proposed case | Expected behavior and gate |
|---|---|
| `reservation_requires_both_pinned_parties` | B3 signs identical canonical unsigned `chio.channel.reservation.v1` with ordered signer bindings through reservation-authority (ChannelReservation) and reservation-payer (Subject). Require distinct parties and keys. Reject either half missing, swapped roles, divergent bodies, another valid payer, key reuse and replay in another context. Check funding-evidence and funding-acknowledgement as ChannelFunding, release-authorization as ChannelReleasePublisher and terminal-outcome-commitment as Receipt. |
| `vendor_threshold_binds_workflow_and_capability` | D2 requires a Subject-signed `chio.workflow.vendor-attestation.v1` with schema, vendor_id, signer and workflow_digest. Lowercase hex SHA-256 covers UTF-8 `chio.workflow.result.v1`, NUL and RFC 8785 canonical complete unsigned result including id and capability_id, excluding signatures and sidecars. Verify expected workflow, capability, grant and intersection. Require independent vendor pins, mandatory vendors and distinct thresholds. Reject duplicate, missing, foreign, substituted and wrong-result cases. Hold old workflow removal for both buyer paths. N6 separately checks full verified receipts, authorized holder, fresh nonce and audience before BBS removal. |
| `economic_batch_consumes_once` | B2 requires EconomicAnchor on anchor-view, state-batch and effect-dispatch-commit. Verify anchor, namespace, key and epoch independently. Hash UTF-8 `chio.economy.state-batch.checkpoint.v2`, NUL and canonical EconomicBatchSigningPreimage including batchId and excluding checkpoint and signature. Re-signing preserves identity. Reject substituted pins, tampering, wrong predecessor and replay. Race two valid contenders and assert exactly one CAS succeeds. |
| `independent_purchase_authority_and_consent` | S-3 keeps FindingPool reservation separate from the enrolled Subject purchase authority. Verify each status and buyer/payer consent independently. Hold until coordinator, profile, challenge and offline verifier agree. |
| `bundle_declared_signers_intersect_external_pins` | B9 requires 1..16 ascending unique dsse_signer_ids, independent ExemptDsse pins, exact `chio.proof-room.bundle.v1` payload type and no ProofBundleIssuer reuse. Reject duplicates, reorder, unpinned declarations, extra invalid signatures and detached payload changes. Verify mediated Allow and Deny with coverage. Exclude failure evidence until native signed support. |
| `operator_sidecar_is_independently_verified` | KER requires Receipt outside and KeyLogOperator on the sidecar. Verify both before first write and compare canonical bodies across retries. Reject stale signer after rotation, stale head and missing sidecar. Broker retries must be reauthorized. |
| `external_effect_is_not_replayed` | Require Bedrock's Receipt signer and independent verifier before invoking. Failed issuance or verification after invocation leaves an unresolved effect and blocks replay. Verify Kubernetes parent chains through an independent root and refuse missing parents, cycles or broader scope. IdP must retain verified binding or refuse. Require an independently authorized single-use canary row and independent replication target measurements. |

Use the CF owner matrix for anchor_batch, retired grants, watermark, signed security events, FROST, iroh and agent-web. Preserve surviving tamper and ordering checks. In CF `tests/protocol_primitives_authority_bindings.rs:319,390-397` verify proposal and approvals independently before comparing typed canonical body identities. Reject tampered proofs even when the reference matches. Confirm removal of the econsim signing CLI and writer together at `src/bin/chio_econsim_runner.rs:149-152,211`. Recheck unsigned diagnostics and original provenance controls. A stale signed artifact cannot count as fresh output.

## 5. Replay holds

- B6 covers `scripts/pull_tee_corpus.py:25,209-235,266-291,316-355,390-401` and `.github/workflows/chio-replay-gate.yml:89-103,188`. Both rows in `tests/replay/corpus_pins.toml` are unpublished zero hashes at the source pin. Hold removal of `tests/replay/keys/chio-tee-corpus.pub`, PEM verification and the public-key and verify-manifest-sig options until reviewed real in-tree SHA-256 pins verify the corpus. Exercise a valid local pin and reject swapped bytes, changed length, absent pin and zero hash before the coordinated workflow change. A downloaded manifest, placeholder skip or public fixture seed provides no authority.
- Update the fixture seed contract, sidecar, CI hash and README together. Test absence and invalid length. Check KeyId migration at `tests/replay/src/gate.rs:638` and `tests/replay/tests/{corpus_smoke.rs:222,golden_byte_equivalence.rs:172,rebless_corpus.rs:132}`. Require all 50 checkpoint comparisons and repeatable roots. The ignored synthesis helper writes directly outside the operator bless gate. Hold its use for explicit owner review. Never run all ignored tests indiscriminately.

## 6. Acceptance evidence

Use the assigned build host on a pinned checkout. The commands below are planned checks. Confirm every filter selected its intended cases. Record exact ref, tool versions, logs, exits, pass/fail/ignored counts and any missing platform. Keep actual mobile hardware and external replay qualification separate.

```sh
cargo test --locked -p chio-core-types --test recovery_confinement_contracts --test recovery_knowledge_contracts
cargo test --locked -p chio-kernel --lib dpop::authority::tests::wire_vector_is_current -- --exact
cargo test --locked -p chio-a2a-edge -p chio-acp-edge -p chio-cross-protocol -p chio-mcp-edge --lib
cargo test --locked -p chio-conformance --all-targets
cargo test --locked --manifest-path crates/tooling/chio-conformance/verdict_matrix/Cargo.toml
cargo test --locked -p chio-e2e --test full_flow --test guard_platform_e2e
cargo test --locked -p chio-e2e --test guard_platform_e2e -- publish_pull_verify_swap_rollback_and_metrics_gate --ignored --exact
cargo test --locked -p chio-replay-gate --test corpus_smoke --test golden_byte_equivalence --test cli
CHIO_CPP_REQUIRE_CBINDGEN=1 bash scripts/check-chio-cpp.sh
bash scripts/check-kotlin-mobile.sh
bash scripts/check-sdk-parity.sh
bash tests/ci_guards/regression_deletion_test.sh
```

Run the chio-conformance-runner with each configured peer per the CF owner. Record the required driver set and actual verdicts. Confirm all five deletion guard scenarios. On the baseline include `--require-complete` and expect failure until both sets have owners. Use the command below only after a4b removes the switch and proves exhaustive coverage. Repeat after W8 freeze and require these additional checks from repository root on Linux.

```sh
cargo xtask gen signed-fixtures --check
cargo xtask freeze-vectors --check
sha256sum -c tests/bindings/vectors/MANIFEST.sha256
python3 scripts/check-security-wire-vectors.py
python3 scripts/tests/check-security-wire-vectors.test.py
git diff --exit-code -- tests fixtures crates/tooling/chio-conformance
git status --short -- tests fixtures crates/tooling/chio-conformance
```

Require empty status and exact manifest membership. Attach the mutation results and changed-path list to the handoff. Missing evidence blocks the affected acceptance claim.
