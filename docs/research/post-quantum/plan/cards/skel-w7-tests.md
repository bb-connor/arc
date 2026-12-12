# skel-w7-tests: top-level tests, top-level fixtures and chio-conformance

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Read with `git ls-tree` and `git grep` on `origin/main`, one named subfolder at a time (`tests/<sub>/`, `fixtures/<sub>/`, `crates/tooling/chio-conformance/<sub>/`). Nothing was built, run or checked out. All paths below are repository paths; `CF` = `crates/tooling/chio-conformance`.

## 1. Crates

| Path | Purpose (Cargo.toml description or README) | Files | Owning card |
|---|---|---|---|
| `tests/abi` | FFI symbol list for `chio-bindings-ffi` (`chio-bindings-ffi.symbols`) | 1 | none; SDK wave ABI item (cutover-wave-items :129) touches the symbols |
| `tests/bindings` | Cross-language binding vectors, fixtures, Kotlin mobile qualification, Rust support modules | 120 | vectors regenerated at the body freeze and in wave 8 (w1a :217, a1b :71 and :95, a5); `fixtures/dpop-authority-v1.json` owned by a4b |
| `tests/ci_guards` | `regression_deletion_test.sh` (shell guard test) | 1 | none needed (no crypto) |
| `tests/conformance` | Scenario JSON, peers (cpp, js, python), native scenarios, sample results | 48 | a8a and a8a-3c name the folder; no card owns crypto here (none found) |
| `tests/corpora` | `example-guard` canary and `wit-0.2.0` guard fixtures | 39 | none (no signing found) |
| `tests/e2e` (package `chio-e2e`) | "End-to-end integration tests for the Chio runtime stack" | 4 | none |
| `tests/replay` (package `chio-replay-gate`) | "Deterministic-replay corpus driver and golden infrastructure for the Chio kernel" | 225 | a2 (driver to `Keypair`, `tests/replay` section, lines 51-60 and 187 of a2); goldens: wave 8 |
| `fixtures/econsim` | `corpus-manifest.json` (scenario seeds, not keys) | 1 | none |
| `fixtures/proof-room` | Output of `chio proof fixture generate` (README) | 7,312 | wave 8 regeneration (MASTER-PLAN section 6, wave 8); generators in `chio-cli` `PF/fixture*.rs` (wave 6); a8p and a8d name it |
| `fixtures/recovery-confined-profile.rs`, `fixtures/recovery-knowledge-profile.rs` | Test sources included by `#[path]` from `crates/core/chio-core-types/tests/recovery_confinement_contracts.rs:3` and `recovery_knowledge_contracts.rs:3` | 2 | none (w1a owns `chio-core-types` but these files are outside the crate) |
| `CF` (package `chio-conformance`) | "Scenario loading and report generation for Chio cross-language conformance" | 249 | partial: a1a (threat tests, Cargo.toml), a7e, a7g, a8c (`src/runner.rs:110`), a8e, w2d (`tests/frost_quorum.rs`), w4i (iroh lines and `tests/metrics_registry_consumed.rs`), a8u (`tests/eas_verax_display_only_projection.rs`), a8h; role table (econsim, trace observer, active_defense) |
| `CF/verdict_matrix` (package `chio-conformance-verdict-matrix`) | "Scenario corpus and drivers for Chio cross-SDK verdict comparison" | in CF count | a8a-7 (drivers, issuer binary), a8a-3a to a8a-3d, a8a-4, a8h |

## 2. Crypto sites on origin/main

Patterns used in every folder: `sign\|verify\|Keypair\|SigningKey\|VerifyingKey\|PublicKey\|ed25519\|p256\|p384\|ecdsa\|ring::\|from_seed\|generate\|load_key\|seed\|schema`, then the narrower `Keypair::\|SigningKey\|::sign(\|sign_wrapped\|verify_integrity\|verify_signature\|from_seed\|seed_hex` for counts. "design", "signal", "assign" removed.

### 2.1 tests/abi

| Site | Kind | API | Schema id |
|---|---|---|---|
| `tests/abi/chio-bindings-ffi.symbols:6` `chio_public_key_from_seed_ed25519` | key-load (exported symbol) | FFI name carries `ed25519` | |
| `:9` `chio_sign_wrapped_json_ed25519` | sign (exported symbol) | FFI | wrapper |
| `:10` to `:14` `chio_verify_capability_json`, `chio_verify_manifest_json`, `chio_verify_receipt_json`, `chio_verify_receipt_json_with_trusted_signers`, `chio_verify_wrapped_json` | verify (exported symbols) | FFI | |

### 2.2 tests/bindings: vectors and fixtures with fixed keys

| Site | Kind | API / key | Schema id |
|---|---|---|---|
| `tests/bindings/vectors/signing/wrapper/v1.json` (4,733 lines) | golden vector: 705 `wrapper_cases`, 41 `signature_cases` (Ed25519 7 true and 7 false, P-256 7 and 6, P-384 7 and 7) | Ed25519 seed `01..01` (`:35`), P-256 scalar `02..02`, P-384 scalar `03..03`; generator `scripts/gen-signing-wrapper-vectors.py`, `cryptography==44.0.3`; "Ed25519 over the 88 wrapper bytes" (`:3`) | 705 schema ids (whole registry); signature cases over `chio.capability.v1`, `chio.delegation-link.v1`, `chio.idp-key-snapshot.v1`, `chio.receipt.v1`, `chio.revocation-request.v1`, `chio.root-policy.v1`, `chio.settlement-closure.v1`, `chio.unregistered-fixture.v1` |
| `tests/bindings/vectors/signing/v1.json:35` | golden vector, fixed seed `09..09` (public key `fd1724...f618`, `:10`) | Ed25519 sign over wrapper | schema id per case |
| `tests/bindings/vectors/receipt/v1.json:998` | fixed seed `signing_key_seed_hex` `07..07` | Ed25519 | `chio.receipt.v1` |
| `tests/bindings/vectors/receipt/committed/v1.json:1816` | fixed seed `kernel_key_seed_hex` `01..01`; generator recorded at `:1792-1793` (same script) | Ed25519 | `chio.receipt-disclosure.v1`, `chio.delegation-context.v1`, `chio.enterprise-provider-identity.v1` |
| `tests/bindings/vectors/capability/v1.json:990-993` | fixed seeds: delegatee `0d..`, issuer `0b..`, subject `0c..` | Ed25519 | `chio.capability.v1` |
| `tests/bindings/vectors/capability/security-binding-v1.json:5` | fixed seed `workload_signer_seed_hex` `0b..0b`; case `detached-signature` `:25` | Ed25519 | `chio.capability-security-binding.v1` |
| `tests/bindings/vectors/manifest/v1.json:2, :522` | fixed seeds `alternate_seed_hex` `16..16`, `server_seed_hex` `15..15` | Ed25519 | `chio.manifest.v1` |
| `tests/bindings/vectors/eval/v1.json:62-67` | signature over `bundle_without_signatures:rfc8785` (32-byte hex value at `:66`) | digest-style "signature" | |
| `tests/bindings/vectors/security/key-log/*` (index `:4` "generated from deterministic Ed25519 keys"; 12 positive files) | golden vectors: event, checkpoint, activation, witness and enterprise receipt envelopes; `"algorithm":"ed25519"` in `positive/key-log-event-body-rotation-v1.json:1` | Ed25519 | `https://chio.world/schemas/chio-wire/v1/security/key-log-*` |
| `tests/bindings/vectors/security/signed-wire/*` (16 positive files, mutations `:2` schema `chio.test-vector.signed-wire.mutations.v1`) | golden vectors: broker audit, broker authority RPC, key-log readiness, keyring artifact signature, `signed-security-event-envelope-v1.json` | Ed25519 signer hex at mutations `:32`, `:92` | `chio.broker-authority-request.v1` and others; signed-security-event envelope schema `.../security/signed-security-event-envelope-v1.schema.json` |
| `tests/bindings/vectors/security/cage/*` (12 positive) | `signed-tool-manifest-v1.json`, signed policy, receipt trusted signer (mutations `:6-207`) | Ed25519 | |
| `tests/bindings/vectors/security/broker/*` (22 positive) | broker capability, request proof, receipt envelopes | Ed25519 | |
| `tests/bindings/vectors/security/active-defense/*` (23 positive) | receipt bodies only, no signature members found | | |
| `tests/bindings/fixtures/dpop-authority-v1.json:3, :29` | fixed seed `agent_seed_hex` `aa..aa`; Ed25519 signature | owned by a4b | DPoP |
| `tests/bindings/fixtures/protocol-primitives-v1.json` | signed primitives (38 matches) | Ed25519 | `chio.threshold-approval-proposal.v1`, `chio.capability.v1`, `chio.caller-dispatch-authorization.v1`, `chio.caller-delivery-report.v1`, `chio.execution_nonce.v1`, `chio.operation_execution_nonce.v1`, `chio.admission-capture-metadata.v1` |
| `tests/bindings/fixtures/manifest-consumers.json` | signed manifests (42 matches) | Ed25519 | `chio.manifest.v1` |
| `tests/bindings/support/authorization_projection.rs:48` | key-gen from fixed seeds `[seed; 32]` (loop `:40`) | `Keypair::from_seed` | |
| `tests/bindings/support/authorization_projection.rs:73-74` | key-gen seed `[82; 32]`; sign | `Keypair::from_seed`, `DpopProof::sign` | DPoP |
| `tests/bindings/kotlin-mobile/src/main/kotlin/Qualification.kt:28` | sign (negative: malformed body refused) | `kernel.signReceipt("{}", "", "00".repeat(32))`, 32-byte seed hex | |
| `tests/bindings/vectors/MANIFEST.sha256` | hash pins over the vectors | sha256 | |

### 2.3 tests/e2e (`chio-e2e`)

| Site | Kind | API | Schema id |
|---|---|---|---|
| `tests/e2e/tests/full_flow.rs:118, 148, 286, 325, 357, 383, 412, 468, 613, 681, 707, 735, 766, 783, 836, 873, 874` | key-gen | `Keypair::generate()` | |
| `full_flow.rs:417, 519, 543, 904` | sign | `CapabilityToken::sign`, `DelegationLink::sign` | capability, delegation link |
| `full_flow.rs:315, 348, 376, 405, 605, 637, 701, 747, 759, 776, 816, 829, 866, 932` | verify | `receipt.verify_integrity_embedded_key()` | receipt |
| `tests/e2e/tests/guard_platform_e2e.rs:157-159` | key-gen | `Keypair::generate()` (issuer, subject, signer) | |
| `guard_platform_e2e.rs:161` | sign | `CapabilityToken::sign` | capability |
| `guard_platform_e2e.rs:25, 41, 212` | verify flag | `ed25519_verified: bool` in a test struct | guard module |

### 2.4 tests/replay (`chio-replay-gate`)

| Site | Kind | API | Schema id |
|---|---|---|---|
| `tests/replay/Cargo.toml:22` | dependency | `ed25519-dalek` (a2 deletes it) | |
| `tests/replay/test-key.seed` (+ `.README`, `.sha256`) | fixed key file: 32-byte Ed25519 seed = SHA-256("chio-replay-gate-non-production-test-seed-v1"), hex `b32580c7...01af` | raw seed | |
| `tests/replay/src/driver.rs:29` | import | `ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey}` | |
| `driver.rs:41, 136-154` | key-load | `TEST_KEY_SEED_PATH`, `SigningKey::from_bytes(&seed)` | |
| `driver.rs:201` | sign (unframed bytes) | `self.signing_key.sign(message)` | none |
| `driver.rs:207, 214-215` | key accessor | `signing_key()`, `verifying_key()` | |
| `driver.rs:255-259, 315-344` | golden pin and verify (tests) | recorded verifying-key hex and signature hex; `vk.verify` | |
| `tests/replay/src/gate.rs:638` | key in golden | `hex::encode(driver.verifying_key().to_bytes())` | |
| `tests/replay/tests/corpus_smoke.rs:222`, `golden_byte_equivalence.rs:172`, `rebless_corpus.rs:132` | key in golden | same `verifying_key()` hex | |
| `tests/replay/goldens/*/*/checkpoint.json` (50 files) | golden: `"issuer":"801e0fd6...9c36"` (the test seed's public key) | Ed25519 public key hex | |
| `tests/replay/keys/chio-tee-corpus.pub` | fixed key file: SPKI PEM Ed25519 public key; decodes to `801e0fd6...9c36`, the same key as the replay test seed | PEM | |
| `tests/replay/fixtures/tampered_signature/01_flipped_byte.json:7`, `02_wrong_signer.json:7`, `03_truncated_sig.json` | fixture intent text naming Ed25519 signature tampering | | |
| `tests/replay/corpus_pins.toml` | sha256 pins for unpublished tee-corpus artifacts (all zero) | sha256 | |

### 2.5 fixtures/

| Site | Kind | API | Schema id |
|---|---|---|---|
| `fixtures/recovery-confined-profile.rs:108` | key-gen + sign | `Keypair::from_seed(&[231; 32])`, `SignedConfinedDisclosureV1::sign` | signed-confined-disclosure (`:137`) |
| `fixtures/recovery-confined-profile.rs:110` | key-gen + sign | `Keypair::from_seed(&[232; 32])`, `SignedConfinedEndorsementV1::sign` | signed-confined-endorsement (`:141`) |
| `fixtures/recovery-knowledge-profile.rs:137` | key-gen + sign | `Keypair::from_seed(&[224; 32])`, `SignedArtifactCertificateV1::sign` | signed-artifact-certificate (`:136`) |
| `fixtures/recovery-knowledge-profile.rs:142` | key-gen + sign | `Keypair::from_seed(&[225; 32])`, `SignedArtifactArchiveManifestV1::sign` | signed-artifact-archive-manifest (`:141`) |
| `fixtures/proof-room/**` (7,312 files) | signed fixtures from fixed fixture seeds in `crates/products/chio-cli/src/cli/dispatch/proof/` (README) | generated by `chio proof fixture regenerate` | many; 2,761 files name a deleted id (section 4) |
| `fixtures/econsim/corpus-manifest.json:6-51` | scenario `seed` integers (simulation seeds, not keys) | | |

### 2.6 tests/conformance, tests/corpora, tests/ci_guards

None found. `tests/conformance/native/scenarios/*.json` name check kinds (`capability_signature_valid`, `receipt_signature_valid`, `response_receipt_signature_valid`, DPoP verification) but hold no keys or signatures. `tests/conformance/peers/{cpp,js,python}` contain only PKCE hashing (`client.mjs:1208-1209`, `client.cpp:499-501`). `tests/corpora/wit-0.2.0/*.json` carry `"schema": "chio.guard.wit.fixture.v1"` and no signature. `tests/ci_guards/regression_deletion_test.sh:48` is `git config commit.gpgsign false`.

### 2.7 CF/src

| Site | Kind | API | Schema id |
|---|---|---|---|
| `CF/src/econsim.rs:8` | schema constant | `ECONSIM_QUALIFICATION_MATRIX_SCHEMA` | `chio.econsim.qualification-matrix.v1` |
| `CF/src/econsim.rs:100` | `SCHEMA_ID` impl | | same |
| `CF/src/econsim.rs:218-231` | sign | `sign_econsim_qualification_matrix(.., &Keypair)` via `SignedExportEnvelope::sign` | same |
| `CF/src/econsim.rs:337, 340, 364` | sign and verify (unit tests), seed `[7; 32]` | `Keypair::from_seed`, `verify_signature` | same |
| `CF/src/bin/chio_econsim_runner.rs:18` | label | `INTERNAL_QUALIFICATION_SCOPE` "self-signed internal qualification only" | |
| `CF/src/bin/chio_econsim_runner.rs:149-152` | key-load | `--signing-seed` file, `Keypair::from_seed_hex` | |
| `CF/src/bin/chio_econsim_runner.rs:211` | sign | `sign_econsim_qualification_matrix` | `chio.econsim.qualification-matrix.v1` |
| `CF/src/native_suite.rs:39-40` | fixed key file | `include_str!("../../../../formal/tla/trace/fixtures/native-conformance-observer-key.txt")` | |
| `CF/src/native_suite.rs:812-816` | key-gen + pin check | observer `Keypair::from_seed(&[167; 32])`, `to_hex()` compared with the pin, `TraceObserverKeyPinMismatch` | |
| `CF/src/native_suite.rs:889-893` | sign (trace observer) | `RuntimeTraceRecorder::new_with_mutation(kernel_key.public_key(), observer, ..)` | `chio.trace-observation.v1` (signed in `chio-trace-validate`) |
| `CF/src/native_suite.rs:1534-1551` | key-gen, fixed seeds | `authority_keypair` `[7;32]`, `capability_subject_keypair` `[11;32]`, `delegated_subject_keypair` `[13;32]`, `dpop_subject_keypair` `[17;32]`, `kernel_keypair` `[23;32]` | |
| `CF/src/native_suite.rs:848, 1639` | sign | `DelegationLink::sign` | delegation link |
| `CF/src/native_suite.rs:870, 1581` | sign | `CapabilityToken::sign_attenuated`, `CapabilityToken::sign` | capability |
| `CF/src/native_suite.rs:1504-1507` | sign | `DpopProof::sign`, `DPOP_SCHEMA` | DPoP |
| `CF/src/native_suite.rs:1756` | sign | `ChioReceipt::sign` | receipt |
| `CF/src/native_suite.rs:1080, 1097, 1104, 1162` | verify | `verify_integrity_embedded_key` | capability, delegation, receipt |
| `CF/src/native_suite.rs:1110` | verify | `verify_dpop_proof_stateless` | DPoP |
| `CF/src/native_suite/tests.rs:4, 242` | verify (test) | trace observations signed; `verify_integrity_embedded_key` | trace observation |
| `CF/src/runner.rs:106` | key file path | `auth-server.seed` passed as `--auth-server-seed-file` (`:759-760`, `:768`) | |
| `CF/src/runner.rs:110` | key-gen used as HMAC key | `Keypair::generate().seed_bytes()` for `resume_hmac_key`; owned by a8c | `chio.remote-mcp.resume-hmac-keyring.v1` |
| `CF/src/peers.rs:19` | schema constant (not signed) | `PEERS_LOCK_SCHEMA` | `chio.conformance.peers/v1` |

### 2.8 CF/tests and CF/vectors

Per file: fixed seeds, `Keypair::generate` count (gen), sign calls (sign), verify calls (verify), lines naming Ed25519.

| File | Seeds | gen | sign | verify | Notes, owning card |
|---|---|---|---|---|---|
| `tests/protocol_primitives_authority_bindings.rs` | 1, 2, 3, 4, 11, 12, 13, 14 (`:152-160`, `:230-233`) | 0 | 9 (`:69` `sign_aggregate_family_root`, `:95` `DelegationLink::sign`, `:118, 138, 205` `CapabilityToken::sign`, `:137, 204` `AggregateBudgetRootBinding::sign`, `:288` `ThresholdApprovalProposal::sign`, `:312` `GovernedApprovalToken::sign`) | 4 (`:340-355` `verify_integrity_embedded_key`) | `:392` `ApprovalSetBody::new(vec![alice, bob], &proposal)` over `artifact_digest()` values (`:386-392`): the wave 7 item of cutover-wave-items :225 |
| `tests/frost_quorum.rs` | 0x42, 0xa1, 0xa2, 0xa3 (`:136-158`) | 0 | 7 | 4 | `frost_ed25519` (`:33-34`), `FROST_ED25519_SHA512_SUITE_ID` (`:31, 652, 677`), six deleted FROST ids (`:74-109`); w2d names this file |
| `tests/active_defense.rs` | 61, 62, 64, 66, 67, 68, 69 (`:212, 422, 557, 855, 1093-1095`) | 0 | 4 (`:213` capability, `:691` `SignedSecurityEvent::sign_with_backend(.., &Ed25519Backend)`, `:710` `ChioReceipt::sign_with_backend`, `:879` `SignedDeclassificationGrant::sign`) | 0 | `:28, 734` `Ed25519Backend`; `:719` `ReceiptKind::TraceObservation` |
| `tests/active_defense/deception_dispatch.rs` | 65, 66 (`:4, 73`) | 0 | 0 | 0 | `:32, 130` `Ed25519Backend::new(tripwire_keypair())` |
| `tests/metrics_registry_consumed.rs` | 1, 240, 42 (`:138-143`, `:914-915`) | 16 | 6 (`:144` `sign_manifest`, `:209` capability, `:265` receipt, `:921` `sign_transport_endorsement`, `:943` `sign_wrapped(TRANSPORT_DIRECTORY_BUNDLE_SCHEMA)`) | 1 (`:761`) | iroh `chio_federation_transport_iroh::identity` (`:905-948`); w4i owns |
| `tests/hot_path_enforcement.rs` | | 14 | 10 | 4 | a1a names it |
| `tests/b4_bilateral_dsse_signature_slice.rs` | | 18 | 1 (`:67` `ChioReceipt::sign`) | 0 | a2 runs it |
| `tests/b4_bilateral_dsse_pae_conformance.rs` | | 2 | 3 | 0 | a2 runs it |
| `tests/c2_bilateral_invocation_partial_verifier.rs` | | 2 | 1 | 0 | |
| `tests/threats/kernel_impersonation.rs` | | 5 | 2 | 9 | `Ed25519Backend` `:37, 85, 113, 155` |
| `tests/threats/delegation_chain_abuse.rs` | | 13 | 3 | 16 | a1a names it |
| `tests/threats/capability_token_theft.rs` | | 9 | 1 | 15 | a1a names it |
| `tests/threats/pq_signature_downgrade.rs` | | 4 | 1 | 9 | `verify_capability_with_floor`; a1a deletes |
| `tests/threats/tee_quote_forgery.rs` | 0x42 | 0 | 2 | 0 | `"ed25519:{}"` strings `:118, 137, 203`; a1a names it |
| `tests/threats/audience_confusion.rs` | 0x31 (`:36`) | 0 | 0 | 2 | `Ed25519Backend`, `SigningBackend` `:20` |
| `tests/threats/native_channel_replay.rs` | | 3 | 0 | 0 | `Ed25519Backend` `:62, 104, 145` |
| `tests/threats/agent_velocity_abuse.rs`, `behavioral_sequence_attack.rs`, `cumulative_data_exfiltration.rs`, `tool_server_escape.rs` | | 1 each | 1 each | 0 | |
| `tests/anchor_batch_forged_root_rejected.rs` | | 2 | 2 | 0 | `chio.anchor_batch.v1` `:56`; `build_anchor_batch`, `verify_anchor_batch` `:25` |
| `tests/anchor_batch_misordered_proof_rejected.rs` | | 2 | 2 | 0 | `:66` "outer ed25519 signature" |
| `tests/anchor_batch_stale_replay_rejected.rs` | | 1 | 2 | 0 | |
| `tests/anchor_batch_stale_witness_fallback.rs` | | 8 | 8 | 0 | |
| `tests/anchor_batch_witness_impersonation_rejected.rs` | | 2 | 1 | 0 | `p256::ecdsa::SigningKey` `:39` |
| `tests/b3_anchor_batch_sync_path_rejected_under_public_witness.rs` | | 2 | 2 | 0 | `chio.anchor_batch.v1` `:155` |
| `tests/attenuation_witness_rejects_inflated_parent_scope.rs` | | 4 | 2 | 4 | a1a names it |
| `tests/budget_split_cross_hop_rejects_amplification.rs` | | 4 | 3 | 4 | a1a names it |
| `tests/budget_split_rejects_oversubscribed_siblings.rs` | | 4 | 3 | 4 | |
| `tests/authoritative_spend_predicate_matrix.rs` | | 5 | 1 | 0 | |
| `tests/authoritative_spend_double_spend.rs`, `authoritative_spend_enforcement.rs` | | 3, 2 | 0 | 0 | |
| `tests/protocol_primitives_t1.rs` | | 4 | 2 | 1 | |
| `tests/checkpoint_consistency_forged_chain_root_rejected.rs` | | 1 | 1 | 1 | |
| `tests/checkpoint_statement_unknown_field_rejected.rs` | | 1 | 0 | 0 | |
| `tests/chio_selective_disclosure.rs` | | 2 | 0 | 0 | `let ed25519 = Keypair::generate()` `:97, 132`; cutover-wave-items names it |
| `tests/consumer_boundary/a2a_v1.rs`, `support.rs`, `a2a_continuation_clock.rs`, `tests/consumer_boundary.rs` | | 2, 3, 0, 0 | 3, 4, 0, 0 | 5, 1, 1, 1 | |
| `tests/a2a_client_edge_interop.rs` | 1 | 2 | 2 | 2 | |
| `tests/economic_state_continuity.rs` | 0x41 | 0 | 1 | 0 | |
| `tests/ssrf_datadog_loopback_dispatch.rs` | | 1 | 1 | 0 | |
| `tests/support.rs` | | 0 | 3 | 0 | `:256` comment on the Ed25519 signature |
| `tests/sync_bridge_current_thread_runtime.rs` | | 3 | 0 | 0 | |
| `tests/eas_verax_display_only_projection.rs` | | | | | `chio.agent-web-proof-envelope.v1` `:5, 16`; a8u names it |
| `CF/vectors/security/watermark/v1.json:3` | fixed seed `signing_key_seed_hex` `09..09`; public key `fd1724...f618` (`:23`), same as `tests/bindings/vectors/signing/v1.json` | Ed25519 over wrapper (`signing_message_hex` starts with `chio.signing-wrapper.v1\0`) | `chio.signed-watermark-envelope.v1` `:27, 44` |
| `CF/vectors/security/watermark/v1-rejections.json` | rejection cases for the same | | same |
| `CF/verdict_matrix/src/driver.rs` | | 2 | 0 | 0 | a8a-7 |
| `CF/verdict_matrix/src/diff_oracle.rs`, `tests/diff_oracle_self_test.rs`, `tests/verdict_matrix_rust_driver.rs`, `tests/verdict_matrix_cross_language.rs` | | 0, 0, 0, 2 | 0, 0, 0, 1 | 1, 2, 2, 3 | a8a-7 |
| `CF/verdict_matrix/drivers/*` | none found (only comments at `go/run_scenarios.go:236`, `python/run_scenarios.py:282`) | | | | a8a-7, a8a-3* |

`CF/Cargo.toml` crypto dependencies: `frost-ed25519` (dev, `:133`), `p256 0.13` `ecdsa, pem` (`:210`), `iroh 1.0` with `tls-ring` and `chio-federation-transport-iroh` (`:223-228`), `chio-federation` feature `demo` (`:131`).

## 3. cutover-wave-items.md entries naming these folders

- `## Items`, bullet "Delete four federation export ids", line 21: "`tests/bindings/vectors/signing/wrapper/v1.json` (8 matches; wave 8 regenerates it)."
- `## Items`, bullet "Delete four federation export ids", line 22: "No match under ... `crates/tooling` ..." (confirms no CF code for those four ids).
- `## Items`, line 8, "Kani rebuild": not this family.
- `## Items`, line 13 (workflow receipt, Wave 8): regenerates `examples/chio-3vendor/fixtures/*.json` and BBS fixtures; `CF/tests/chio_selective_disclosure.rs` builds `three_vendor_workflow` (`:98, 133`).
- `## Items`, lines 37 and 40 (Sigstore class): "Not checked: ... conformance cases outside the folders named here".
- `## Callers of the new quorum API (from w1a, 2026-12-12)`, line 225: "**Wave 7 (conformance):** `protocol_primitives_authority_bindings.rs:392`." The file is `crates/tooling/chio-conformance/tests/protocol_primitives_authority_bindings.rs`.
- `## Durable lifecycle checker`, lines 162-167: the exporter and checker are in `scripts/formal` and the kernel tests; not this family.
- `## Body freeze: the signing-wrapper vector generator's recorded command`, lines 192-194: `scripts/gen-signing-wrapper-vectors.py:62` embeds its run command in the committed vectors (`tests/bindings/vectors/signing/wrapper/v1.json:10`, `tests/bindings/vectors/receipt/committed/v1.json:1793`).
- `## Generated wire types over signature text derive Hash and Ord`, line 213: names `tests/protocol_primitives_generated.rs` inside `chio-core-types`, not this family.

## 4. Role-table ids

From `role-table-ruled.md`:

- `chio.econsim.qualification-matrix.v1`: row line 79, "OPEN (rec DELETE)", site `CF/src/bin/chio_econsim_runner.rs:18, 149-178`. Lead ruling Q-B (line 382): DELETE.
- `chio.trace-observation.v1`: row line 219, DELETE (D3 TraceObserver ruling, D2). Built at `CF/src/native_suite.rs:889` with the checked-in key `formal/tla/trace/fixtures/native-conformance-observer-key.txt` (`native_suite.rs:39-40`); signer in `crates/tooling/chio-trace-validate`.
- `chio.signed-security-event.v1`: row line 214, DELETE (D2; no SecurityEventProducer role); line 292 names `chio-conformance/tests/active_defense/` as a builder of `TripwireEventPublisher`.

Kept ids signed or verified in these folders (roles are in `w1b`, not in `role-table-ruled.md`): `chio.capability.v1`, `chio.delegation-link.v1`, `chio.receipt.v1`, DPoP (`DPOP_SCHEMA`), `chio.threshold-approval-proposal.v1`, governed approval token, `chio.manifest.v1`, aggregate budget root binding, `chio.receipt-disclosure.v1`, recovery signed confined disclosure, endorsement, artifact certificate and archive manifest.

Deleted ids (CHIO-PQ-1 deleted-ids section) with code or data here:

- delete: `chio.econsim.qualification-matrix.v1` (`CF/src/econsim.rs:8, 100, 218-231`; `CF/src/bin/chio_econsim_runner.rs:149-152, 211`)
- delete: `chio.trace-observation.v1` (`CF/src/native_suite.rs:39-40, 812-816, 889`; `CF/src/native_suite/tests.rs:4`)
- delete: `chio.signed-security-event.v1` (`CF/tests/active_defense.rs:691`; `CF/tests/active_defense/deception_dispatch.rs:32, 130`; vector `tests/bindings/vectors/security/signed-wire/positive/signed-security-event-envelope-v1.json` and its mutations `:283-301`)
- delete: `chio.signed-watermark-envelope.v1` (`CF/vectors/security/watermark/v1.json:27, 44`; `v1-rejections.json`)
- delete: `chio.declassification-grant.v1` (`CF/tests/active_defense.rs:879`)
- delete: `chio.anchor_batch.v1` (`CF/tests/anchor_batch_forged_root_rejected.rs:56`; `CF/tests/b3_anchor_batch_sync_path_rejected_under_public_witness.rs:155`; five more `anchor_batch_*` test files and `CF/tests/_generated/anchor_witness_state_ordering.rs`)
- delete: `chio.frost.authorization-slot-checkpoint.v1`, `chio.frost.authorization.v1`, `chio.frost.dkg-package.v1`, `chio.frost.dkg-round2-sealed.v1`, `chio.frost.epoch-checkpoint.v1`, `chio.frost.roster.v1` (`CF/tests/frost_quorum.rs:74, 81, 88, 95, 102, 109`)
- delete: `chio.iroh.transport-endorsement.v1` (`CF/tests/metrics_registry_consumed.rs:909, 921`) and the iroh transport directory bundle signed at `:943`
- delete: `chio.agent-web-proof-envelope.v1` (`CF/tests/eas_verax_display_only_projection.rs:5, 16`)
- delete: 153 of the 155 deleted ids appear as `wrapper_cases` in `tests/bindings/vectors/signing/wrapper/v1.json` (342 matching lines; absent: `chio.federation.transport.peer-auth.v1`, `chio.sd.presentation.v1`); signature cases over `chio.idp-key-snapshot.v1`, `chio.revocation-request.v1`, `chio.settlement-closure.v1`
- delete: deleted ids in `fixtures/proof-room`: 2,761 files (agent-web 561, enterprise-export 743, public-stages 662, disclosure-lineage 315, trust-market 177, runtime-security 114, public-settlement 74, minimal-passport 40, crypto-context 34, first-run 31, commerce-payments 3, swarm-authority 3, workflow-preflight 3, catalog.json 1)
- No deleted id in `tests/conformance`, `tests/replay`, `tests/e2e`, `tests/corpora`, `fixtures/econsim` or the two recovery fixtures (grep `-F -f` of the 155 ids).

## 5. Doc references (deleted-id-doc-references.md)

- `econsim`: line 64 `docs/security/toolchain/wire-schema-duplicates.md:537`; line 356 `spec/PROTOCOL.md:6228`; line 389 `spec/schemas/chio-econsim/v1/fixtures/qualification-matrix.positive.json:2`; line 390 `spec/schemas/chio-econsim/v1/qualification-matrix.schema.json:9`; line 901 `spec/schemas/signed-artifact-examples/chio.econsim.qualification-matrix.v1/captured-1.json:131`.
- Trace observation: line 551 `spec/schemas/chio-wire/v1/README.md:391`; line 633 `spec/schemas/chio-wire/v1/provenance/trace-observation.schema.json:253`; lines 1002-1005 `spec/schemas/signed-artifact-examples/chio.trace-observation.v1/captured-1.json` to `captured-4.json`.
- Signed watermark: line 548 `spec/schemas/chio-wire/v1/README.md:376`.
- Anchor batch (code owned by `chio-anchor`; CF tests only exercise it): lines 37, 320, 321, 370, 371, 467, 562-564, 856-857, 1335, 1336.
- No line in deleted-id-doc-references.md is under `tests/`, `fixtures/` or `crates/tooling/chio-conformance/` (the list covers `spec/` and `docs/` only).

## 6. Facts the skeleton could not settle

- The brief cites the deleted-ids section as CHIO-PQ-1 section 9.36; in `/Users/connor/backbay/worktrees/arc/pq-spec/spec/CHIO-PQ-1.md` it is section 9.34 (line 1201). deleted-id-doc-references.md also says 9.36.
- Which xtask or script step regenerates each `tests/bindings/vectors/**` file other than the wrapper and committed-receipt vectors (a4's `xtask/src/signed_fixtures.rs` holds the step list; not read here).
- Who reads `tests/replay/keys/chio-tee-corpus.pub` (no reader inside `tests/replay`; not searched in `scripts`, `.github` or `crates`).
- Who reads `CF/vectors/security/watermark/v1.json` (no reader inside `CF`).
- Where the econsim runner's `--signing-seed` file comes from: no invocation in `.github/workflows`, `scripts`, `Makefile` or `xtask/src` (only `scripts/check-review-slices.py:233` names `fixtures/econsim/**`).
- Which wave card owns `CF` as a whole and `tests/e2e`, `tests/bindings/support`, `tests/bindings/kotlin-mobile` and the two `fixtures/recovery-*.rs` files.
- Whether `CF/tests/protocol_primitives_authority_bindings.rs:392` and the other `artifact_digest()` users fall under the hedged-signing digest rule (cutover-wave-items lines 196-209).
- Whether the FFI symbol names with `_ed25519` in `tests/abi/chio-bindings-ffi.symbols` are renamed (ABI decision at the SDK wave, cutover-wave-items line 129).
- Whether the five `CF/tests/anchor_batch_*` files and `CF/tests/frost_quorum.rs` are deleted with their ids or rewritten (owners: `chio-anchor` wave, w2d).
- Per-file line lists for `Keypair::generate`, sign and verify in the 40 CF test files are counts only (section 2.8); exact lines were read for the files with fixed seeds or deleted ids.
