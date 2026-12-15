# skel-w7-fuzz: fuzz workspace and ClusterFuzzLite

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Read with `git show` and `git grep` on `origin/main`, one named subfolder at a time (`fuzz/fuzz_targets/`, `fuzz/src/`, `fuzz/tests/`, `fuzz/mutators/`, `fuzz/corpus/<target>/`, `.clusterfuzzlite/`) and one crate `src/` folder at a time for the delegated entry points. Nothing was built or run.

## 1. Crates

| Path | Purpose | Owning card |
|---|---|---|
| `fuzz/` (package `chio-fuzz`, lib `chio_fuzz`) | Standalone cargo-fuzz workspace (`fuzz/Cargo.toml:1-24`: "Standalone Cargo workspace so libFuzzer / nightly requirements do not leak into the main stable/MSRV workspace lanes"). Not a member of the root workspace. 36 `[[bin]]` targets in `fuzz/fuzz_targets/`, shared entries in `fuzz/src/entries.rs` and `fuzz/src/entries/`, one mutator (`fuzz/mutators/canonical_json.rs`), one smoke test (`fuzz/tests/smoke.rs`), 36 corpus folders under `fuzz/corpus/`. | None for the wave 7 work. Partial: `w2d` (the `frost_round2_envelope` target), `a8e` (`fuzz/Cargo.toml:83-86` vendored openssl line, `fuzz/Cargo.lock`), `a8e-2` (`fuzz/oss-fuzz/Dockerfile`), `a8d` (`fuzz/Cargo.lock`) |
| `.clusterfuzzlite/` (`Dockerfile`, `build.sh`, `project.yaml`) | ClusterFuzzLite build entry point; `build.sh:24-48` lists the target set, which must match `fuzz/oss-fuzz/build.sh` (`build.sh:13-14`). `project.yaml`: libFuzzer, address and undefined sanitizers, x86_64. | `a8e-2` (`Dockerfile` OpenSSL lines only) |
| `fuzz/oss-fuzz/` (`Dockerfile`, `build.sh`, `project.yaml`) | OSS-Fuzz copy; "source-of-truth" for the target list per `.clusterfuzzlite/build.sh:13`. | `a8e-2` (`Dockerfile` only) |

Registries that name each target: `fuzz/Cargo.toml` (`[[bin]]`), `fuzz/target-map.toml`, `fuzz/owners.toml`, `fuzz/corpus_metadata.toml`, `fuzz/tests/smoke.rs`, `.clusterfuzzlite/build.sh`, `fuzz/oss-fuzz/build.sh`. `w2d` (line 223) lists `.github/workflows/fuzz.yml:154` as another.

Crate dependencies of `chio-fuzz` that carry crypto (`fuzz/Cargo.toml:38-76`): `chio-core`, `chio-core-types`, `chio-kernel`, `chio-kernel-core` (`fuzz`), `chio-federation`, `chio-federation-authority`, `chio-credentials` (`fuzz`), `chio-did` (`fuzz`), `chio-anchor` (`fuzz`), `chio-commerce-order` (`fuzz`), `chio-attest-verify`, `chio-eval-receipt` (`crates/sdk/`), `chio-finding-worker`, `chio-settle`, `chio-control-plane` (optional, `fuzz`, feature `response_authority_protocol` at `:35`), `chio-revocation-oracle`, `chio-store-sqlite` (`fuzz`), `chio-conformance` (`fuzz`).

### 1.1 Fuzz targets that touch signing, verification or keys

Entry column: where the code under test is driven. "crate" means the target only calls a `fuzz` module inside a crate; the crypto site is in that crate, listed in 2.2.

| Target (`fuzz/fuzz_targets/`) | Entry | Signed artifact or verifier | Corpus files (with the text `signature`) |
|---|---|---|---|
| `capability_receipt.rs` | target file | `CapabilityToken` and `ChioReceipt` verify with embedded key | 14 (12) |
| `fuzz_merkle_checkpoint` (`merkle_checkpoint.rs`) | target file | `chio_kernel::build_checkpoint` signs; `evidence_verify::verify_checkpoint_signature` verifies | 3 (1) |
| `fuzz_tool_action` (`tool_action.rs`) | target file | `CapabilityToken::sign` and `sign_aggregate_family_root` | 12 (0) |
| `attest_verify.rs` | target file | `SigstoreVerifier::verify_bundle` | 3 (0) |
| `federation_trust_establishment.rs` | `fuzz/src/entries.rs:140-199` | `PeerHandshakeEnvelope` sign and verify | 3 (1) |
| `finding_worker_protocol.rs` | `fuzz/src/entries.rs:76-112` | `SignedFindingWorkerCapability`, `SignedFindingWorkerResult` verify with embedded key | 3 (0) |
| `eval_receipt_bundle.rs` | `fuzz/src/entries.rs:66-70` | `chio_eval_receipt::verify_bundle` | 3 (2) |
| `settlement_approval_witness.rs` | `fuzz/src/entries/settlement_approval_witness.rs` | `GovernedApprovalToken`, `SignedCapitalExecutionInstruction` sign and verify | 4 (0) |
| `frost_round2_envelope.rs` | `fuzz/src/entries/frost_round2_envelope.rs` | FROST round-2 envelope verify | 20 (20) |
| `jwt_vc_verify.rs`, `oid4vp_presentation.rs` | crate `chio-credentials/src/fuzz.rs` | passport JWT-VC and OID4VP verify under a fixed issuer seed | 5 (1), 4 (0) |
| `did_resolve.rs` | crate `chio-did/src/fuzz.rs` | DID document key parsing | 6 (0) |
| `receipt_log_replay.rs` | crate `chio-kernel-core/src/fuzz.rs` | receipt log verify | 7 (4) |
| `commerce_receipt_verify.rs` | crate `chio-commerce-order/src/fuzz.rs` | re-signs receipts under a fixed seed | 8 (7) |
| `anchor_bundle_verify.rs` | crate `chio-anchor/src/fuzz.rs` | `verify_proof_bundle` (`chio.anchor-proof-bundle.v1`) | 6 (0) |
| `response_authority_protocol.rs` | crate `chio-control-plane/src/security/active_response_authority/fuzz.rs` | Ed25519 `sign_wrapped` of the active-response authority request | 6 (0) |

Targets with no signing, verification or key use found (patterns in section 2): `a2a_envelope_decode`, `acp_envelope_decode`, `canonical_json`, `chio_yaml_parse`, `decision_model_artifact`, `manifest_roundtrip`, `mcp_envelope_decode`, `openapi_ingest`, `peers_lock_decode`, `fuzz_policy_parse_compile`, `policy_analyze`, `revocation_oracle_merkle` (Merkle inclusion only), `rollback_anchor_slots`, `response_lifecycle`, `fuzz_sql_parser`, `underwriting_policy_input`, `wasm_guard_escape`, `wasm_guard_smith` (the doc at `wasm_guard_escape.rs:8` names "signed-but-malicious modules" as an input class; no signing call), `wasm_preinstantiate_validate`, `wit_host_call_boundary`.

## 2. Crypto sites on origin/main

Patterns: `sign\|verify\|Keypair\|SigningKey\|VerifyingKey\|PublicKey\|ed25519\|p256\|p384\|ecdsa\|ring::\|from_seed\|generate\|load_key\|seed\|schema`, with "design", "signal", "assign" and the libFuzzer mutator `seed: u32` parameter filtered out.

### 2.1 In `fuzz/`

| Site | Kind | API or type | Schema id if visible |
|---|---|---|---|
| `fuzz/fuzz_targets/capability_receipt.rs:15` | verify | `CapabilityToken::verify_integrity_embedded_key` | capability token (`CHIO_CAPABILITY_SCHEMA`) |
| `fuzz/fuzz_targets/capability_receipt.rs:21` | verify | `ChioReceipt::verify_integrity_embedded_key` | `chio.receipt.v1` |
| `fuzz/fuzz_targets/merkle_checkpoint.rs:18, 48` | key-load | `key_seed: [u8; 32]` taken from fuzzer input | |
| `fuzz/fuzz_targets/merkle_checkpoint.rs:84` | key-gen | `chio_core::crypto::Keypair::from_seed(&key_seed)` | |
| `fuzz/fuzz_targets/merkle_checkpoint.rs:88-94` | sign | `chio_kernel::build_checkpoint(.., &keypair)` (also cited by `a2-route-signers.md:149` as a caller left compiling by the `Keypair` impl) | `chio.checkpoint_statement.v1` [not read in the target; role `Checkpoint` per w1b 3.4] |
| `fuzz/fuzz_targets/merkle_checkpoint.rs:102, 110, 118` | verify | `evidence_verify::verify_checkpoint_signature(&checkpoint, kernel_keys)`; tampered body and range must give `CheckpointError::InvalidSignature` | as above |
| `fuzz/fuzz_targets/merkle_checkpoint.rs:103, 113, 121` | verify | `evidence_verify::validate_checkpoint` | as above |
| `fuzz/fuzz_targets/tool_action.rs:33-34` | key-load | `issuer_seed`, `subject_seed: [u8; 32]` from fuzzer input | |
| `fuzz/fuzz_targets/tool_action.rs:449-450` | key-gen | `Keypair::from_seed(&input.issuer_seed)`, `Keypair::from_seed(&input.subject_seed)` | |
| `fuzz/fuzz_targets/tool_action.rs:463-464` | key-gen | fixed seeds `Keypair::from_seed(&[0x11; 32])`, `Keypair::from_seed(&[0x12; 32])` | |
| `fuzz/fuzz_targets/tool_action.rs:232` | sign | `CapabilityToken::sign_aggregate_family_root(body, .., issuer)` | capability token, aggregate budget root (`chio.aggregate-budget-root.v1`) |
| `fuzz/fuzz_targets/tool_action.rs:234` | sign | `CapabilityToken::sign(body, issuer)` | capability token |
| `fuzz/fuzz_targets/attest_verify.rs:7, 44` | verify | `chio_attest_verify::{SigstoreVerifier, ExpectedIdentity}`; `verifier.verify_bundle(artifact, bundle_json, &expected)` | Sigstore bundle (not a Chio id) |
| `fuzz/src/entries.rs:3` | key-gen (import) | `chio_core_types::crypto::Keypair` | |
| `fuzz/src/entries.rs:68` | verify | `chio_eval_receipt::verify_bundle(bundle_json)` | `chio.eval-report.bundle.v1` (`crates/sdk/chio-eval-receipt/src/lib.rs:34`) |
| `fuzz/src/entries.rs:83` | verify | `SignedFindingWorkerCapability::verify_signature(&capability.signer_key)` (key taken from the input) | `chio.finding.worker-capability.v1` (`crates/platform/chio-finding-worker/src/protocol.rs:9`) |
| `fuzz/src/entries.rs:110` | verify | `SignedFindingWorkerResult::verify_signature(&envelope.signer_key)` | `chio.finding.worker-result.v1` (`protocol.rs:12`) [which id the signed result uses was not read] |
| `fuzz/src/entries.rs:147` | verify | `PeerHandshakeEnvelope::verify_integrity_embedded_key` | `chio.federation-kernel-handshake.v1` [from w1b 3.4 `FederationIdentity`; the constant was not read in `chio-federation`] |
| `fuzz/src/entries.rs:116-122, 157-165` | key-gen | `seed_at(data, 0 / 32)` then `Keypair::from_seed(&local_seed)`, `Keypair::from_seed(&remote_seed)` | |
| `fuzz/src/entries.rs:170-174` | key-load | `KernelTrustExchange::new(.., local_keypair).with_trusted_peer("kernel.remote", remote_keypair.public_key())` | |
| `fuzz/src/entries.rs:179-185` | sign | `PeerHandshakeEnvelope::sign(.., &remote_keypair)` | as `:147` |
| `fuzz/src/entries.rs:190, 192` | verify | `verify_integrity_embedded_key`; `exchange.accept_envelope(..)` | as `:147` |
| `fuzz/src/entries/frost_round2_envelope.rs:1, 16` | key-gen | `Keypair::from_seed(&[i + 1; 32]).public_key()` as `transport_public_key` | |
| `fuzz/src/entries/frost_round2_envelope.rs:38` | verify | `envelope.verify(config)` | `chio.frost.dkg-round2-sealed.v1` [inferred from the target name; not read] |
| `fuzz/src/entries/settlement_approval_witness.rs:45-46` | key-gen | `Keypair::from_seed(&[91; 32])` (approver), `[92; 32]` (subject) | |
| `fuzz/src/entries/settlement_approval_witness.rs:47-61` | sign | `GovernedApprovalToken::sign(..)` ("fixed approval signer") | `chio.governed-approval-token.v1` (`chio-core-types/src/capability/governance.rs:26`) |
| `fuzz/src/entries/settlement_approval_witness.rs:64-75, 84-85, 125, 138` | verify | `verify_governed_approval(..)`; a corrupted token must give "settlement approval signature invalid" | as above |
| `fuzz/src/entries/settlement_approval_witness.rs:24` | verify | `input.decode_signed::<serde_json::Value>()` | not read |
| `fuzz/src/entries/settlement_approval_witness.rs:93` | key-gen | `Keypair::from_seed(&[93; 32])` (capital signer) | |
| `fuzz/src/entries/settlement_approval_witness.rs:94-95` | sign | `SignedCapitalExecutionInstruction::sign(body, &capital_signer)` | not read |
| `fuzz/src/entries/settlement_approval_witness.rs:97-99` | verify | `.verify_signature(&capital_signer.public_key())` | as above |
| `fuzz/tests/smoke.rs` | none directly | loads every corpus seed through the entry functions; `assert_seed_floor` requires a minimum seed count per target (`:103-107`) | |
| `fuzz/mutators/canonical_json.rs` | none | structure-aware JSON mutator; `seed: u32` is the libFuzzer mutation seed, not a key | |
| `.clusterfuzzlite/` | none found | `build.sh`, `Dockerfile`, `project.yaml` | |

Count: 31 rows with a crypto kind in `fuzz/`.

### 2.2 Delegated entry points inside crates (the crate's wave owns the file)

| Site | Kind | API or type | Schema id | Card |
|---|---|---|---|---|
| `crates/trust/chio-credentials/src/fuzz.rs:38` | key-load | `chio_core::{Keypair, PublicKey}` | | none |
| `crates/trust/chio-credentials/src/fuzz.rs:62-64` | key-gen | `Keypair::from_seed(&FUZZ_ISSUER_SEED).public_key()`; module doc `:17-34` says the issuer is fixed so the verifier "always returns at the signature-check step" | passport JWT-VC | none |
| `crates/trust/chio-credentials/src/fuzz.rs:41, 87` | verify | `verify_chio_passport_jwt_vc_json`, `verify_oid4vp_direct_post_response` | | none |
| `crates/kernel/chio-kernel-core/src/fuzz.rs:54, 98` | verify | `ChioReceipt::verify_integrity_embedded_key` | `chio.receipt.v1` | `w2c` (its section 2 row for `fuzz.rs` describes `verify_signature(&fuzz_receipt_key())` with `Keypair::from_seed(&[0x5a; 32])`, which is not what `origin/main` shows at `:98`) |
| `crates/platform/chio-commerce-order/src/fuzz.rs:57` | key-gen | `const FIXTURE_SIGNER_SEED: [u8; 32] = [7; 32]` | | none |
| `crates/platform/chio-commerce-order/src/fuzz.rs:26, 115, 138-139` | key-load | `Keypair::from_seed(&FIXTURE_SIGNER_SEED)`; `trusted_key()` returns its public key | | none |
| `crates/platform/chio-commerce-order/src/fuzz.rs:98, 171-177` | sign | `ChioReceipt::sign(body, &self.signer)` (re-sign mode, bit 0 of `mode`) | `CHIO_RECEIPT_SCHEMA` | none |
| `crates/economy/chio-anchor/src/fuzz.rs:5, 9, 12` | verify | `verify_proof_bundle`, `verify_checkpoint_publication_records` | `chio.anchor-proof-bundle.v1` | `a8u` (main, Phase A) |
| `crates/trust/chio-did/src/fuzz.rs:60` | key-load | `DidChio::from_str`, `resolve_did_chio`, `DidService::new` (per `w2b` line 24) | | `w2b` |
| `crates/platform/chio-control-plane/src/security/active_response_authority/fuzz.rs:3, 10` | key-gen | `Ed25519Backend::new(Keypair::from_seed(&[23; 32]))` | | none |
| `crates/platform/chio-control-plane/src/security/active_response_authority/fuzz.rs:25, 33-38, 112` | sign | `signer.sign_wrapped(ACTIVE_RESPONSE_AUTHORITY_REQUEST_SCHEMA, ..)` | `chio.active-response-policy-authority-request.v1` (deleted) | none |
| `crates/platform/chio-control-plane/src/security/active_response_authority/fuzz.rs:42-53` | verify | `verified.request()`; an unchanged signature presented to another trust context | as above | none |
| `crates/guards/chio-wasm-guards/src/fuzz.rs`, `chio-conformance/src/fuzz.rs`, `chio-store-sqlite/src/fuzz.rs`, `chio-quarantine/src/fuzz.rs`, `chio-acp-edge`, `chio-mcp-edge`, `chio-config`, `chio-openapi-mcp-bridge` | none found | same patterns | `chio.response-runtime-trace.v1` appears as a literal in `chio-quarantine/src/fuzz.rs:272` (test data) | |

Count: 12 rows with a crypto kind in crate entry points.

### 2.3 Corpus seeds that hold signed bytes

Counted with `git grep -l -i signature` per `fuzz/corpus/<target>/`: `capability_receipt` 12 of 14, `commerce_receipt_verify` 7 of 8, `receipt_log_replay` 4 of 7, `eval_receipt_bundle` 2 of 3, `federation_trust_establishment` 1 of 3, `fuzz_merkle_checkpoint` 1 of 3, `jwt_vc_verify` 1 of 5, `frost_round2_envelope` 20 of 20. Every other corpus folder: 0. Corpus seeds are in the wave 8 regeneration list (`MASTER-PLAN.md` section 6, wave 8: "corpus seeds"; `w1a` line 217: `fuzz/corpus/` regenerated at the freeze and in wave 8).

## 3. cutover-wave-items.md entries naming these folders

- Line 22, under "Delete four federation export ids": "No match under ... `formal` or `fuzz`."
- Lines 34-40, "**Adversarial suite: the Sigstore attack class** (lead ruling 2026-12-12: Sigstore is deleted completely at the cutover; proposed owner: the wave card that holds `chio-attest-verify` ...)". Line 38: "Other verification assets that exist only for Sigstore and go with it ..." and line 39: "A replacement fuzz target and mutants glob for the ML-DSA manifest verifier belong to the same card, so the trust boundary does not lose its fuzzing and mutation coverage when the Sigstore ones go." This names the `attest_verify` target.
- Line 180, "## Whole-workspace generators on the cutover branch (ruled 2026-12-12)": generators are not run on intermediate waves. `fuzz/` is its own workspace and is not named.
- No other item names `fuzz/` or `.clusterfuzzlite/`.

## 4. Role-table ids

`role-table-ruled.md` has no row whose sign or verify site is in `fuzz/` or `.clusterfuzzlite/`. Ids exercised here with a role from `w1b-keyset-roles-seal.md` section 3.4: `chio.receipt.v1` (Receipt), capability token (Capability), aggregate budget root (Capability), `chio.checkpoint_statement.v1` (Checkpoint), `chio.federation-kernel-handshake.v1` (FederationIdentity), governed approval token (Subject).

Deleted ids (CHIO-PQ-1 deleted-ids section) with code or seeds here:

- delete: `chio.anchor-proof-bundle.v1` (`fuzz/corpus/anchor_bundle_verify/bundle_minimal.bin:1`, `bundle_truncated.bin:1`, `bundle_with_bogus_proof.bin:1`; target `fuzz/fuzz_targets/anchor_bundle_verify.rs`; crate entry `crates/economy/chio-anchor/src/fuzz.rs:9`)
- delete: `chio.anchor-inclusion-proof.v1` (`fuzz/corpus/anchor_bundle_verify/bundle_with_bogus_proof.bin:1`)
- delete: `chio.active-response-policy-authority-request.v1` (`crates/platform/chio-control-plane/src/security/active_response_authority/fuzz.rs:25, 35, 112`; target `fuzz/fuzz_targets/response_authority_protocol.rs`; `fuzz/Cargo.toml:35, 315-317`; `fuzz/target-map.toml:440-443`; `fuzz/owners.toml:19`; `fuzz/corpus_metadata.toml:1206-1231, 1254-1255`; `fuzz/tests/smoke.rs:64`; `.clusterfuzzlite/build.sh:47, 101`; `fuzz/oss-fuzz/build.sh:42, 61`; corpus `fuzz/corpus/response_authority_protocol/` (6 files))
- delete: `chio.frost.dkg-round2-sealed.v1` and the FROST family (target `frost_round2_envelope`; owned by `w2d` line 223, which lists `fuzz/Cargo.toml:331-332`, `fuzz/target-map.toml:454-458`, `fuzz/owners.toml:151`, `fuzz/src/entries.rs`, `fuzz/tests/smoke.rs`, `fuzz/oss-fuzz/build.sh`, `fuzz/corpus_metadata.toml`, `.github/workflows/fuzz.yml:154`; also `.clusterfuzzlite/build.sh:46`, `fuzz/corpus_metadata.toml:1266-1381`, `fuzz/tests/smoke.rs:36, 367-370`)

`git grep -F -f <deleted ids>` found no deleted id in `fuzz/fuzz_targets/`, `fuzz/src/`, `fuzz/tests/` or `.clusterfuzzlite/`. The FROST corpus files matched because they carry FROST data, not an id string.

## 5. Doc references

No line of `deleted-id-doc-references.md` is under `fuzz/` or `.clusterfuzzlite/`; the list covers `spec/` and `docs/` only. Fuzz docs found by the cards, not in that list: `docs/fuzzing/continuous.md` lines 375 and 383-388 (named by `w2c` line 170), lines 193 and 246 (named by `a8e-2` line 80).

## 6. Facts the skeleton could not settle

- The brief cites CHIO-PQ-1 section 9.36 for deleted ids; in `/Users/connor/backbay/worktrees/arc/pq-spec/spec/CHIO-PQ-1.md` the section is 9.34 ("Deleted ids", line 1201). `deleted-id-doc-references.md` also says 9.36.
- Which card owns `chio-commerce-order/src/fuzz.rs`, `chio-credentials/src/fuzz.rs` and the `chio-control-plane` active-response fuzz module: no written card names them.
- Whether the `response_authority_protocol` target is deleted with the active-response authority flow, or kept for a remaining active-response id (`ActiveResponse` role, w1b 3.4).
- Whether `anchor_bundle_verify` is deleted with `chio.anchor-proof-bundle.v1`, given `a8u` pins its signer on main first.
- The schema ids of `PeerHandshakeEnvelope`, `SignedFindingWorkerResult` and `SignedCapitalExecutionInstruction`: the constants were not read.
- `w2c` describes `chio-kernel-core/src/fuzz.rs` as verifying under `Keypair::from_seed(&[0x5a; 32])`; on `origin/main` `:98` calls `verify_integrity_embedded_key`. Which one is current was not settled.
- Which corpus seeds are signed with which key, and whether they verify today (no run).
- Whether `.github/workflows/fuzz.yml`, `cflite_pr.yml` and `cflite_batch.yml` list targets by name beyond `fuzz.yml:154` (not read).
- Whether `fuzz/Cargo.lock` needs regeneration for the suite crates (`ml-dsa`) once `chio-core-types` changes in wave 1.
