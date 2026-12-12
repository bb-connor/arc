# skel-w2-trust: trust crates of wave 2 (owner card `w2-trust`)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: the nine crates that `crate-migration-order.md` assigns to `w2-trust` (wave 2, 9 crates, 245 hits). Read with `git ls-tree`, `git show` and `git grep` on `origin/main`, one crate folder at a time. Nothing was built or run.

## 1. Crates

Wave 2 for every crate (map rule 2: at least the wave of its deepest dependency). "Level" and "hits" are the map's columns.

| crate path | purpose (`Cargo.toml` description) | map line, level, hits | owning card | other cards that touch it |
|---|---|---|---|---|
| `crates/trust/chio-attest-verify` | "Chio shared Sigstore verification surface (supply-chain attestation)"; also TEE quote verifiers (`src/nitro.rs`, `src/sev_snp.rs`, `src/tdx.rs`, `src/tee_signature.rs`). Deps: `sigstore` 0.14, `p256`/`p384` 0.13 (optional) | 92, 2, 47 | `w2-trust` | a1a (`Cargo.toml` lines 38, 46, 60-76; deletes `tests/migration.rs`, `tests/v318_migration.rs` and two fixtures; README 31, ARCHITECTURE 79); a1b (`src/kani_public_harnesses.rs:101-106`, `tests/report_data_*.rs`, `src/quote.rs`); a5 (allowlist row `tee-quote-chain` for `ecdsa-nist`, `rsa`; `p256`/`p384` wrappers); a7g (`rcgen`, `Cargo.toml:58`; `src/sigstore/tests.rs`); a8s (deletes the tenant policy: `src/policy.rs`, `src/policy_loader.rs`, `tests/policy_loader.rs`, `tests/tenant_policy_resolver.rs`); w1a line 336 and w2c line 204 (this wave owns its `.kani/harnesses.toml` rows); w0 (4 Kani harnesses) |
| `crates/trust/chio-disclosure-lineage` | "Disclosure lineage verifier reports for Chio Transaction Passports" | 96, 2, 12 | `w2-trust` | none outside the role table (its six ids are deleted, section 4) |
| `crates/trust/chio-pheromone` | "Local Chio pheromone substrate and observation-cost evidence types" | 107, 2, 8 | `w2-trust` | w1x-pheromone-transit-deletion (deletes `chio-pheromone-relay` and `chio-pheromone-runtime`; the relay dev-depends on this crate, map line 260); a3 (pheromone schemas); a8w (relay routes); RT line 419: "The `chio-pheromone` crate survives only if a surviving crate needs its types, and w2-trust decides; otherwise it goes too" |
| `crates/trust/chio-reputation` | "Deterministic local reputation scoring for Chio agents" | 111, 2, 18 | `w2-trust` | a8ab (`src/lib.rs:38-40` listed as a consumer that already verifies against trusted kernel keys); f2-control-plane-registry (scorecard body `src/model.rs:250-264`, `MetricValue` `:63-68`; finding F9, floats in signed bodies) |
| `crates/trust/chio-revocation-oracle` | "Chio revocation oracle: signed sparse-Merkle epoch roots, freshness windows, and passport-bridge revocation lookups" | 113, 2, 58 | `w2-trust` | a2 (route signers; test `from_backend_signs_under_the_backend_identity` in `src/signer.rs`); a7i (public revocation root route); f2-control-plane-registry (`EpochRoot` body `src/api.rs:85-92`; partner mirror `src/sqlite/partner_mirror.rs:145-146`); w2c F10 (w2c line 360) and w3a F12 (`RevocationSnapshot.root_hash`) |
| `crates/trust/chio-tee-frame` | "Wire format for Chio TEE replay frames (kernel decision capture)" | 118, 2, 21 | `w2-trust` | a2 (`chio-cli` `verify_tenant_sig` delegates to `src/schema.rs:131`); a5 (row `tee-quote-chain`); `skel-w5-sweep.md` line 437 (`chio-tee` `tenant_sig` format is defined here) |
| `crates/trust/chio-custody-hw` | "Chio hardware custody surface (HybridBackend-signed capabilities, replay-resistant nonce store, revocation cascade)" | 122, 3, 73 | `w2-trust` | a1a (`Cargo.toml` description line 3 and `pq` feature 27-33; `tests/mint_signed.rs` `mod hybrid` 226-281; doc lines); a5 (`webauthn-es256` wrapper for the `p256` dev-dependency); a7c ([U] x509-parser `verify` feature, `Cargo.toml:80`); a7g (jsonwebtoken 10, x509-parser 0.18, `src/attestation/*`); a8e (webauthn-rs 0.6.3, `p256` dev-dependency, `src/verifier.rs` tests); w3c line 522 (w3c follows w2-trust for `chio-kernel-mobile`); w9a (p256 wrapper kept) |
| `crates/trust/chio-governance` | "Chio generic governance charters and case evaluation" | 125, 3, 0 | `w2-trust` | w1b line 139 (`GovernanceAuthority` signs only `chio.governance-receipt.v1`, `src/authorization.rs:7`) and line 138 (`chio.capability-lease.v1` under `Capability`, `src/lease.rs:7`); f2-control-plane-registry (governance case body `src/generic.rs:186-214`); w2d line 214 (frontier row of `chio-federation-authority` waits for the wave holding `chio-governance`) |
| `crates/trust/chio-weights` | "Chio model-card surface (signed weights cards, cosign bundle helper, kernel binding refusal, chio bind --card)"; depends on `chio-attest-verify` | 130, 3, 8 | `w2-trust` | a1a line 330 (free-form signing labels, not on the A1 list); a8s (`src/bundle.rs:79` is the last Sigstore caller, a8s line 180); f2-cli-operator-config (`ModelCard` body `src/card.rs:154-176`; schema `spec/schemas/model-card.v1.json`); w3a line 327 (`evaluate_weights_binding` takes `VerifiedModelCard`); w0 (4 Kani harnesses); `skel-w4-guards.md` line 69 (`chio-guards` takes `VerifiedModelCard`) |

Workspace dependencies (map): every crate depends on `chio-core-types` (w1a). `chio-custody-hw` also depends on `chio-file-custody`, `chio-revocation-oracle` and `chio-sqlite-file-identity`; `chio-governance` on `chio-listing` (`w2e`); `chio-weights` on `chio-attest-verify` and `chio-lineage`. Dev-dependency back edges (map rule 4): `chio-weights` tests need `chio-provider-conformance` (`w4-protocol`, map line 269); `chio-pheromone-relay` (`w1x`) tests need `chio-pheromone` (map line 260).

Direct crypto dependencies: `chio-attest-verify` (`sigstore`, `p256`, `p384`, `sha2`); `chio-custody-hw` (`rand_core`, `sha2`, webauthn-rs, jsonwebtoken, x509-parser); `chio-pheromone`, `chio-revocation-oracle`, `chio-weights` (`sha2`). No crate names `ed25519-dalek`; Chio signatures go through `chio-core-types` (`Keypair`, `sign_wrapped`, `verify_wrapped`, `SigningBackend`).

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time (the script of the wave 4 skeletons, with one change: files named `tests_*.rs` or `test_*.rs` count as test, because each is included only from a test module). Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`, `from_sec1`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `Signature::from_hex`, `SigningAlgorithm::Ed25519`, `is_weak_ed25519`; w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`, `key_id()`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; `verify_*` functions that check no signature (hash, digest, inclusion proof, OTS). "prod" means `src/` (and `build.rs`) outside `#[cfg(test)]` modules and functions and outside test-only files. Production rows are listed one per line and include function definitions as well as call sites; many `verify` rows are validators that call `verify_signature` on a signed envelope, and some are not signature checks at all (the "API or type" column is the matched tokens, not a reading of the types). Test sites are counted per file. Notes marked [R] were read by hand. Extra counts, by `git grep -c` per crate folder: `frost` (case-insensitive; w2d deletes the FROST dependency), `secp256k1|k256|ecrecover|eip712` (EVM), and `CryptoFloor|crypto_floor|hybrid` (a1a).

Extra counts: `frost` 0 and EVM 0 in all nine crates; `CryptoFloor|crypto_floor|hybrid` 90 (`chio-attest-verify`), 17 (`chio-custody-hw`), 18 (`chio-weights`), 0 elsewhere.

### `crates/trust/chio-attest-verify`

Counts: 24 production rows, 253 test rows, 87 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/nitro.rs:161` | `verify_collateral` | verify | verify_collateral |  |
| `src/nitro.rs:200` | `verify_quote` | verify | verify_quote |  |
| `src/nitro.rs:237` | `verify_quote` | verify | verify_collateral |  |
| `src/nitro.rs:238` | `verify_quote` | verify | verify_signature |  |
| `src/nitro.rs:258` | `verify_quote` | verify | verify_document_timestamp |  |
| `src/nitro.rs:270` | `verify_document_timestamp` | verify | verify_document_timestamp |  |
| `src/policy_loader.rs:130` | `load_signed` | verify | verify_bytes |  |
| `src/sev_snp.rs:212` | `verify_collateral` | verify | verify_collateral |  |
| `src/sev_snp.rs:246` | `verify_quote` | verify | verify_quote |  |
| `src/sev_snp.rs:252` | `verify_quote` | verify | verify_collateral |  |
| `src/sigstore/core.rs:92` | `verify_bytes` | verify | verify_bytes |  |
| `src/sigstore/core.rs:117` | `verify_bytes` | verify | verify_signature,verify_signature_bytes |  |
| `src/sigstore/core.rs:129` | `verify_bundle` | verify | verify_bundle |  |
| `src/sigstore/validators.rs:35` | `validate_against_fulcio` | verify | verify_for_usage |  |
| `src/sigstore/validators.rs:76` |  | verify | verify_signature,verify_signature_bytes |  |
| `src/sigstore/validators.rs:81` | `verify_signature_bytes` | verify | Signature,verify_signature,Sigstore |  |
| `src/sigstore/validators.rs:85` | `verify_signature_bytes` | verify | Signature,verify_signature,Sigstore |  |
| `src/tdx.rs:123` | `verify_collateral` | verify | verify_collateral |  |
| `src/tdx.rs:159` | `verify_quote` | verify | verify_quote |  |
| `src/tdx.rs:164` | `verify_quote` | verify | verify_collateral |  |
| `src/tee_signature.rs:23` | `verify_p256_signature_with_attestation_key` | verify | verify |  |
| `src/tee_signature.rs:44` | `verify_p384_signature_with_attestation_key` | verify | verify |  |
| `src/tee_signature.rs:61` | `p384_verifying_key_from_attestation_key` | key-load | VerifyingKey,VerifyingKey::from |  |
| `src/tee_signature.rs:81` | `p256_verifying_key_from_attestation_key` | key-load | VerifyingKey,VerifyingKey::from |  |

Sigstore, Rekor or cosign references in production code (lines naming them, grouped by file):

| file | lines | count | functions |
|---|---|---|---|
| `build.rs` | 8-15 | 2 | `main` |
| `src/bin/tuf-rebake.rs` | 11-301 | 17 | `run`, `check_current`, `validate_existing_inputs`, `validate_rebaked_outputs`, `validate_sigstore_trusted_root`, `default_root_dir` |
| `src/lib.rs` | 39-183 | 7 | `expected_for_tenant` |
| `src/policy_loader.rs` | 38-115 | 3 | `load_signed` |
| `src/sigstore/bundle_verify.rs` | 5-86 | 12 | `run_async_bundle_verify`, `bundle_rekor_metadata`, `map_bundle_verification_error` |
| `src/sigstore/core.rs` | 5-165 | 31 | `with_embedded_root`, `build_trust_root`, `verify_bytes`, `verify_bundle` |
| `src/sigstore/identity.rs` | 5-12 | 2 | `match_identity` |
| `src/sigstore/material.rs` | 1-16 | 3 |  |
| `src/sigstore/mod.rs` | 38-42 | 2 |  |
| `src/sigstore/policy.rs` | 1-18 | 3 | `verify` |
| `src/sigstore/validators.rs` | 4-77 | 5 | `validate_against_fulcio`, `verify_signature_bytes` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `examples/generate_nitro_fixtures.rs` | example | 2 | 0 | 5 | 0 | 0 | 0 |  |
| `examples/generate_sev_snp_fixtures.rs` | example | 3 | 0 | 4 | 0 | 0 | 0 |  |
| `examples/generate_tdx_fixtures.rs` | example | 4 | 0 | 5 | 0 | 0 | 0 |  |
| `src/kani_public_harnesses.rs` | fuzz/kani | 0 | 8 | 1 | 0 | 0 | 0 |  |
| `src/lib.rs` | test (inline mod) | 0 | 3 | 0 | 0 | 0 | 0 |  |
| `src/sigstore/tests.rs` | test | 0 | 6 | 0 | 0 | 0 | 0 |  |
| `tests/adversarial_suite.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/cross_backend_conformance.rs` | test | 0 | 3 | 5 | 0 | 0 | 0 |  |
| `tests/expect_report_data.rs` | test | 1 | 1 | 11 | 0 | 0 | 0 |  |
| `tests/integration.rs` | test | 0 | 13 | 0 | 0 | 0 | 0 |  |
| `tests/migration.rs` | test | 5 | 13 | 2 | 0 | 3 | 0 |  |
| `tests/nitro_root_rotation.rs` | test | 0 | 5 | 6 | 0 | 0 | 0 |  |
| `tests/nitro_unit.rs` | test | 2 | 22 | 3 | 0 | 0 | 0 |  |
| `tests/policy_loader.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `tests/report_data_allocations.rs` | test | 0 | 0 | 1 | 0 | 0 | 0 |  |
| `tests/report_data_symbolic_domain.rs` | test | 0 | 0 | 1 | 0 | 0 | 0 |  |
| `tests/sev_snp_integration.rs` | test | 0 | 3 | 4 | 0 | 0 | 0 |  |
| `tests/sev_snp_unit.rs` | test | 4 | 20 | 3 | 0 | 0 | 0 |  |
| `tests/sigstore_negative.rs` | test | 0 | 7 | 0 | 0 | 0 | 0 |  |
| `tests/tdx_integration.rs` | test | 0 | 6 | 9 | 0 | 0 | 0 |  |
| `tests/tdx_unit.rs` | test | 4 | 13 | 16 | 0 | 0 | 0 |  |
| `tests/v318_migration.rs` | test | 3 | 6 | 7 | 0 | 7 | 0 |  |

Read by hand [R]:
- Sigstore surface (all production lines above in the Sigstore table): `src/sigstore/` (`SigstoreVerifier`, `verify_bytes` `core.rs:92-127`, `verify_bundle` `:129-167`, Fulcio chain `validators.rs:12-40`, signature `validators.rs:76-86` through `sigstore::crypto::CosignVerificationKey`), the embedded root `src/sigstore/mod.rs:42` (`sigstore-root/trusted_root.json`), `build.rs:8-15`, `src/bin/tuf-rebake.rs`. `AttestVerifier`, `ExpectedIdentity` and `VerifiedAttestation` are in `src/lib.rs:53-183`.
- Tenant policy: `src/policy_loader.rs:109-130` (`load_signed` verifies a policy file with an `AttestVerifier`); `src/policy.rs` exists. Card a8s part B (deletes them) is not merged at `2949907fc5`.
- TEE quote verifiers (third-party evidence, WS6 boundary, allowlist row `tee-quote-chain`): `src/nitro.rs:238` (COSE signature), `src/tee_signature.rs:23, 44` (`p256`/`p384` ECDSA `.verify`), `:61, 81` (SEC1 key load from the attestation key). `verify_collateral` and `verify_document_timestamp` rows in `nitro.rs`, `sev_snp.rs`, `tdx.rs` check collateral and time, not a signature.
- Floor and hybrid: 90 lines match `CryptoFloor|crypto_floor|hybrid` in the folder; a1a deletes the `pq` feature (`Cargo.toml:46`) and two migration tests.

### `crates/trust/chio-disclosure-lineage`

Counts: 30 production rows, 43 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/types.rs:4` |  | schema | "chio.disclosure.crypto-context-report.v1" | `DISCLOSURE_LINEAGE_VERIFIER_REPORT_SCHEMA_V1,chio.disclosure.capsule.v1,chio.disclosure.crypto-context-report.v1,chio.disclosure.leakage-ledger.v1,chio.lineage.signed-subgraph.v1` |
| `src/types.rs:5` |  | schema | "chio.disclosure.capsule.v1" | `DISCLOSURE_LINEAGE_VERIFIER_REPORT_SCHEMA_V1,chio.disclosure.capsule.v1,chio.disclosure.leakage-ledger.v1,chio.disclosure.lineage-verifier-report.v1,chio.lineage.signed-subgraph.v1` |
| `src/types.rs:6` |  | schema | "chio.lineage.signed-subgraph.v1" | `DISCLOSURE_LINEAGE_VERIFIER_REPORT_SCHEMA_V1,DISCLOSURE_VERIFIER_PRIVACY_PROFILE_SCHEMA_V1,chio.disclosure.leakage-ledger.v1,chio.disclosure.lineage-verifier-report.v1,chio.lineage.signed-subgraph.v1` |
| `src/types.rs:7` |  | schema | "chio.disclosure.leakage-ledger.v1" | `DISCLOSURE_LINEAGE_VERIFIER_REPORT_SCHEMA_V1,DISCLOSURE_VERIFIER_PRIVACY_PROFILE_SCHEMA_V1,chio.disclosure.leakage-ledger.v1,chio.disclosure.lineage-verifier-report.v1,chio.disclosure.verifier-privacy-profile.v1` |
| `src/types.rs:9` |  | schema | "chio.disclosure.lineage-verifier-report.v1" | `DISCLOSURE_VERIFIER_PRIVACY_PROFILE_SCHEMA_V1,chio.disclosure.lineage-verifier-report.v1,chio.disclosure.verifier-privacy-profile.v1` |
| `src/types.rs:11` |  | schema | "chio.disclosure.verifier-privacy-profile.v1" | `chio.disclosure.verifier-privacy-profile.v1` |
| `src/verifier.rs:140` | `sign_lineage_subgraph` | sign | sign_lineage_subgraph |  |
| `src/verifier.rs:153` | `sign_lineage_subgraph` | sign | sign_wrapped | `chio.lineage.signed-subgraph.v1` |
| `src/verifier.rs:157` | `sign_lineage_subgraph` | key-encoding | public_key().to_hex |  |
| `src/verifier.rs:158` | `sign_lineage_subgraph` | key-encoding | signature.to_hex |  |
| `src/verifier.rs:162` | `sign_crypto_context_report` | sign | sign_crypto_context_report |  |
| `src/verifier.rs:170` | `sign_crypto_context_report` | sign | sign_wrapped | `DISCLOSURE_CRYPTO_CONTEXT_REPORT_SCHEMA_V1` |
| `src/verifier.rs:175` | `sign_crypto_context_report` | key-encoding | public_key().to_hex |  |
| `src/verifier.rs:176` | `sign_crypto_context_report` | key-encoding | signature.to_hex |  |
| `src/verifier.rs:206` | `verify_disclosure_lineage_bundle` | verify | verify_disclosure_lineage_bundle |  |
| `src/verifier.rs:209` | `verify_disclosure_lineage_bundle` | verify | verify_disclosure_lineage_bundle_with_trust |  |
| `src/verifier.rs:212` | `verify_disclosure_lineage_bundle_with_trust` | verify | verify_disclosure_lineage_bundle_with_trust |  |
| `src/verifier.rs:228` | `verify_disclosure_lineage_bundle_with_trust` | verify | verify_crypto_context_report_signature_with_trust |  |
| `src/verifier.rs:447` | `validate_lineage` | verify | verify_lineage_signature |  |
| `src/verifier.rs:451` | `verify_lineage_signature` | verify | verify_lineage_signature |  |
| `src/verifier.rs:462` | `verify_lineage_signature` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/verifier.rs:467` | `verify_lineage_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/verifier.rs:470` | `verify_lineage_signature` | verify | verify_wrapped | `chio.lineage.signed-subgraph.v1` |
| `src/verifier.rs:485` | `verify_crypto_context_report_signature` | verify | verify_crypto_context_report_signature |  |
| `src/verifier.rs:488` | `verify_crypto_context_report_signature` | verify | verify_crypto_context_report_signature_with_trust |  |
| `src/verifier.rs:491` | `verify_crypto_context_report_signature_with_trust` | verify | verify_crypto_context_report_signature_with_trust |  |
| `src/verifier.rs:503` | `verify_crypto_context_report_signature_with_trust` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/verifier.rs:508` | `verify_crypto_context_report_signature_with_trust` | key-encoding | Signature,Signature::from_hex |  |
| `src/verifier.rs:513` | `verify_crypto_context_report_signature_with_trust` | verify | verify_wrapped | `DISCLOSURE_CRYPTO_CONTEXT_REPORT_SCHEMA_V1` |
| `src/verifier.rs:529` | `is_trusted_public_key` | key-encoding | _key.to_hex |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/disclosure_lineage.rs` | test | 8 | 31 | 2 | 0 | 0 | 2 | `chio.disclosure.leakage-ledger.v1`, `chio.receipt-lineage-statement.v1`, `chio.receipt.v1` |

Read by hand [R]: two signers, `sign_lineage_subgraph` (`src/verifier.rs:140-153`, `chio.lineage.signed-subgraph.v1`) and `sign_crypto_context_report` (`:162-170`, `chio.disclosure.crypto-context-report.v1`), both `sign_wrapped` with a caller `Keypair`; their callers are the CLI proof fixture (`PF/fixture.rs`, RT lines 72, 113). Verifiers `verify_lineage_signature` (`:459-472`) and `verify_crypto_context_report_signature_with_trust` (`:503-529`) parse hex keys and signatures. Every id the crate defines is deleted (section 4).

### `crates/trust/chio-pheromone`

Counts: 57 production rows, 53 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:30` |  | schema | _SCHEMA: &str =,"chio.pheromone-deposit.v1" | `PHEROMONE_OBSERVATION_COST_STATEMENT_SCHEMA,PHEROMONE_OBSERVATION_COST_TELEMETRY_ROOT_SCHEMA,chio.pheromone-cost-commitment.v1,chio.pheromone-deposit.v1,chio.pheromone-observation-cost-statement.v1` |
| `src/lib.rs:31` |  | schema | _SCHEMA: &str =,"chio.pheromone-cost-commitment.v1" | `PHEROMONE_OBSERVATION_COST_STATEMENT_SCHEMA,PHEROMONE_OBSERVATION_COST_TELEMETRY_ROOT_SCHEMA,chio.pheromone-cost-commitment.v1,chio.pheromone-observation-cost-statement.v1,chio.pheromone-observation-cost-telemetry-root.v1` |
| `src/lib.rs:32` |  | schema | _SCHEMA: &str = | `PHEROMONE_OBSERVATION_COST_STATEMENT_SCHEMA,PHEROMONE_OBSERVATION_COST_TELEMETRY_ROOT_SCHEMA,chio.pheromone-observation-cost-leaf.v1,chio.pheromone-observation-cost-statement.v1,chio.pheromone-observation-cost-telemetry-root.v1` |
| `src/lib.rs:33` |  | schema | "chio.pheromone-observation-cost-statement.v1" | `PHEROMONE_OBSERVATION_COST_TELEMETRY_ROOT_SCHEMA,PHEROMONE_OBSERVATION_COST_VERIFIER_ROOT_SCHEMA,chio.pheromone-observation-cost-leaf.v1,chio.pheromone-observation-cost-statement.v1,chio.pheromone-observation-cost-telemetry-root.v1` |
| `src/lib.rs:34` |  | schema | _SCHEMA: &str = | `PHEROMONE_OBSERVATION_COST_TELEMETRY_ROOT_SCHEMA,PHEROMONE_OBSERVATION_COST_VERIFIER_ROOT_SCHEMA,chio.pheromone-observation-cost-leaf.v1,chio.pheromone-observation-cost-telemetry-root.v1,chio.pheromone-observation-cost-verifier-root.v1` |
| `src/lib.rs:35` |  | schema | "chio.pheromone-observation-cost-telemetry-root.v1" | `PHEROMONE_OBSERVATION_COST_VERIFIER_ROOT_SCHEMA,chio.pheromone-observation-cost-leaf.v1,chio.pheromone-observation-cost-telemetry-root.v1,chio.pheromone-observation-cost-verifier-root.v1,chio.pheromone-workflow-context.v1` |
| `src/lib.rs:36` |  | schema | _SCHEMA: &str =,"chio.pheromone-observation-cost-leaf.v1" | `PHEROMONE_OBSERVATION_COST_VERIFIER_ROOT_SCHEMA,chio.pheromone-concentration.v1,chio.pheromone-observation-cost-leaf.v1,chio.pheromone-observation-cost-verifier-root.v1,chio.pheromone-workflow-context.v1` |
| `src/lib.rs:37` |  | schema | _SCHEMA: &str = | `PHEROMONE_OBSERVATION_COST_VERIFIER_ROOT_SCHEMA,chio.pheromone-concentration.v1,chio.pheromone-observation-cost-verifier-root.v1,chio.pheromone-scarcity-policy.v1,chio.pheromone-workflow-context.v1` |
| `src/lib.rs:38` |  | schema | "chio.pheromone-observation-cost-verifier-root.v1" | `chio.pheromone-concentration.v1,chio.pheromone-observation-cost-verifier-root.v1,chio.pheromone-scarcity-policy.v1,chio.pheromone-scarcity-window-id.v1,chio.pheromone-workflow-context.v1` |
| `src/lib.rs:39` |  | schema | _SCHEMA: &str =,"chio.pheromone-workflow-context.v1" | `chio.observation.microunit.v1,chio.pheromone-concentration.v1,chio.pheromone-scarcity-policy.v1,chio.pheromone-scarcity-window-id.v1,chio.pheromone-workflow-context.v1` |
| `src/lib.rs:40` |  | schema | _SCHEMA: &str =,"chio.pheromone-concentration.v1" | `chio.observation.microunit.v1,chio.pheromone-concentration.v1,chio.pheromone-scarcity-policy.v1,chio.pheromone-scarcity-window-id.v1` |
| `src/lib.rs:41` |  | schema | _SCHEMA: &str =,"chio.pheromone-scarcity-policy.v1" | `chio.observation.microunit.v1,chio.pheromone-scarcity-policy.v1,chio.pheromone-scarcity-window-id.v1` |
| `src/lib.rs:42` |  | schema | _SCHEMA: &str =,"chio.pheromone-scarcity-window-id.v1" | `chio.observation.microunit.v1,chio.pheromone-scarcity-window-id.v1` |
| `src/lib.rs:43` |  | schema | "chio.observation.microunit.v1" | `chio.observation.microunit.v1` |
| `src/lib.rs:242` | `from` | hash-for-id | key_hash |  |
| `src/lib.rs:263` | `from` | hash-for-id | key_hash |  |
| `src/lib.rs:344` | `default` | hash-for-id | key_hash |  |
| `src/lib.rs:490` | `sign_deposit` | sign | sign_deposit |  |
| `src/lib.rs:497` | `sign_deposit` | sign | sign_wrapped | `chio.pheromone-deposit.v1` |
| `src/lib.rs:508` | `validate_deposit_for_admission` | verify | verify_deposit_signature |  |
| `src/lib.rs:622` | `scarcity_admissions_for_treaties` | verify | verify_observation_cost_commitment |  |
| `src/lib.rs:712` | `newcomer_discount_for_deposit` | hash-for-id | key_hash |  |
| `src/lib.rs:713` | `newcomer_discount_for_deposit` | hash-for-id | key_hash |  |
| `src/lib.rs:729` | `agent_passport_key_hash` | hash-for-id | PublicKey,key_hash |  |
| `src/lib.rs:731` | `agent_passport_key_hash` | key-encoding | ed25519,ed25519_bytes |  |
| `src/lib.rs:733` | `agent_passport_key_hash` | key-encoding | _key.to_hex |  |
| `src/lib.rs:740` | `agent_passport_jwk_thumbprint` | key-encoding | ed25519,ed25519_bytes |  |
| `src/lib.rs:742` | `agent_passport_jwk_thumbprint` | key-encoding | _key.to_hex |  |
| `src/substrate.rs:97` | `preflight_deposit_nonce` | hash-for-id | key_hash |  |
| `src/substrate.rs:240` | `query_concentration` | hash-for-id | key_hash |  |
| `src/validation.rs:14` |  | hash-for-id | key_hash |  |
| `src/validation.rs:37` | `validate_deposit_static` | hash-for-id | key_hash |  |
| `src/validation.rs:124` | `resolve_passport` | hash-for-id | key_hash |  |
| `src/validation.rs:125` | `resolve_passport` | verify | verify_deposit_signature |  |
| `src/validation.rs:135` | `resolve_passport` | hash-for-id | key_hash |  |
| `src/validation.rs:136` | `resolve_passport` | hash-for-id | key_hash |  |
| `src/validation.rs:157` | `verify_deposit_signature` | verify | verify_deposit_signature |  |
| `src/validation.rs:161` | `verify_deposit_signature` | verify | verify_wrapped | `chio.pheromone-deposit.v1` |
| `src/validation.rs:193` | `commit_admission_state` | hash-for-id | key_hash |  |
| `src/validation.rs:238` | `commit_admission_state` | hash-for-id | key_hash |  |
| `src/validation.rs:246` | `commit_admission_state` | hash-for-id | key_hash |  |
| `src/validation.rs:274` | `commit_admission_state` | hash-for-id | key_hash |  |
| `src/validation.rs:300` | `pair_bucket_key` | hash-for-id | key_hash |  |
| `src/validation.rs:474` | `verify_observation_cost_commitment` | verify | verify_observation_cost_commitment |  |
| `src/validation.rs:504` | `verify_observation_cost_commitment` | verify | verify_observation_cost_policy_binding |  |
| `src/validation.rs:512` | `verify_observation_cost_commitment` | verify | verify_observation_cost_signature |  |
| `src/validation.rs:513` | `verify_observation_cost_commitment` | verify | verify_observation_cost_leaf_and_inclusion |  |
| `src/validation.rs:543` | `validate_cost_commitment_static` | hash-for-id | key_hash |  |
| `src/validation.rs:578` | `verify_observation_cost_policy_binding` | verify | verify_observation_cost_policy_binding |  |
| `src/validation.rs:588` | `verify_observation_cost_policy_binding` | hash-for-id | key_hash |  |
| `src/validation.rs:666` | `verifier_root_issuer_signature_is_valid` | verify | verify_wrapped | `PHEROMONE_OBSERVATION_COST_VERIFIER_ROOT_SCHEMA` |
| `src/validation.rs:697` | `verify_observation_cost_signature` | verify | verify_observation_cost_signature |  |
| `src/validation.rs:701` | `verify_observation_cost_signature` | verify | verify_wrapped | `PHEROMONE_OBSERVATION_COST_STATEMENT_SCHEMA` |
| `src/validation.rs:717` | `verify_observation_cost_leaf_and_inclusion` | verify | verify_observation_cost_leaf_and_inclusion |  |
| `src/validation.rs:731` | `verify_observation_cost_leaf_and_inclusion` | hash-for-id | key_hash |  |
| `src/validation.rs:750` | `verify_observation_cost_leaf_and_inclusion` | verify | verify |  |
| `src/validation.rs:771` | `deposit_signature_sha256` | key-encoding | signature.to_hex |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/pheromone_substrate.rs` | test | 45 | 0 | 1 | 0 | 1 | 6 | `chio.observation.other-unit.v1` |

Read by hand [R]: `sign_deposit` (`src/lib.rs:490-497`, `chio.pheromone-deposit.v1`, `sign_wrapped`); deposit admission and observation-cost verification in `src/validation.rs:119-166, 640-712`. `agent_passport_key_hash` and `agent_passport_jwk_thumbprint` (`src/lib.rs:731-742`) call `ed25519_bytes` and `to_hex` (`cutover-wave-items.md` lines 173). The 21 `hash-for-id` rows are `fingerprint`/`key_hash` names over observation data; not read one by one.

### `crates/trust/chio-reputation`

Counts: 2 production rows, 14 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:57` | `receipt_integrity_valid` | key-encoding | _key.to_hex |  |
| `src/lib.rs:67` | `receipt_integrity_valid` | verify | verify_integrity_embedded_key |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/tests.rs` | test | 2 | 0 | 0 | 3 | 2 | 0 |  |
| `tests/local_reputation.rs` | test | 1 | 0 | 0 | 3 | 3 | 0 |  |

Read by hand [R]: `receipt_integrity_valid` (`src/lib.rs:57-67`) checks that `receipt.kernel_key.to_hex()` is in a trusted set, then `verify_integrity_embedded_key()` (`chio.receipt.v1`). No signer.

### `crates/trust/chio-revocation-oracle`

Counts: 48 production rows, 55 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/epoch.rs:22` | `sign` | sign | sign_epoch_root |  |
| `src/epoch.rs:33` | `verify` | verify | verify_epoch_root |  |
| `src/epoch.rs:125` | `tick_and_broadcast` | sign | sign |  |
| `src/finding_status_sparse.rs:57` |  | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:106` | `insert` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:108` | `insert` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:116` | `insert` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:117` | `insert` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:122` | `insert` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:140` | `insert` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:164` | `proof` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:165` | `proof` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:180` | `proof` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:182` | `proof` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:188` | `finding_status_key_hash` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:207` | `verify_finding_status_inclusion` | verify | verify_finding_status_inclusion |  |
| `src/finding_status_sparse.rs:213` | `verify_finding_status_inclusion` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:214` | `verify_finding_status_inclusion` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:225` | `verify_finding_status_inclusion` | verify | verify_path |  |
| `src/finding_status_sparse.rs:227` | `verify_finding_status_inclusion` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:228` | `verify_finding_status_inclusion` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:235` | `verify_finding_status_non_inclusion` | verify | verify_finding_status_non_inclusion |  |
| `src/finding_status_sparse.rs:240` | `verify_finding_status_non_inclusion` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:241` | `verify_finding_status_non_inclusion` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:247` | `verify_finding_status_non_inclusion` | verify | verify_path |  |
| `src/finding_status_sparse.rs:249` | `verify_finding_status_non_inclusion` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:255` | `verify_path` | verify | verify_path |  |
| `src/finding_status_sparse.rs:257` | `verify_path` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:266` | `verify_path` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:288` | `occupied_leaf_hash` | hash-for-id | key_hash |  |
| `src/finding_status_sparse.rs:289` | `occupied_leaf_hash` | hash-for-id | key_hash |  |
| `src/freshness.rs:38` | `verify_fresh_epoch_root` | verify | verify_fresh_epoch_root |  |
| `src/lib.rs:25` |  | hash-for-id | key_hash |  |
| `src/signer.rs:43` |  | schema | _SCHEMA: &str =,"chio.trust.passport-revocation-root.v1" | `chio.trust.passport-revocation-root.v1` |
| `src/signer.rs:62` | `sign_epoch_root` | sign | Signature,sign_epoch_root |  |
| `src/signer.rs:78` | `verify_epoch_root` | verify | Signature,verify_epoch_root |  |
| `src/signer.rs:122` | `from_signing_key` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/signer.rs:124` | `from_signing_key` | key-load | Keypair,from_seed,Keypair::from_,seed_hex |  |
| `src/signer.rs:151` | `sign_epoch_root` | sign | Signature,sign_epoch_root | `chio.trust.passport-revocation-root.v1` |
| `src/signer.rs:154` | `sign_epoch_root` | sign | sign_wrapped | `chio.trust.passport-revocation-root.v1` |
| `src/signer.rs:190` | `from_public_key_hex` | key-load | from_public_key |  |
| `src/signer.rs:191` | `from_public_key_hex` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/signer.rs:208` | `verify_epoch_root` | verify | Signature,verify_epoch_root |  |
| `src/signer.rs:218` | `verify_epoch_root` | verify | verify_wrapped,verify_wrapped_bytes | `chio.trust.passport-revocation-root.v1` |
| `src/sparse_merkle.rs:55` | `verify_inclusion` | verify | verify_inclusion |  |
| `src/sparse_merkle.rs:63` | `verify_inclusion` | verify | verify |  |
| `src/sparse_merkle.rs:77` | `verify_non_inclusion` | verify | verify_non_inclusion |  |
| `src/sparse_merkle.rs:116` | `signed_epoch_root` | sign | sign |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `benches/oracle_throughput.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/epoch.rs` | test (inline mod) | 2 | 0 | 0 | 0 | 0 | 0 |  |
| `src/finding_status_sparse.rs` | test (inline mod) | 0 | 10 | 0 | 0 | 0 | 0 |  |
| `src/signer.rs` | test (inline mod) | 12 | 10 | 3 | 0 | 1 | 0 | `chio.receipt.v1` |
| `src/sparse_merkle.rs` | test (inline mod) | 0 | 4 | 0 | 0 | 0 | 0 |  |
| `tests/freshness.rs` | test | 0 | 4 | 0 | 0 | 0 | 0 |  |
| `tests/property_oracle.rs` | test | 0 | 5 | 0 | 0 | 0 | 0 |  |
| `tests/receipt_chain_proof.rs` | test | 1 | 0 | 0 | 0 | 0 | 0 |  |
| `tests/sqlite.rs` | test | 0 | 1 | 0 | 0 | 0 | 1 |  |
| `tests/swarm_revocation_e2e.rs` | test | 1 | 0 | 0 | 0 | 0 | 0 |  |

Read by hand [R]:
- Signer trait `RootSigner::sign_epoch_root` (`src/signer.rs:62`); `Ed25519RootSigner` signs `chio.trust.passport-revocation-root.v1` with `sign_wrapped` (`:151-154`, constant `:43`). `SignedEpochRoot::sign` (`src/epoch.rs:22, 125`; `src/sparse_merkle.rs:116`).
- `from_signing_key` (`src/signer.rs:120-128`): the literal `"generate"` mints `Keypair::generate()` (comment `:112-113`: "for development and ephemeral deployments"); otherwise `Keypair::from_seed_hex`. A key generated in production code (F9 class, `cutover-wave-items.md` lines 250-252).
- `Ed25519RootVerifier::from_public_key_hex` (`src/signer.rs:190-191`). The partner mirror (`src/sqlite/partner_mirror.rs:195-199`) refuses a rebuilt tree that differs from the signed root (`cutover-wave-items.md` line 145).

### `crates/trust/chio-tee-frame`

Counts: 5 production rows, 3 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/schema.rs:101` | `validate_signed` | verify | verify_tenant_sig | `chio.tee-capture-frame.v1` |
| `src/schema.rs:105` |  | schema | _SCHEMA: &str =,"chio.tee-capture-frame.v1" | `chio.tee-capture-frame.v1` |
| `src/schema.rs:131` | `verify_tenant_sig` | verify | verify_tenant_sig |  |
| `src/schema.rs:138` | `verify_tenant_sig` | key-load | PublicKey,PublicKey::from_ | `chio.tee-capture-frame.v1` |
| `src/schema.rs:140` | `verify_tenant_sig` | verify | verify_wrapped,verify_wrapped_bytes | `chio.tee-capture-frame.v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/schema.rs` | test (inline mod) | 1 | 0 | 2 | 0 | 0 | 0 | `chio.tee-capture-frame.v1` |

Read by hand [R]: `verify_tenant_sig` (`src/schema.rs:131-140`) builds `PublicKey::from_bytes(&[u8; 32])` and calls `verify_wrapped_bytes(.., TEE_CAPTURE_FRAME_SCHEMA, ..)` (`chio.tee-capture-frame.v1`, `:105`). The signer `sign_frame` is in `chio-tee` (`src/capture.rs:174-190`, `skel-w5-sweep.md` line 260). The 32-byte key parameter is an Ed25519 shape.

### `crates/trust/chio-custody-hw`

Counts: 18 production rows, 84 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/attestation/play_integrity.rs:102` | `verify_play_integrity` | verify | verify_play_integrity |  |
| `src/issuer.rs:427` | `mint_capability` | sign | sign_capability |  |
| `src/mint.rs:29` |  | schema | _SCHEMA: &str =,"chio.passkey-capability.v1" | `chio.passkey-capability.v1` |
| `src/mint.rs:38` | `sign_capability` | sign | sign_capability |  |
| `src/mint.rs:49` | `sign_capability` | sign | sign_wrapped | `chio.passkey-capability.v1` |
| `src/mint.rs:53` | `sign_capability` | key-encoding | signature.to_hex |  |
| `src/mint.rs:74` | `verify_capability_signature` | verify | verify_capability_signature |  |
| `src/mint.rs:81` | `verify_capability_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/mint.rs:84` | `verify_capability_signature` | verify | verify_wrapped,verify_wrapped_bytes | `chio.passkey-capability.v1` |
| `src/mobile_challenge.rs:22` |  | key-gen | OsRng |  |
| `src/mobile_challenge.rs:32` |  | schema | _SCHEMA: &str =,"chio.mobile-attestation.challenge.v1" | `chio.mobile-attestation.challenge.v1` |
| `src/mobile_challenge.rs:294` | `issue` | key-gen | OsRng |  |
| `src/mobile_challenge.rs:332` | `verify_app_attest_and_consume` | verify | verify_app_attest_and_consume |  |
| `src/mobile_challenge.rs:347` | `verify_app_attest_and_consume` | verify | verify_app_attest |  |
| `src/mobile_challenge.rs:365` | `verify_play_integrity_and_consume` | verify | verify_play_integrity_and_consume |  |
| `src/mobile_challenge.rs:381` | `verify_play_integrity_and_consume` | verify | verify_play_integrity |  |
| `src/revocation.rs:465` | `current_epoch_root` | schema | _SCHEMA: &str = | `EDGES_SCHEMA` |
| `src/verifier.rs:154` | `verify_assertion` | verify | verify_assertion |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/attestation/app_attest.rs` | test | 0 | 11 | 0 | 0 | 0 | 0 |  |
| `src/issuer.rs` | test (inline mod) | 0 | 1 | 2 | 0 | 1 | 0 |  |
| `src/mint.rs` | test (inline mod) | 4 | 0 | 4 | 0 | 0 | 0 |  |
| `src/mobile_challenge/tests.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/attestation_app_attest.rs` | test | 0 | 11 | 0 | 0 | 0 | 2 |  |
| `tests/attestation_play_integrity.rs` | test | 0 | 13 | 1 | 0 | 0 | 5 | `chio.mobile.attestation-evidence.v1`, `chio.mobile.receipt.v1` |
| `tests/audience_confusion.rs` | test | 0 | 3 | 1 | 0 | 3 | 0 | `chio.passkey-capability.v1` |
| `tests/end_to_end.rs` | test | 0 | 4 | 2 | 0 | 1 | 0 | `chio.passkey-capability.v1` |
| `tests/issuer_roundtrip.rs` | test | 0 | 1 | 1 | 0 | 0 | 0 |  |
| `tests/mint_signed.rs` | test | 0 | 4 | 2 | 0 | 4 | 0 | `chio.passkey-capability.v1` |
| `tests/replay_resistance.rs` | test | 0 | 0 | 1 | 0 | 0 | 0 |  |
| `tests/revocation_cascade.rs` | test | 0 | 0 | 1 | 0 | 0 | 0 |  |

Read by hand [R]:
- `IssuerService::mint_capability` signs through `sign_capability(&mut cap, self.signer.as_ref())` (`src/issuer.rs:427`), `signer: Arc<dyn SigningBackend>` (`:124, 170`); `sign_capability` is `src/mint.rs:38-49` (`chio.passkey-capability.v1`, `sign_wrapped`), verifier `verify_capability_signature` `:74-86`. RT line 143: the id is DELETE (D1), `with_signer` and `PasskeyCapabilityVerifier` are built only in tests.
- `src/mobile_challenge.rs:22, 294` `OsRng` makes a challenge nonce, not a key.
- Third-party evidence (WS6 boundary): `src/verifier.rs` (`PasskeyVerifier`, webauthn-rs), `src/attestation/play_integrity.rs`, `google_root.rs` (jsonwebtoken, x509-parser). Not listed as rows unless a pattern matched.
- Floor and hybrid: 17 lines match `CryptoFloor|crypto_floor|hybrid`; a1a deletes the `pq` feature and `mod hybrid` in `tests/mint_signed.rs`.

### `crates/trust/chio-governance`

Counts: 18 production rows, 55 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/authorization.rs:7` |  | schema | "chio.governance-receipt.v1" | `chio.governance-receipt.v1` |
| `src/authorization.rs:60` | `verify_destructive_authorization` | verify | verify_destructive_authorization |  |
| `src/authorization.rs:70` | `verify_destructive_authorization` | verify | verify_signature |  |
| `src/authorization.rs:97` | `verify_step_governance_boundary` | verify | verify_step_governance_boundary |  |
| `src/authorization.rs:115` | `verify_step_governance_boundary` | verify | verify_signature |  |
| `src/evaluation.rs:17` | `evaluate_generic_governance_case` | verify | verify_signature |  |
| `src/evaluation.rs:29` | `evaluate_generic_governance_case` | verify | verify_signature |  |
| `src/evaluation.rs:49` | `evaluate_generic_governance_case` | verify | verify_signature |  |
| `src/evaluation.rs:69` | `evaluate_generic_governance_case` | verify | verify_signature |  |
| `src/evaluation.rs:90` | `evaluate_generic_governance_case` | verify | verify_signature |  |
| `src/generic.rs:12` |  | schema | _SCHEMA: &str =,"chio.registry.governance-charter.v1" | `chio.registry.governance-case.v1,chio.registry.governance-charter.v1` |
| `src/generic.rs:13` |  | schema | _SCHEMA: &str =,"chio.registry.governance-case.v1" | `chio.registry.governance-case.v1` |
| `src/generic.rs:332` | `validate` | verify | verify_signature |  |
| `src/generic.rs:339` | `validate` | verify | verify_signature |  |
| `src/generic.rs:347` | `validate` | verify | verify_signature |  |
| `src/lease.rs:7` |  | schema | "chio.capability-lease.v1" | `chio.capability-lease.v1` |
| `src/lease.rs:59` | `verify_capability_lease` | verify | verify_capability_lease |  |
| `src/lease.rs:66` | `verify_capability_lease` | verify | verify_signature |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/tests.rs` | test | 21 | 10 | 2 | 23 | 0 | 1 | `chio.capability-lease.v1`, `chio.certify.check.v1`, `chio.governance-receipt.v1`, `chio.registry.governance-case.v1` |

Read by hand [R]: verifiers only. `verify_destructive_authorization` and `verify_step_governance_boundary` (`src/authorization.rs:60-115`, `chio.governance-receipt.v1`), `verify_capability_lease` (`src/lease.rs:59-66`), and `evaluate_generic_governance_case` / `validate` (`src/evaluation.rs:17-90`, `src/generic.rs:332-347`), each `verify_signature(&<artifact>.signer_key)`, the key carried in the artifact. The signers are in `chio-control-plane` (`TC/service_runtime/issuance.rs:108, 204, 229`, RT lines 176-177). The map counts 0 hits for this crate.

### `crates/trust/chio-weights`

Counts: 3 production rows, 46 test rows, 19 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/bundle.rs:79` | `verify_model_card_bundle` | verify | verify_bundle |  |
| `src/lineage.rs:52` |  | schema | _SCHEMA: &str = | `chio.weights.lineage-anchor/v1` |
| `src/lineage.rs:217` | `verify_model_card_anchor` | verify | verify_model_card_anchor |  |

Sigstore, Rekor or cosign references in production code (lines naming them, grouped by file):

| file | lines | count | functions |
|---|---|---|---|
| `src/bundle.rs` | 37-75 | 4 | `verify_model_card_bundle` |
| `src/error.rs` | 43-43 | 1 |  |
| `src/lineage.rs` | 91-276 | 14 | `anchor_projection_bytes`, `anchor_model_card`, `verify_model_card_anchor` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/bundle.rs` | test (inline mod) | 0 | 12 | 0 | 0 | 0 | 0 |  |
| `src/lineage.rs` | test (inline mod) | 0 | 9 | 0 | 0 | 0 | 0 |  |
| `tests/bundle_verify.rs` | test | 0 | 16 | 0 | 0 | 0 | 0 |  |
| `tests/lineage_anchor.rs` | test | 0 | 9 | 0 | 0 | 0 | 0 |  |

Read by hand [R]: `verify_model_card_bundle` (`src/bundle.rs:71-91`) calls `AttestVerifier::verify_bundle` (`:79`) on the card bytes and a cosign bundle. `src/lineage.rs:52` `MODEL_CARD_ANCHOR_SCHEMA = "chio.weights.lineage-anchor/v1"` (not a `.vN` id); the anchor projection carries `rekor_log_index` and `rekor_inclusion_verified` (`:91-93, 122-135, 205-206, 267-276`). No Chio key is loaded or used for signing in `src/`. `cutover-wave-items.md` line 59 replaces `verify_model_card_bundle` with `verify_signed_model_card(envelope_bytes, trusted: &TrustedModelCardKeys)` over `chio.weights.model-card.v1` (`OperatorConfig`).

## 3. `cutover-wave-items.md` entries naming these crates

- Line 8, "**Kani rebuild.**": "The wave 2 card and the `chio-attest-verify` wave card own rebuilding the Kani harnesses their crates carry." `chio-attest-verify` and `chio-weights` carry 4 Kani harnesses each (`w0-cutover-frontier.md` line 197).
- Lines 34-41, "**Adversarial suite: the Sigstore attack class**" ("proposed owner: the wave card that holds `chio-attest-verify`, in the same change that deletes `src/sigstore`"): rename class `sigstore_bundle_payload_mismatch`, convert cases -001, -004, -005, delete -002 and -003; files `crates/trust/chio-attest-verify/tests/adversarial_suite.rs` (:7), `tests/sigstore_negative.rs`, `tests/integration.rs`, `src/sigstore/tests.rs`, the tenant policy files (if a8s has not merged), fuzz target `fuzz/fuzz_targets/attest_verify.rs`, `.cargo/mutants.toml`; line 39: a replacement fuzz target and mutants glob for the ML-DSA manifest verifier belong to the same card.
- Line 56, "**Body freeze: three rows that land with their registration at the freeze**": `chio.weights.model-card.v1` under `OperatorConfig`.
- Line 58, "**Sigstore leaves Chio: four conversions and the deletion**"; line 59, "**(a) Model cards** (wave that holds `chio-weights`; then `chio-policy`, `chio-kernel` weights binding, `chio-cli`)": schema id `chio.weights.model-card.v1`, role `OperatorConfig`, envelope `SignedExportEnvelope<ModelCard>`, signer `chio runtime model-card sign`; `crates/trust/chio-weights/src/bundle.rs` (`verify_model_card_bundle` `:71-91` replaced by `verify_signed_model_card`).
- Line 63, "**(e) The deletion**" (last, after (a) to (d) and after `chio-anchor/src/witness/rekor.rs` goes in wave 4): `crates/trust/chio-attest-verify/src/sigstore/`, `sigstore-root/`, `build.rs`, `src/bin/tuf-rebake.rs`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `third_party/` forks, `sigstore` and `tough` workspace dependencies, `tuf-rebake.yml`, `scripts/tuf-rebake.sh`. Acceptance: `cargo tree -i sigstore` and `-i tough` find nothing; `git grep -i 'sigstore|cosign|rekor|fulcio'` under `crates` returns nothing.
- Lines 143-147, "**Passport revocation leaves stay unsigned; the signed root covers them.**": leaf shape `crates/trust/chio-revocation-oracle/src/passport_bridge.rs:113-117`; mirror refusal `src/sqlite/partner_mirror.rs:195-199`; line 147: "Consequence for the wave that holds `chio-control-plane` and `chio-revocation-oracle`: the root moves to a dedicated `Revocation` key ... `Ed25519RootSigner` and `Ed25519RootVerifier` are replaced". Tests at line 237: `capability_key_cannot_sign_the_passport_revocation_root`; `revocation_page_whose_leaves_do_not_rebuild_the_signed_root_is_refused`.
- Line 169, "**Callers of the removed `PublicKey` hex and Ed25519 API**"; line 173: "`chio-pheromone`, `src/lib.rs:733, 740, 742` (`to_hex`, `ed25519_bytes`): move to `KeyId` or the `pk1.` text form".
- Line 196, "**Hedged signing breaks identity hashes that include a signature**": rule for every wave. `chio-pheromone/src/validation.rs:771` (`deposit_signature_sha256` hashes `signature.to_hex()`) is a digest over a signature; not checked against the rule.
- Line 231, "**Revocation root identity.**" (from w2c): `RevocationSnapshot.root_hash` is produced outside kernel-core; line 246, F10: it is computed over the signed root body.
- Line 238, tests for "[Sigstore (a), model cards]": eight names, `model_card_signed_by_a_trusted_key_is_accepted_and_binds` to `leftover_cosign_bundle_never_makes_an_unsigned_model_card_acceptable`.
- Lines 250-252, "**Keys generated when a seed is missing**": names `chio-control-plane` and `chio mcp wrap`, not `chio-revocation-oracle`; the `"generate"` branch in `src/signer.rs:121-122` is the same class.
- Lines 292-294 ("Wave 4 findings"): the guard Sigstore removal is owned by `w2-sweep` (`chio-guard-registry`), one of the four conversions that must land before deletion (e).

## 4. Role-table ids

Ids defined as constants in these crates (or reached through a `chio-core-types` constant) that are in `role-table-registry-dump.txt`, with their class from `role-table-ruled.md` (RT) or the w1b role rows it builds on (`w1b-keyset-roles-seal.md` section 3.4 and section 11). "[assumed]" is w1b's own tag for the economy families.

| id | class or role | constant or site in these crates | source |
|---|---|---|---|
| `chio.disclosure.capsule.v1` | DELETE (section 9.34) | `chio-disclosure-lineage/src/types.rs:5` | RT line 71 |
| `chio.disclosure.crypto-context-report.v1` | DELETE (section 9.34) | `chio-disclosure-lineage/src/types.rs:4` | RT line 72 |
| `chio.disclosure.leakage-ledger.v1` | DELETE (section 9.34) | `chio-disclosure-lineage/src/types.rs:7` | RT line 73 |
| `chio.disclosure.lineage-verifier-report.v1` | DELETE (section 9.34) | `chio-disclosure-lineage/src/types.rs:9` | RT line 74 |
| `chio.disclosure.verifier-privacy-profile.v1` | DELETE (section 9.34) | `chio-disclosure-lineage/src/types.rs:11` | RT line 75 |
| `chio.lineage.signed-subgraph.v1` | DELETE (section 9.34) | `chio-disclosure-lineage/src/types.rs:6` | RT line 113 |
| `chio.pheromone-deposit.v1` | DELETE (section 9.34) | `chio-pheromone/src/lib.rs:30` | RT line 144 |
| `chio.pheromone-observation-cost-statement.v1` | DELETE (section 9.34) | `chio-pheromone/src/lib.rs:33` | RT line 145 |
| `chio.pheromone-observation-cost-verifier-root.v1` | DELETE (section 9.34) | `chio-pheromone/src/lib.rs:38` | RT line 146 |
| `chio.trust.passport-revocation-root.v1` | Revocation | `chio-revocation-oracle/src/signer.rs:43` | w1b line 145 |
| `chio.tee-capture-frame.v1` | CaptureFrame | `chio-tee-frame/src/schema.rs:105` | w1b line 153 |
| `chio.passkey-capability.v1` | DELETE (section 9.34) | `chio-custody-hw/src/mint.rs:29` | RT line 143 |
| `chio.capability-lease.v1` | Capability | `chio-governance/src/lease.rs:7` | w1b line 138 |
| `chio.governance-receipt.v1` | GovernanceAuthority | `chio-governance/src/authorization.rs:7` | w1b line 139 |
| `chio.registry.governance-case.v1` | GovernanceAuthority (D4) | `chio-governance/src/generic.rs:13` | RT line 176 |
| `chio.registry.governance-charter.v1` | GovernanceAuthority (D4) | `chio-governance/src/generic.rs:12` | RT line 177 |
| `chio.receipt.v1` | Receipt | `chio-reputation/src/lib.rs:57, 67` (verify, trusted kernel set) | w1b line 136 |
| `chio.weights.model-card.v1` | OperatorConfig (new at the freeze) | not on main; replaces `chio-weights/src/bundle.rs:71-91` (`cutover-wave-items.md` line 59) | w1b line 373 |

Delete (spec `CHIO-PQ-1.md` section 9.34) with code in these crates:
- delete: `chio.lineage.signed-subgraph.v1` (`chio-disclosure-lineage/src/types.rs:6`; signer `src/verifier.rs:140-153`, verifier `:459-472`). RT line 113.
- delete: `chio.disclosure.crypto-context-report.v1` (`chio-disclosure-lineage/src/types.rs:4`; signer `src/verifier.rs:162-170`, verifier `:503-529`). RT line 72.
- delete: `chio.disclosure.capsule.v1` (`chio-disclosure-lineage/src/types.rs:5`), `chio.disclosure.leakage-ledger.v1` (`:7`), `chio.disclosure.lineage-verifier-report.v1` (`:9`), `chio.disclosure.verifier-privacy-profile.v1` (`:11`): unsigned, registry row only. RT lines 71, 73-75.
- delete: `chio.pheromone-deposit.v1` (`chio-pheromone/src/lib.rs:30`; signer `:490-497`; verifier `src/validation.rs:119-166`). RT line 144 (OPEN, then deleted by ruling Q-A, RT line 381).
- delete: `chio.pheromone-observation-cost-statement.v1` (`chio-pheromone/src/lib.rs:33`; `src/validation.rs:640-712`). RT line 145.
- delete: `chio.pheromone-observation-cost-verifier-root.v1` (`chio-pheromone/src/lib.rs:38`; `src/validation.rs:657-672`). RT line 146.
- delete: `chio.passkey-capability.v1` (`chio-custody-hw/src/mint.rs:29`; signer `:38-49`, verifier `:74-86`; also `chio-kernel/src/custody.rs:103`). RT line 143.
- The other pheromone ids of section 9.34 (`chio.pheromone-transit-policy.v1`, `chio.pheromone.peer-directory-bundle.v1`, the three `chio.pheromone.relay-*` ids, `chio.runtime.pheromone-policy.v1`, `chio.pheromone.query-report.v1`) have their code in `chio-pheromone-relay`, `chio-pheromone-runtime` and `chio-cli`. RT lines 405 and 419 name the owner `wave2:chio-pheromone`, and line 419 says "the deletion is done by w1x".

Schema strings in these crates that are not in the registry dump (not registered signed-artifact ids): `chio.observation.microunit.v1` (`chio-pheromone/src/lib.rs:43`), `chio.pheromone-concentration.v1` (`chio-pheromone/src/lib.rs:40`), `chio.pheromone-cost-commitment.v1` (`chio-pheromone/src/lib.rs:31`), `chio.pheromone-observation-cost-leaf.v1` (`chio-pheromone/src/lib.rs:36`), `chio.pheromone-observation-cost-telemetry-root.v1` (`chio-pheromone/src/lib.rs:35`), `chio.pheromone-scarcity-policy.v1` (`chio-pheromone/src/lib.rs:41`), `chio.pheromone-scarcity-window-id.v1` (`chio-pheromone/src/lib.rs:42`), `chio.pheromone-workflow-context.v1` (`chio-pheromone/src/lib.rs:39`), `chio.mobile-attestation.challenge.v1` (`chio-custody-hw/src/mobile_challenge.rs:32`); also `chio.weights.lineage-anchor/v1` (`chio-weights/src/lineage.rs:52`, not a `.vN` id).

## 5. Doc references

The 69 lines of `deleted-id-doc-references.md` for the ten deleted ids above, grouped by file (the matching line range of `deleted-id-doc-references.md` in parentheses). Generated files are regenerated by the deleting card; prose outside `spec/PROTOCOL.md` and the IETF draft is chio-docs' (header of that file).

- `docs/architecture/CHIO_FINAL_ARCHITECTURE.md` lines 652, 689, 695: `chio.pheromone-observation-cost-statement.v1`, `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:16-18`)
- `docs/security/toolchain/wire-schema-duplicates.md` lines 512, 722: `chio.disclosure.capsule.v1`, `chio.lineage.signed-subgraph.v1` (`deleted-id-doc-references.md:59-71`)
- `spec/CHIO-PQ-1.md` lines 1243, 1244, 1245, 1339, 1343, 1366: `chio.disclosure.capsule.v1`, `chio.lineage.signed-subgraph.v1`, `chio.passkey-capability.v1`, `chio.pheromone-deposit.v1`, `chio.pheromone-observation-cost-statement.v1`, `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:155-282`)
- `spec/CHIO_PHEROMONE.md` lines 3, 46, 62, 65, 71, 87, 166, 530: `chio.pheromone-deposit.v1` (`deleted-id-doc-references.md:295-304`)
- `spec/PROTOCOL.md` lines 2483, 2486: `chio.disclosure.capsule.v1`, `chio.lineage.signed-subgraph.v1` (`deleted-id-doc-references.md:308-309`)
- `spec/schemas/chio-disclosure/v1/capsule.schema.json` lines 20: `chio.disclosure.capsule.v1` (`deleted-id-doc-references.md:373`)
- `spec/schemas/chio-lineage/v1/signed-subgraph.schema.json` lines 32: `chio.lineage.signed-subgraph.v1` (`deleted-id-doc-references.md:399`)
- `spec/schemas/chio-pheromone/v1/cost-commitment.schema.json` lines 97: `chio.pheromone-observation-cost-statement.v1` (`deleted-id-doc-references.md:402`)
- `spec/schemas/chio-pheromone/v1/deposit.schema.json` lines 24, 88: `chio.pheromone-deposit.v1`, `chio.pheromone-observation-cost-statement.v1` (`deleted-id-doc-references.md:403-404`)
- `spec/schemas/chio-pheromone/v1/gossip.schema.json` lines 22: `chio.pheromone-deposit.v1` (`deleted-id-doc-references.md:405`)
- `spec/schemas/chio-pheromone/v1/observation-cost-verifier-root.schema.json` lines 22: `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:406`)
- `spec/schemas/chio-pheromone/v1/transit-policy.schema.json` lines 264: `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:412`)
- `spec/schemas/chio-wire/v1/README.md` lines 271, 311, 313, 314: `chio.lineage.signed-subgraph.v1`, `chio.passkey-capability.v1`, `chio.pheromone-deposit.v1`, `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:505-514`)
- `spec/schemas/chio-wire/v1/lineage/lineage-signed-subgraph-body.schema.json` lines 4: `chio.lineage.signed-subgraph.v1` (`deleted-id-doc-references.md:600`)
- `spec/schemas/chio-wire/v1/pheromone/pheromone-deposit-body.schema.json` lines 4, 84: `chio.pheromone-deposit.v1` (`deleted-id-doc-references.md:607-608`)
- `spec/schemas/chio-wire/v1/pheromone/pheromone-observation-cost-verifier-root-body.schema.json` lines 4, 49: `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:609-610`)
- `spec/schemas/registry.json` lines 339, 1257, 3616, 3870, 3882, 3889: `chio.disclosure.capsule.v1`, `chio.lineage.signed-subgraph.v1`, `chio.passkey-capability.v1`, `chio.pheromone-deposit.v1`, `chio.pheromone-observation-cost-statement.v1`, `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:689-795`)
- `spec/schemas/signed-artifact-examples/chio.pheromone-deposit.v1/captured-1.json` lines 12: `chio.pheromone-deposit.v1` (`deleted-id-doc-references.md:922`)
- `spec/schemas/signed-artifact-examples/chio.pheromone-deposit.v1/captured-2.json` lines 14: `chio.pheromone-deposit.v1` (`deleted-id-doc-references.md:923`)
- `spec/schemas/signed-artifact-examples/chio.pheromone-deposit.v1/captured-3.json` lines 11: `chio.pheromone-deposit.v1` (`deleted-id-doc-references.md:924`)
- `spec/schemas/signed-artifact-examples/chio.pheromone-deposit.v1/captured-4.json` lines 17: `chio.pheromone-deposit.v1` (`deleted-id-doc-references.md:925`)
- `spec/schemas/signed-artifact-examples/chio.pheromone-observation-cost-statement.v1/captured-1.json` lines 25: `chio.pheromone-observation-cost-statement.v1` (`deleted-id-doc-references.md:926`)
- `spec/schemas/signed-artifact-examples/chio.pheromone-observation-cost-verifier-root.v1/captured-1.json` lines 14: `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:927`)
- `spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-1.json` lines 31: `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:928`)
- `spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-2.json` lines 31: `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:930`)
- `spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-3.json` lines 31: `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:932`)
- `spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-4.json` lines 30: `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:934`)
- `spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-5.json` lines 32: `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:936`)
- `spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-6.json` lines 31: `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:938`)
- `spec/schemas/signed-artifact-schemas.json` lines 2251, 2255, 3144, 3158, 3162, 3166, 3170: `chio.lineage.signed-subgraph.v1`, `chio.passkey-capability.v1`, `chio.pheromone-deposit.v1`, `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:1092-1106`)
- `spec/wire-schemas.lock` lines 1403, 3113, 3878, 3963, 3973, 3983: `chio.disclosure.capsule.v1`, `chio.lineage.signed-subgraph.v1`, `chio.passkey-capability.v1`, `chio.pheromone-deposit.v1`, `chio.pheromone-observation-cost-statement.v1`, `chio.pheromone-observation-cost-verifier-root.v1` (`deleted-id-doc-references.md:1180-1233`)

## 6. Facts the skeleton could not settle

- Whether `chio-pheromone` survives. RT line 419 leaves it to this card: it survives only if a surviving crate needs its types. On main `chio-federation` (`w2d`, map line 135) and `chio-open-market` (`w2e`, `src/finding_pheromone.rs`) depend on it; whether they use types other than the deleted ones was not read.
- Map order inside wave 2: `chio-federation` (`w2d`, level 5) depends on `chio-pheromone` and `chio-revocation-oracle` (this card), and `chio-custody-hw` depends on `chio-revocation-oracle`. The map does not order `w2-trust` against `w2d` and `w2e` inside the wave.
- Card a8s (tenant policy deletion) and a1a (floors) are not merged at `2949907fc5`: `src/policy_loader.rs` and the `pq` feature exist. Which of their files are still present when this card starts depends on merge order.
- The `p256`/`p384` TEE quote verifiers in `chio-attest-verify` (`src/tee_signature.rs`) verify third-party evidence (allowlist row `tee-quote-chain`). Whether they stay in `chio-attest-verify` after the Sigstore deletion (e) or move was not found in any card.
- `chio-revocation-oracle/src/signer.rs:121-122` generates a key when the provisioning string is `"generate"`. No card names this site; the F9 rule (`cutover-wave-items.md` lines 250-252) names other crates.
- `chio-tee-frame::verify_tenant_sig` takes `&[u8; 32]` (Ed25519 size) and is called from `chio-cli` (card a2). The ML-DSA key shape at this boundary was not read.
- Role of `chio.mobile-attestation.challenge.v1` (`chio-custody-hw/src/mobile_challenge.rs:32`): not registered; whether it is signed was not read.
- The brief says the role enum is 32 roles. `role-table-ruled.md` section 3 heading says 34; its later rulings remove `TransportAuth` (33) and `DirectoryIssuer` (32).
- Test-only sites (counts in section 2) were not read; `chio-attest-verify` has 253 test rows, most in Sigstore tests that the Sigstore item lists for deletion.
