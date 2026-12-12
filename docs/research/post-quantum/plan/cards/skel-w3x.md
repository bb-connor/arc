# skel-w3x: `chio-binding-helpers` and `xtask` (owner card `w3x`)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: the two crates `crate-migration-order.md` assigns to `w3x` (card table line 35: wave 3, 2 crates, 74 hits, size M). `cards/README.md` line 172 names the card `w3x-binding-helpers-vector-gen` ("chio-binding-helpers and the xtask vector generator; wave 3 runs it first"). MASTER-PLAN section 6, wave 3 row: "`chio-binding-helpers` and the xtask vector generator **first**; then `chio-core`, `chio-credentials`, `chio-settle`, `chio-kernel` with `KernelAuthorities`". Read with `git show`, `git grep` and `git ls-tree` on `origin/main`, one crate folder at a time. Nothing was built or run.

## 1. Crates

| crate path | purpose | wave, map hits | owning card | other cards that touch it |
|---|---|---|---|---|
| `crates/sdk/chio-binding-helpers` | "Bindings-friendly invariant helpers for Chio SDKs" (`Cargo.toml`); `src/lib.rs:1-13`: canonical JSON, capability, hashing, signing, manifest and receipt helpers over `chio-core` | 3, 54 hits (map line 154) | `w3x` | w1a line 210 (wave 3 fixes "the FFI error code 31 mapping in `chio-binding-helpers` and `chio-bindings-ffi`"); a4 line 95 (fifteen `Keypair::from_seed` uses in `tests/vector_fixtures.rs` are the KAT signer of A4); ws5-sdks-spec-vectors items 4, 5 (lines 206-207: `src/signing.rs:24-71`, `lib.rs:43-44`, `receipt.rs:60-116`, `capability.rs:39,63`, `tests/vector_fixtures.rs:47-67,225,351-353`); skel-w7-sdks lines 13, 61-79, 291, 296 |
| `xtask` | Workspace task runner (`src/main.rs:1`; `Cargo.toml` has no description) | 3, 20 hits (map line 158) | `w3x` | Phase A cards that edit it on main: a1a (`src/signed_fixtures.rs` step "attestation v318 migration fixture" 769-794 and the `crates/core/chio-core/tests/fixtures/pq/**` closed set 1024-1030; `src/formal_mirrors/dispatch_anchors.rs`; `src/adapter_no_bypass.rs`); a4 (`cargo xtask regen-signed`, new `src/regen_signed.rs`, edits `src/cli.rs`, `src/dispatch.rs`, `src/support.rs`, `src/main.rs`, `src/signed_fixtures.rs`); a4b (`src/signed_fixtures.rs` owners); a8d (`src/signed_fixtures.rs`, Solana step); a8w (`src/fixtures_facets.rs`, `src/fixtures_facets_alert.rs`); a8r (`src/formal_mirrors.rs`); a5, w0 (`src/web3_free_closure.rs`, `src/fixtures.rs`); a3 (`src/codegen/mod.rs`); freeze-README (`src/codegen/signed_ids.rs`). Cutover cards that run `cargo xtask gen proof-coverage`: w2c, w3a, w3c, w9 and others (cutover-wave-items line 180 rule) |

Workspace dependencies (map): `chio-binding-helpers` on `chio-core`, `chio-manifest`; `xtask` on `chio-core-types`, `chio-eval-receipt`, `chio-manifest`, `chio-predicate-dag`, `chio-spec-codegen`, `chio-spec-validate`. `chio-manifest` is in `w3-sweep` (same wave). Dependent in this wave: `chio-bindings-ffi` (`w3-sweep`) depends on `chio-binding-helpers`. Map back edge (rule 4): `xtask` needs `chio-formal-diff-tests` (`w4-sweep`) in its tests (`xtask/Cargo.toml` dev-dependency `chio-formal-diff-tests = { path = "../formal/diff-tests" }`).

Files: `chio-binding-helpers` has `src/{canonical,capability,error,hashing,lib,manifest,receipt,signing}.rs`, `tests/duplicate_keys.rs`, `tests/vector_fixtures.rs`. `xtask` has 69 `.rs` files; the modules that sign or verify are `broker_receipt_vectors.rs`, `cage_vectors.rs`, `recovery_authority_vectors.rs`, `vector_seeds.rs`; `signed_fixtures.rs` (`cargo xtask gen signed-fixtures`) runs the generators; `vectors.rs` (`freeze-vectors`) hashes `tests/bindings/vectors/**` into `MANIFEST.sha256` (`:9-10`); `codegen/signed_ids.rs` generates the SDK id lists from `KNOWN_SIGNED_ARTIFACT_SCHEMAS`; `adapter_no_bypass/nonce_signing.rs` is a source lint over signing call names. No `.inc` files in either crate. `xtask/src/regen_signed.rs` (card a4) is not on main.

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `SigningAlgorithm::Ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `issuer_san`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` functions that check no signature (hash, ABI, WIT world, Kani, OTS, Merkle inclusion, manifest surface, provenance chain). "prod" means `src/` outside `#[cfg(test)]` modules and `#[cfg(test)]` functions, and outside `src/fuzz.rs` (feature `fuzz`) and Kani files. Production rows are listed one per line and include function definitions as well as call sites. Test, fuzz and Kani sites are counted per file. The "API or type" column is the matched tokens, not a reading of the types. Rows marked [R] were read by hand. The renderer lists schema-string rows separately from signing rows, and the counts line says so.

### `crates/sdk/chio-binding-helpers`

Counts: 33 production signing, verifying or key rows; 0 production schema-string rows; 130 test, fuzz or Kani rows; 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/capability.rs:39` | `verify_capability` | verify | verify_capability |  |
| `src/capability.rs:52` | `verify_capability` | verify | verify_integrity_embedded_key [R: `signature_valid: capability.verify_integrity_embedded_key()?`; no trusted issuer set] |  |
| `src/capability.rs:63` | `verify_capability_json` | verify | verify_capability_json |  |
| `src/capability.rs:69` | `verify_capability_json` | verify | verify_capability |  |
| `src/lib.rs:43` |  | key-load | ed25519,from_seed [R: the re-export of `public_key_from_seed_ed25519` at `src/lib.rs:43-44`, not a call] |  |
| `src/manifest.rs:30` | `verify_signed_manifest` | verify | verify_signed_manifest |  |
| `src/manifest.rs:32` | `verify_signed_manifest` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/manifest.rs:36` | `verify_signed_manifest` | verify | verify_wrapped [R: verifies under `signed_manifest.signer_key`, then reports `embedded_public_key_matches_signer` at :49-51] | `chio.manifest.v1` |
| `src/manifest.rs:53` | `verify_signed_manifest_json` | verify | verify_signed_manifest_json |  |
| `src/manifest.rs:55` | `verify_signed_manifest_json` | verify | verify_signed_manifest |  |
| `src/receipt.rs:60` | `verify_receipt` | verify | verify_receipt |  |
| `src/receipt.rs:61` | `verify_receipt` | verify | verify_receipt_with_trusted_signers |  |
| `src/receipt.rs:64` | `verify_receipt_with_trusted_signers` | verify | verify_receipt_with_trusted_signers |  |
| `src/receipt.rs:74` | `verify_receipt_with_trusted_signers` | verify | verify_integrity_embedded_key [R: embedded-key verify; `signer_trusted` compares `receipt.kernel_key` with `trusted_signers` at :75-78, empty set gives false] |  |
| `src/receipt.rs:97` | `verify_receipt_with_trusted_signers` | key-encoding | _key.to_hex |  |
| `src/receipt.rs:108` | `verify_receipt_with_trusted_signer_hex` | verify | verify_receipt_with_trusted_signers |  |
| `src/receipt.rs:111` | `verify_receipt_json` | verify | verify_receipt_json |  |
| `src/receipt.rs:113` | `verify_receipt_json` | verify | verify_receipt |  |
| `src/receipt.rs:121` | `verify_receipt_json_with_trusted_signer_hex` | verify | verify_receipt_with_trusted_signer_hex |  |
| `src/receipt.rs:127` | `parse_trusted_signer_hex` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/signing.rs:25` | `is_valid_public_key_hex` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/signing.rs:30` | `is_valid_signature_hex` | key-encoding | Signature,Signature::from_hex |  |
| `src/signing.rs:34` | `public_key_from_seed_ed25519` | key-load | ed25519,from_seed,seed_hex |  |
| `src/signing.rs:35` | `public_key_from_seed_ed25519` | key-load | Keypair,from_seed,Keypair::from_,seed_hex |  |
| `src/signing.rs:54` | `sign_wrapped_json_ed25519` | key-load | seed_hex |  |
| `src/signing.rs:57` | `sign_wrapped_json_ed25519` | key-load | Keypair,from_seed,Keypair::from_,seed_hex |  |
| `src/signing.rs:58` | `sign_wrapped_json_ed25519` | sign | sign_wrapped |  |
| `src/signing.rs:64` | `sign_wrapped_json_ed25519` | key-encoding | public_key().to_hex |  |
| `src/signing.rs:65` | `sign_wrapped_json_ed25519` | key-encoding | signature.to_hex |  |
| `src/signing.rs:71` | `verify_wrapped_json` | verify | verify_wrapped,verify_wrapped_json |  |
| `src/signing.rs:78` | `verify_wrapped_json` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/signing.rs:79` | `verify_wrapped_json` | key-encoding | Signature,Signature::from_hex |  |
| `src/signing.rs:80` | `verify_wrapped_json` | verify | verify_wrapped |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/capability.rs` | test (inline mod) | 1 | 2 | 2 | 0 | 0 | 0 |  |
| `src/manifest.rs` | test (inline mod) | 1 | 2 | 1 | 0 | 1 | 0 |  |
| `src/receipt.rs` | test (inline mod) | 1 | 11 | 1 | 0 | 3 | 0 |  |
| `src/signing.rs` | test (inline mod) | 1 | 4 | 2 | 0 | 0 | 6 | `chio.capability.v1`, `chio.receipt.v1`, `chio.unregistered-fixture.v1` |
| `tests/duplicate_keys.rs` | test | 0 | 3 | 0 | 0 | 0 | 1 | `chio.receipt.v1` |
| `tests/vector_fixtures.rs` | test | 16 | 24 | 32 | 0 | 14 | 3 | `chio.capability.v1`, `chio.manifest.v1`, `chio.manifest.v2`, `chio.receipt.v1` |

Other facts read by hand [R]:
- Public API with algorithm names (`src/lib.rs:43-44`, `src/signing.rs`): `public_key_from_seed_ed25519(seed_hex)` (`:34-38`, `Keypair::from_seed_hex`, returns `public_key().to_hex()`), `sign_wrapped_json_ed25519(schema_id, input_json, seed_hex)` (`:52-67`, refuses an id outside the registry), `verify_wrapped_json(schema_id, input_json, public_key_hex, signature_hex)` (`:71-82`), `is_valid_public_key_hex` (`:24-26`), `is_valid_signature_hex` (`:29-31`), `public_key_hex_matches` (`:19-21`, strips `0x`, case-insensitive). `WrappedJsonSignature` (`:6-12`) carries `public_key_hex` and `signature_hex`.
- `src/receipt.rs:96-97` returns `signer_key_hex: receipt.kernel_key.to_hex()`; `:125-130` `parse_trusted_signer_hex` uses `PublicKey::from_hex`.
- `src/error.rs:25` `ErrorCode::SignatureAlgorithmMismatch`; `:92-117` maps every `chio_core::Error` variant by name (`:112-113` `SignatureAlgorithmMismatch`, `:115` `SignatureRejected`, `:116` `SignerKeyMismatch`).
- `src/lib.rs:24` `MAX_JSON_INPUT_BYTES = 1024 * 1024`.

### `xtask`

Counts: 20 production signing, verifying or key rows; 79 production schema-string rows; 21 test, fuzz or Kani rows; 3 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/broker_receipt_vectors.rs:32` | `run` | key-load | Keypair,from_seed,Keypair::from_ | `chio.broker-execution-receipt.v1` |
| `src/broker_receipt_vectors.rs:34` | `run` | sign | sign_wrapped | `chio.broker-execution-receipt.v1` |
| `src/cage_vectors.rs:51` | `run` | key-load | Keypair,from_seed,Keypair::from_ | `chio.mcp.cage-launch-policy.v1` |
| `src/cage_vectors.rs:53` | `run` | sign | sign_wrapped,"chio.mcp.cage-launch-policy.v1" | `chio.mcp.cage-launch-policy.v1` |
| `src/cage_vectors.rs:90` | `signed_manifest_vector` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/cage_vectors.rs:132` | `signed_manifest_vector` | key-encoding | public_key().to_hex |  |
| `src/cage_vectors.rs:134` | `signed_manifest_vector` | sign | sign_manifest [R: `sign_manifest` from `chio-manifest`, `chio.manifest.v1`] |  |
| `src/proof_coverage.rs:522` | `run` | verify | verify_committed_markdown [R: markdown drift check, not a signature] |  |
| `src/proof_coverage.rs:544` | `checked_committed_markdown` | verify | generate,verify_committed_markdown [R: markdown drift check, not a signature] |  |
| `src/proof_coverage/render.rs:351` |  | verify | generate,verify_committed_markdown [R: markdown drift check, not a signature] |  |
| `src/recovery_authority_vectors.rs:75` | `run` | sign | sign_positive |  |
| `src/recovery_authority_vectors.rs:117` | `sign_positive` | sign | sign_positive |  |
| `src/recovery_authority_vectors.rs:118` | `sign_positive` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/recovery_authority_vectors.rs:119` | `sign_positive` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/recovery_authority_vectors.rs:127` | `sign_positive` | sign | sign |  |
| `src/recovery_authority_vectors.rs:140` | `sign_positive` | sign | sign |  |
| `src/recovery_authority_vectors.rs:145` | `sign_positive` | sign | sign |  |
| `src/recovery_authority_vectors.rs:313` | `corpus` | key-load/sign | Keypair,from_seed,Keypair::from_,sign [R: `SignedDeclassificationGrant::sign`, a refused corpus case] |  |
| `src/vector_seeds.rs:156` | `tenant_receipt` | key-load/sign | Keypair,from_seed,Keypair::from_,sign |  |
| `src/vector_seeds.rs:169` | `receipt_of` | verify | verify_integrity_embedded_key [R: checks the receipt it just signed] |  |

Sigstore, Rekor or cosign names in production code:

- `src/launch_acceptance.rs:50`: `"sigstore",`
- `src/signed_fixtures.rs:1032`: `pattern: "crates/trust/chio-attest-verify/sigstore-root/**",`
- `src/signed_fixtures.rs:1034`: `source: "Sigstore public-good TUF trusted_root.json",`

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/adapter_no_bypass/nonce_signing.rs` | test (inline mod) | 9 | 0 | 0 | 0 | 0 | 0 | `chio.execution_nonce.v1` |
| `src/cli.rs` | test (inline mod) | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/codegen/signed_ids.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 1 | `chio.a.v1`, `chio.b.v1` |
| `src/fixtures.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 2 | `chio.pheromone.relay-observability-report.v1` |
| `src/proof_coverage/tests/aeneas.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.aeneas-production.v1` |
| `src/proof_coverage/tests/mod.rs` | test | 0 | 2 | 0 | 0 | 0 | 1 | `chio.kani-harnesses.v1` |
| `src/proof_coverage/tests/mutation.rs` | test | 0 | 0 | 0 | 0 | 0 | 3 | `chio.proof-mutants-report.v1`, `chio.spec-mutants-report.v1` |
| `src/web3_free_closure/tests.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.ci-gate.web3-free-closure.v1` |

Fixed seeds in production xtask code [R] (the KAT signer inputs that a4 line 95 lists): `src/broker_receipt_vectors.rs:20` `SIGNER_SEED = [43; 32]`; `src/cage_vectors.rs:24` `POLICY_SIGNER_SEED = [0x63; 32]`, `:25` `MANIFEST_SERVER_SEED = [21; 32]`; `src/recovery_authority_vectors.rs:24` `AUTHORITY_SEED = [143; 32]`, `:25` `COVERAGE_SEED = [142; 32]`; `src/vector_seeds.rs:31` `VECTOR_KERNEL_SEED = [7; 32]`.

Other facts read by hand [R]:
- `src/recovery_authority_vectors.rs:117-145` signs `SignedAuthorityCoverageAttestationV1` (`chio.recovery.signed-authority-coverage.v1`) with the coverage seed, and `SignedRecoveryGrant` (`chio.recovery.grant.v1`) and `SignedRecoveryProviderFinalityV1` (`chio.recovery.signed-provider-finality.v1`) with the authority seed; constants at `crates/core/chio-core-types/src/recovery/authority.rs:11-17`. Writes `spec/vectors/recovery/v1/authority-positive.json` and `authority-contracts.json` (`:22-23`).
- `src/vector_seeds.rs:156` `ChioReceipt::sign(body, &Keypair::from_seed(&VECTOR_KERNEL_SEED))` for the tenant receipt fuzz seed; `:169` `verify_integrity_embedded_key`.
- `src/adapter_no_bypass/nonce_signing.rs:31-33` lists `sign_canonical`, `sign_canonical_shared`, `sign_shared_canonical`; `:53` names `ChioKernel::sign_execution_nonce`; `:75, 80, 85` name backend signers `sign_wrapped`, `sign_wrapped`, `sign_wrapped_for_identity`. The rest of the file (from the test module) holds Rust source strings with `Keypair` and `sign_wrapped` calls as lint fixtures (12 `Keypair`, `Signature` or `PublicKey` mentions in the file).
- `src/hash_pinned.rs:41` `SIGNATURE_VERIFIER_PATTERN` = `ed25519|nacl|@noble|chio-ts|@chio/|verifyAsync|subtle\.verify|verify_signature|verifySignature` (verifiers an app must not apply to a hash-pinned bundle).
- `src/launch_acceptance.rs:50` lists `"sigstore"` among standards names; `:792-796` `write_unsigned_dsse(..., "application/vnd.chio.transaction.verifier-report.v1+json", ...)` writes a DSSE envelope without a signature.
- `src/signed_fixtures.rs`: 43 generator steps (`name:` lines 125-954), among them "bindings receipt/manifest/capability/signing vectors" (125-186, run `chio-binding-helpers --test vector_fixtures`), "signing wrapper and committed receipt vectors" (189), "key-log vectors" (287), "broker receipt vectors" (399), "cage vectors" (408), "recovery authority vectors" (430), "frost sealed round-two vectors" (538), "vector-projected demo and fuzz seeds" (605), "attestation v318 migration fixture" (770), "Solana release example" (863), "bindings vector manifest" (954). `CLOSED_SETS`: `crates/core/chio-core/tests/fixtures/pq/**` (:1025, NIST ACVP ML-DSA-65 KATs), `crates/trust/chio-attest-verify/sigstore-root/**` (:1032-1037), `crates/products/chio-cli/tests/replay_traffic/fixtures/**` (fixed `ed25519:AAAA...` pattern, :1039-1045). `:1083` sets `chio.receipt.v1` in `cargo_env`.
- `src/codegen/signed_ids.rs:5` reads `chio_core_types::KNOWN_SIGNED_ARTIFACT_SCHEMAS` and writes `sdks/typescript/chio-ts/src/invariants/_generated/signed_artifact_schemas.ts`, `sdks/python/chio-py/src/chio/invariants/_generated_signed_artifact_schemas.py`, `sdks/go/chio-go/invariants/signed_artifact_schemas_gen.go` (`:10-13`).
- `src/codegen/mod.rs:14` `CHIO_WIRE_V1_SCHEMAS`: the wire module regenerated from `spec/schemas/chio-wire/v1`.

Schema strings in production xtask code (fixture metadata, proof-coverage and launch-acceptance formats; none is signed by xtask except where section 4 says so):

- `src/adapter_no_bypass.rs`: `chio.adapter-source-inventory.v1` (:558)
- `src/broker_receipt_vectors.rs`: `chio.broker-execution-receipt.v1` (:21)
- `src/cage_vectors.rs`: `chio.mcp.cage-launch-policy.v1` (:53)
- `src/codegen/python.rs`: `chio.bbs-projection.receipt.v1` (:209), `chio.bbs-projection.receipt.v1` (:210)
- `src/decision_model_compile.rs`: `chio.decision-model.v1` (:2)
- `src/eval_receipt_regen.rs`: `chio.eval-report.bundle.v1` (:147)
- `src/fixtures_facets.rs`: `chio.pheromone-deposit.v1` (:93), `chio.pheromone-cost-commitment.v1` (:102), `chio.pheromone-batch.v1` (:144), `chio.pheromone-scarcity-policy.v1` (:207), `chio.pheromone-concentration.v1` (:247), `chio.pheromone-scarcity-policy.v1` (:306), `chio.pheromone.receive-report.v1` (:326), `chio.pheromone.query-report.v1` (:339), `chio.pheromone.peer-weights.v1` (:344), `chio.pheromone.peer-directory.v1` (:355)
- `src/fixtures_facets_assurance.rs`: `chio.pheromone.relay-alert-assurance-physical-archive-evidence.v1` (:704), `chio.pheromone.relay-alert-assurance-retention-handoff-evidence.v1` (:725)
- `src/fixtures_facets_meta.rs`: `chio.pheromone.relay-alert-handoff-profile.v1` (:14), `chio.pheromone.relay-alert-delivery-profile.v1` (:74), `chio.pheromone.relay-alert-delivery-evidence.v1` (:113), `chio.pheromone.relay-alert-assurance-package.v1` (:212), `chio.pheromone.relay-alert-assurance-export-manifest.v1` (:243)
- `src/fixtures_runtime.rs`: `chio.runtime.admission-profile.v1` (:200), `chio.runtime.admission-bundle.v1` (:205), `chio.runtime.trusted-verifiers.v1` (:502), `chio.runtime.admission-report.v1` (:537), `chio.runtime.admission-store.v1` (:544), `chio.runtime.trust-floor-state.v1` (:561)
- `src/fixtures_runtime_ops.rs`: `chio.runtime.supervisor-profile.v1` (:56), `chio.runtime.artifact-retention-profile.v1` (:76), `chio.runtime.ops-negative-fixture-corpus.v1` (:91), `chio.runtime.failure-code-registry.v1` (:102), `chio.runtime.evidence-manifest.v1` (:131), `chio.runtime.provider-bindings.v1` (:178), `chio.runtime.orchestration-profile.v1` (:509), `chio.runtime.run-contract.v1` (:526), `chio.runtime.orchestration-negative-fixture-corpus.v1` (:542), `chio.attest.verifier-report.v1` (:585), `chio.runtime.proof-regeneration-report.v1` (:596), `chio.runtime.workflow-run-report.v1` (:618), `chio.runtime.step-evidence.v1` (:626), `chio.runtime.evidence-manifest.v1` (:645), `chio.runtime.orchestration-resume-plan.v1` (:742)
- `src/fixtures_runtime_policy.rs`: `chio.runtime.peer-weights.v1` (:8), `chio.runtime.pheromone-policy.v1` (:24), `chio.runtime.pheromone-policy-decision.v1` (:56), `chio.runtime.trust-floor-state.v1` (:71)
- `src/formal_mirrors.rs`: `chio.proof-manifest.v1` (:17)
- `src/launch_acceptance.rs`: `chio.proof-room.launch-acceptance.v1` (:14), `chio.proof-room.launch-acceptance-report.v1` (:15), `chio.proof-room.homepage-copy-map.v1` (:16), `chio.proof-room.non-claims.v1` (:17), `chio.proof-room.negative-catalog.v1` (:18), `chio.agent-web.standards-signoff.v1` (:22), `chio.agent-web.external-projection-manifest.v1` (:23), `chio.proof-room.product-overlay-negative.v1` (:73), `chio.proof-room.launch-acceptance-report.v1` (:180), `chio.proof-room.launch-acceptance.v1` (:202), `chio.proof-room.bundle.v1` (:255), `chio.proof-room.bundle.v1` (:257), `chio.transaction.verifier-report.v1` (:794), `chio.proof-room.command-transcript.v1` (:967)
- `src/proof_coverage.rs`: `chio.proof-coverage.v1` (:12)
- `src/proof_coverage/build.rs`: `chio.proof-manifest.v1` (:16), `chio.theorem-inventory.v1` (:28), `chio.kani.multi-crate.v1` (:47), `chio.formal-mutation-coverage.v1` (:70)
- `src/proof_coverage/common.rs`: `chio.formal-assumptions.v1` (:230)
- `src/proof_coverage/evidence.rs`: `chio.loom.v1` (:70), `chio.dst.v1` (:127)
- `src/proof_coverage/mutation_inputs.rs`: `chio.spec-mutants-allowlist.v1` (:404), `chio.apalache-negative.v1` (:456)
- `src/proof_coverage/mutation_reports.rs`: `chio.spec-mutants-report.v1` (:387), `chio.proof-mutants-report.v1` (:388)
- `src/proof_coverage/refinement.rs`: `chio.creusot-contracts.v1` (:449), `chio.kani-harnesses.v1` (:452), `chio.kani-public-harnesses.v1` (:455), `chio.aeneas-pilot.v1` (:457), `chio.aeneas-production.v1` (:459)
- `src/rust_packages.rs`: `chio.rust-preview-package.v1` (:218)
- `src/signed_fixtures.rs`: `chio.receipt.v1` (:1083)
- `src/web3_free_closure.rs`: `chio.ci-gate.web3-free-closure.v1` (:22)

## 3. `cutover-wave-items.md` entries naming these crates

- Lines 127-129, "## SDK wave: bindings error codes (recorded by the plan steward, 2026-12-12)": "`crates/sdk/chio-binding-helpers/src/error.rs` (about lines 92 to 117) matches `chio_core::Error` exhaustively, so wave 1 breaks it: w1a removes or renames `SignatureAlgorithmMismatch`, and w1b adds `RoleRefusedSchema` and `NotOwnCustodySchema`. ... The SDK wave card adds the `ErrorCode` arms and the FFI constants in `chio-bindings-ffi` for every variant added or removed in wave 1 ... New FFI constants are an ABI decision and are made once, here."
- Line 273, "## Wave 6 findings from the chio-docs skeletons" (heading line 271), "**Fixture generators stay out of release binaries (w6-cli).**": "`chio proof fixture` ships every fixture generator with fixed seeds. It moves to the xtask vector generator (w3x), and the release `chio` binary has no command that can sign with a fixed seed. Gate: a test that no fixed-seed constant is linked into the release `chio` binary".
- Lines 178-180, "## Whole-workspace generators on the cutover branch (ruled 2026-12-12)": "`cargo xtask gen proof-coverage` builds the whole workspace, so it cannot run on the cutover branch until every wave has landed. ... whole-workspace generators ... are **not run and not hand-edited** on intermediate waves."
- Lines 192-194, "## Body freeze: the signing-wrapper vector generator's recorded command": `scripts/gen-signing-wrapper-vectors.py:62` embeds its run command; "the recorded command includes `--python 3.12`, the same pin xtask uses."
- Line 38, under "**Adversarial suite: the Sigstore attack class**" (line 34): "the `CLOSED_SETS` entry for `crates/trust/chio-attest-verify/sigstore-root/**` in `xtask/src/signed_fixtures.rs` (:1032-1037; deleted with the folder, or `gen signed-fixtures --check` reports a pattern that matches nothing)". Line 41: the wave card checks `git grep -n 'sigstore-root\|trusted_root' -- scripts .github deploy xtask`.
- Lines 211-215, "## Generated wire types over signature text derive Hash and Ord": "**Body freeze and the wave 3 generator:** the codegen settings stop deriving `Hash`/`Ord`/`PartialOrd` on any generated type whose schema is signature text ... The wave that regenerates the wire module adds the same `assert_not_impl_any!` for those types." (`cargo xtask codegen --lang rust` writes the wire module, ws5 line 152.)
- Line 22, under "**Delete four federation export ids**": "No match under ... `xtask` ...".
- Lines 169-176 (`PublicKey::to_hex`, `ed25519_bytes` deleted by w1a): `chio-binding-helpers` calls `to_hex` at `src/receipt.rs:97`, `src/signing.rs:37, 64-65`; `xtask` at `src/cage_vectors.rs:132`. The item names neither crate.

From other cards:
- w1a line 210: wave 3 fixes "the FFI error code 31 mapping in `chio-binding-helpers` and `chio-bindings-ffi`".
- a4 line 95: "on main every generator signs with Ed25519 from a fixed seed (for example `Keypair::from_seed` in `xtask/src/broker_receipt_vectors.rs:32`, `cage_vectors.rs:51,90`, `recovery_authority_vectors.rs:118-119`, `vector_seeds.rs:156`, and fifteen uses in `crates/sdk/chio-binding-helpers/tests/vector_fixtures.rs`)".
- ws5-sdks-spec-vectors line 161: one entry point, "WS7's `cargo xtask regen-signed`, which wraps today's `cargo xtask gen signed-fixtures` (`xtask/src/signed_fixtures.rs:1-8,122-200`)"; line 204 item 2 (ACVP and Wycheproof import, new `signed_fixtures.rs` step; `chio-core/tests/pq_kats.rs` moves); line 207 item 5 (regenerate signed vectors with the `kat` signer, `vector_fixtures.rs:47-67,225,351-353`, `vector_seeds.rs:22-23`); line 218 item 16 (`recovery_authority_vectors.rs`).

## 4. Role-table ids

| id | role | sign site | verify site | source |
|---|---|---|---|---|
| `chio.manifest.v1` | `Manifest` | `xtask/src/cage_vectors.rs:134` (`sign_manifest`, seed `MANIFEST_SERVER_SEED`) | `chio-binding-helpers/src/manifest.rs:30-36` | registry dump `manifest`; w1b 3.4 |
| `chio.receipt.v1` | `Receipt` | `xtask/src/vector_seeds.rs:156` | `chio-binding-helpers/src/receipt.rs:74`; `xtask/src/vector_seeds.rs:169` | registry dump `receipt` |
| capability token (`chio.capability.v1` in tests) | `Capability` | none in production | `chio-binding-helpers/src/capability.rs:52` | registry dump `capability` |
| `chio.broker-execution-receipt.v1` | `SecretBroker` | `xtask/src/broker_receipt_vectors.rs:34` (`SIGNER_SEED`) | none | RT line 59 |
| `chio.mcp.cage-launch-policy.v1` | `OperatorConfig` | `xtask/src/cage_vectors.rs:53` (`POLICY_SIGNER_SEED`) | none | registry dump `operator_config`; w1b 3.4 |
| `chio.recovery.grant.v1` | `Recovery` | `xtask/src/recovery_authority_vectors.rs:140` | none | registry dump `recovery` |
| `chio.recovery.signed-authority-coverage.v1`, `chio.recovery.signed-provider-finality.v1` | not in the dump; w1b `Recovery` row covers "the 19 `signed_authority!` recovery artifacts ... [U that they share this role]" | `recovery_authority_vectors.rs:127`, `:145` | none | w1b 3.4 |
| any registered id | caller-chosen | `chio-binding-helpers/src/signing.rs:58` (`sign_wrapped_json_ed25519`, schema id is an argument) | `src/signing.rs:80` | none |

Deleted ids (section 9.34) with code in these crates:
- delete: `chio.declassification-grant.v1` (`xtask/src/recovery_authority_vectors.rs:313`, signs a refused corpus case "grant-declassification-shape"). RT line 70, DELETE (D2); the type is in `chio-core-types`.
- delete (fixture metadata only, no signing): `chio.agent-web.external-projection-manifest.v1` (`xtask/src/launch_acceptance.rs:23`; RT line 36); `chio.pheromone-deposit.v1` (`src/fixtures_facets.rs:93`); `chio.pheromone.query-report.v1` (`src/fixtures_facets.rs:339`); `chio.pheromone.relay-alert-assurance-export-manifest.v1` (`src/fixtures_facets_meta.rs:243`); `chio.runtime.admission-report.v1` (`src/fixtures_runtime.rs:537`; RT line 196); `chio.runtime.pheromone-policy.v1` (`src/fixtures_runtime_policy.rs:24`).
- Not deleted: `chio.proof-room.bundle.v1` (`src/launch_acceptance.rs:255, 257`) is an exempt DSSE payloadType.
- `chio-binding-helpers`: no deleted id.

## 5. Doc references

No deleted id is a feature of these two crates. The xtask strings above belong to the features of other cards; their `deleted-id-doc-references.md` lines are counted here and listed by those cards: `chio.declassification-grant.v1` 8, `chio.agent-web.external-projection-manifest.v1` 5, `chio.pheromone-deposit.v1` 22, `chio.pheromone.query-report.v1` 9, `chio.runtime.admission-report.v1` 7, `chio.runtime.pheromone-policy.v1` 10, `chio.pheromone.relay-alert-assurance-export-manifest.v1` 0.

## 6. Facts the skeleton could not settle

- Which xtask module is "the xtask vector generator" of MASTER-PLAN wave 3 is not named in the plan. Candidates on main: `signed_fixtures.rs` (`gen signed-fixtures`), the four signing generators, `vectors.rs` (`freeze-vectors`), and A4's `regen_signed.rs` (not on main).
- Whether a4 (`regen-signed`) and a1a have merged at the cutover base was not checked; both edit `src/signed_fixtures.rs`.
- `tests/bindings/vectors/**` consumers outside these crates (ws5 line 180) are not read here.
- The SDK wave and w1a disagree on who adds the new `ErrorCode` arms: cutover-wave-items line 129 gives them to "the SDK wave card"; w1a line 210 says wave 3. `chio-binding-helpers` is in wave 3 on the map.
- `public_key_from_seed_ed25519` and `sign_wrapped_json_ed25519` are FFI exports through `chio-bindings-ffi` (skel-w7-sdks line 83, `src/lib.rs:277-282`); renaming them is an ABI change (ws5 item 4, "ABI 2").
- `verify_capability` (`src/capability.rs:39-61`) has no trusted-issuer input; `verify_receipt` (`src/receipt.rs:60-62`) passes an empty trusted set, so `ok` is always false there. No card states the trust input these take after the cutover.
- Line 273's move of `chio proof fixture` generators into xtask names no target module.
- The adapter lint (`src/adapter_no_bypass/nonce_signing.rs`) matches function names that w3a changes (`sign_execution_nonce`, the Dispatch slot); no card names the lint.
