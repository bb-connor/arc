# skel-w4-sweep: wave 4 sweep card, all 16 entries (`chio-anchor` plus 15 crates, examples, integrations and test packages)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: all sixteen entries that `crate-migration-order.md` assigns to `w4-sweep` (map line 40: wave 4, 16 entries, 172 hits; rule 5, families under 60 hits). `chio-anchor` was skeletoned first; the other fifteen were added in the coverage pass of 2026-12-12. Each was read with `git show`, `git grep` and `git ls-tree` on `origin/main`, scoped to that one folder (paths outside `crates/` included: `formal/diff-tests`, `examples/*`, `integrations/mcp-adapter`, `tests/e2e`). Nothing was built or run. Where `skel-w6-products.md`, `skel-w7-examples.md`, `skel-w7-tests.md` or `skel-w7-formal.md` already itemize an entry's sites, this file cites them and gives counts only. In sections 3 to 6 the first block is `chio-anchor`; the added entries follow under their own headings.

## 1. Crates

All sixteen entries are wave 4. Hit counts are the map's.

| crate path | purpose (`Cargo.toml` description) | owning card | other cards that touch it |
|---|---|---|---|
| `crates/economy/chio-anchor` | "Anchoring runtime and proof normalization for Chio checkpoints" | `w4-sweep` (map line 164) | Phase A: a8u (pin the proof bundle to trusted kernel keys), a8s (`witness/rekor.rs` goes in wave 4), a1b (`src/evm.rs` test 454-469; `witness/rekor.rs` 273-289), a8x (notes `rekor.rs:731, 802`), a8d (Solana memo lane left alone), a5, a7e, a8e. Cutover cards: c7 section 3.6 (the EVM lane paragraph that goes into this card), c3, c4, c6 (list it as red until its wave). w0: 5 Kani harnesses |
| `crates/products/chio-mercury-core` | "Typed MERCURY evidence contracts layered on Chio receipt truth" | `w4-sweep` (map line 177; 15 hits) | none found among written cards; `skel-w6-products.md` lines 141-157 list its sites for this card |
| `crates/observability/chio-otel-receipt-exporter` | "OpenTelemetry trace ingress and receipt-store sink for Chio receipts" | `w4-sweep` (map line 180; 3 hits) | none found |
| `crates/security/chio-security-kernel` | "Kernel adapters for Chio active-defense enforcement" | `w4-sweep` (map line 184; 26 hits) | Role table rows 214, 215 and ruling line 292 cite its signer; back edge: tests need `chio-store-sqlite` (`w5-store-sqlite`, map line 264) |
| `crates/observability/chio-siem` | "SIEM exporter pipeline for Chio receipt audit logs" | `w4-sweep` (map line 185; 29 hits) | Phase A: a1a (line 268, delete the ignored test `pinned_p256_receipt_pages`), a1b (line 62, delete `P256_PIN`, `P256_RECEIPT`), a7e (lines 233, 236, reqwest exporters) |
| `crates/tooling/chio-trace-validate` | "Offline validation of signed Chio observation traces" | `w4-sweep` (map line 186; 7 hits) | Role table row 219 (DELETE `chio.trace-observation.v1`) |
| `formal/diff-tests` (package `chio-formal-diff-tests`) | "Differential testing: random inputs compared against reference spec and production implementation" | `w4-sweep` (map line 191; 5 hits) | sites itemized in `skel-w7-formal.md` lines 31-41; back edge: `xtask` (`w3x`) needs it in tests (map line 270) |
| `examples/otel-genai` | "OpenTelemetry GenAI demo for Chio receipt and span lookup" | `w4-sweep` (map line 198; 1 hit) | itemized in `skel-w7-examples.md` lines 104-109 |
| `integrations/mcp-adapter` (package `chio-mcp-adapter-integration`) | "Streamable HTTP MCP integration package for Chio marketplace distribution" | `w4-sweep` (map line 205; 1 hit) | none found |
| `examples/chio-3vendor` (package `chio-three-vendor-example`) | "Deterministic Chio three-vendor buyer and auditor proof package" | `w4-sweep` (map line 210; 2 hits) | itemized in `skel-w7-examples.md` lines 45-62; Phase A: a8p (lines 21-28, `fixtures/verifier-report.json`), a8a-3c (lines 234-235, two negative-case fixtures); `cutover-wave-items.md` lines 13, 269 |
| `examples/hello-mcp` | "Example MCP edge wiring the chio-mcp-edge adapter with receipt-bearing tool calls" | `w4-sweep` (map line 213; 7 hits) | itemized in `skel-w7-examples.md` lines 88-94 |
| `tests/e2e` (package `chio-e2e`) | "End-to-end integration tests for the Chio runtime stack" | `w4-sweep` (map line 215; 24 hits) | itemized in `skel-w7-tests.md` section 2.3 (lines 61-68); named by a8a-3b, a8a-6, a8a-7, a8h, c6, w2d, w3a |
| `examples/cross-provider-policy` | "Dry-run Chio policy demo proving cross-provider verdict equality" | `w4-sweep` (map line 219; 0 hits) | none |
| `examples/hello-a2a` | "Example A2A edge wiring the chio-a2a-edge adapter with receipt-bearing task results" | `w4-sweep` (map line 220; 7 hits) | itemized in `skel-w7-examples.md` lines 76-86 |
| `examples/hello-acp` | "Example ACP edge wiring the chio-acp-edge adapter with capability-gated prompts" | `w4-sweep` (map line 221; 7 hits) | itemized in `skel-w7-examples.md` lines 76-86 |
| `examples/hello-tool` | "Example Chio tool server exposing a simple greet tool" | `w4-sweep` (map line 222; 2 hits) | itemized in `skel-w7-examples.md` lines 96-102 |

Dependencies that matter here: `p256` (Rekor signed entry timestamp), `alloy-primitives`, `alloy-sol-types`, `chio-web3-bindings`, `chio-core`, `chio-kernel`, `chio-kernel-core`. `chio-anchor` calls `chio-web3`'s `verify_anchor_inclusion_proof` and `validate_anchor_inclusion_proof` (`src/bundle.rs:3`, `src/lib.rs:43`). Dependent: `chio-settle` (`w3e`) uses `chio-anchor` in tests (map back edge).

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `SigningAlgorithm::Ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `issuer_san`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` functions that check no signature (hash, ABI, WIT world, Kani, OTS, Merkle inclusion, manifest surface, provenance chain). "prod" means `src/` outside `#[cfg(test)]` modules and `#[cfg(test)]` functions, and outside `src/fuzz.rs` (feature `fuzz`) and Kani files. Production rows are listed one per line and include function definitions as well as call sites. Test, fuzz and Kani sites are counted per file. The "API or type" column is the matched tokens, not a reading of the types. Rows marked [R] were read by hand.

### `crates/economy/chio-anchor`

Counts: 69 production rows, 127 test, fuzz or Kani rows, 102 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/automation.rs:8` |  | schema | _SCHEMA: &str =,"chio.anchor-automation-job.v1" | `chio.anchor-automation-job.v1` |
| `src/batch.rs:72` | `sign` | sign | sign_wrapped | `chio.anchor_batch.v1` |
| `src/batch.rs:79` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key | `chio.anchor_batch.v1` |
| `src/batch.rs:81` | `verify_integrity_embedded_key` | verify | verify_wrapped | `chio.anchor_batch.v1` |
| `src/batch.rs:105` | `build_anchor_batch` | sign | sign |  |
| `src/batch.rs:162` | `verify_anchor_batch` | verify | verify_anchor_batch |  |
| `src/batch.rs:163` | `verify_anchor_batch` | verify | verify_integrity_embedded_key |  |
| `src/batch.rs:186` | `verify_anchor_batch_with_witness_policy` | verify | verify_anchor_batch_with_witness_policy |  |
| `src/batch.rs:198` | `verify_anchor_batch_with_witness_policy` | verify | verify_anchor_batch |  |
| `src/batch.rs:213` | `verify_anchor_batch_with_witness_policy_async` | verify | verify_anchor_batch_with_witness_policy_async |  |
| `src/batch.rs:220` | `verify_anchor_batch_with_witness_policy_async` | verify | verify_anchor_batch |  |
| `src/bitcoin.rs:86` | `prepare_ots_submission` | schema | "chio.anchor.ots-submission.v1" | `chio.anchor.ots-submission.v1` |
| `src/bitcoin.rs:114` | `inspect_ots_proof` | schema | "chio.anchor.ots-proof-inspection.v1" | `chio.anchor.ots-proof-inspection.v1` |
| `src/bundle.rs:12` |  | schema | _SCHEMA: &str =,"chio.anchor-proof-bundle.v1" | `chio.anchor-proof-bundle.v1` |
| `src/bundle.rs:70` | `verify_proof_bundle` | verify | verify_proof_bundle | `chio.anchor-proof-bundle.v1` |
| `src/bundle.rs:107` | `verify_proof_bundle` | verify | verify_anchor_inclusion_proof |  |
| `src/discovery.rs:13` |  | schema | _SCHEMA: &str =,"chio.anchor-discovery.v1" | `chio.anchor-discovery.v1` |
| `src/discovery.rs:210` | `verify_proof_bundle_with_discovery` | verify | verify_proof_bundle_with_discovery |  |
| `src/discovery.rs:214` | `verify_proof_bundle_with_discovery` | verify | verify_proof_bundle |  |
| `src/evm.rs:35` | `operator_key_hash` | hash-for-id | key_hash |  |
| `src/evm.rs:38` | `operator_key_hash` | hash-for-id | key_hash |  |
| `src/evm.rs:41` | `operator_key_hash_hex` | hash-for-id | key_hash |  |
| `src/evm.rs:44` | `operator_key_hash_hex` | hash-for-id | key_hash |  |
| `src/evm/hashing.rs:7` | `operator_key_hash` | hash-for-id | key_hash |  |
| `src/evm/hashing.rs:10` | `operator_key_hash` | key-encoding | SigningAlgorithm::Ed25519 |  |
| `src/evm/hashing.rs:21` | `operator_key_hash` | key-encoding | ed25519,ed25519_bytes |  |
| `src/evm/hashing.rs:26` | `operator_key_hash_hex` | hash-for-id | key_hash |  |
| `src/evm/hashing.rs:29` | `operator_key_hash_hex` | hash-for-id | key_hash |  |
| `src/evm/preparation.rs:14` |  | hash-for-id | key_hash |  |
| `src/evm/preparation.rs:59` | `prepare_root_publication` | hash-for-id | key_hash |  |
| `src/evm/preparation.rs:73` | `prepare_root_publication` | hash-for-id | key_hash |  |
| `src/evm/publication.rs:12` |  | hash-for-id | key_hash |  |
| `src/evm/publication.rs:92` | `confirm_root_publication` | hash-for-id | key_hash |  |
| `src/evm/publication.rs:105` | `confirm_root_publication` | hash-for-id | key_hash |  |
| `src/evm/publication.rs:231` | `validate_publication_receipt` | hash-for-id | key_hash |  |
| `src/evm/publication.rs:274` | `publication_log_metadata_matches` | hash-for-id | key_hash |  |
| `src/evm/publication.rs:292` | `decode_root_published_data` | hash-for-id | key_hash |  |
| `src/evm/publication.rs:364` | `inspect_publication_guard` | hash-for-id | key_hash |  |
| `src/evm/publication.rs:369` | `inspect_publication_guard` | hash-for-id | key_hash |  |
| `src/evm/publication.rs:420` | `inspect_publication_guard` | hash-for-id | key_hash |  |
| `src/evm/records.rs:18` | `build_chain_anchor_record` | hash-for-id | key_hash |  |
| `src/evm/types.rs:42` | `validate` | hash-for-id | key_hash |  |
| `src/evm/types.rs:65` | `validate` | hash-for-id | key_hash |  |
| `src/evm/types.rs:75` | `validate` | hash-for-id | key_hash |  |
| `src/evm/verification.rs:12` |  | hash-for-id | key_hash |  |
| `src/evm/verification.rs:17` | `verify_inclusion_onchain` | verify | verify_inclusion_onchain |  |
| `src/evm/verification.rs:23` | `verify_inclusion_onchain` | verify | verify_anchor_inclusion_proof |  |
| `src/evm/verification.rs:53` | `verify_inclusion_onchain` | hash-for-id | key_hash |  |
| `src/functions.rs:18` |  | schema | "chio.receipt.v1" | `chio.receipt.v1` |
| `src/functions.rs:193` | `prepare_functions_batch_verification` | verify | verify_integrity_embedded_key |  |
| `src/functions.rs:225` | `prepare_functions_batch_verification` | key-encoding | signature.to_hex |  |
| `src/functions.rs:226` | `prepare_functions_batch_verification` | key-encoding | _key.to_hex |  |
| `src/lib.rs:79` |  | hash-for-id | key_hash |  |
| `src/lib.rs:219` | `build_anchor_inclusion_proof` | verify | verify_anchor_inclusion_proof |  |
| `src/ops.rs:8` |  | schema | _SCHEMA: &str =,"chio.anchor-runtime-report.v1" | `chio.anchor-runtime-report.v1` |
| `src/solana.rs:68` | `prepare_solana_memo_publication` | schema | "chio.anchor.solana-memo-publication.v1" | `chio.anchor.solana-memo-publication.v1` |
| `src/witness.rs:182` | `verify_inclusion` | verify | verify_inclusion |  |
| `src/witness.rs:495` | `evaluate_witness_policy_with_verifier` | verify | verify_inclusion |  |
| `src/witness/ots.rs:164` | `verify_inclusion` | verify | verify_inclusion |  |
| `src/witness/rekor.rs:294` | `rekor_dsse_signature_material` | key-encoding | _key.to_hex |  |
| `src/witness/rekor.rs:295` | `rekor_dsse_signature_material` | key-encoding | signature.to_hex |  |
| `src/witness/rekor.rs:428` | `verify_set_signature` | verify | verify_set_signature |  |
| `src/witness/rekor.rs:455` | `verify_set_signature` | key-load | VerifyingKey,VerifyingKey::from |  |
| `src/witness/rekor.rs:456` | `verify_set_signature` | verify | verify |  |
| `src/witness/rekor.rs:725` | `publish` | verify | verify_set_signature |  |
| `src/witness/rekor.rs:750` | `verify_inclusion` | verify | verify_inclusion |  |
| `src/witness/rekor.rs:790` | `verify_inclusion` | verify | verify_set_signature |  |
| `src/witness/rekor.rs:928` | `sign_set_with_test_key` | sign | sign_set_with_test_key |  |
| `src/witness/rekor.rs:953` | `sign_set_with_test_key` | sign | Signature,sign |  |

Sigstore, Rekor or cosign references in production code (lines naming them, grouped by file):

| file | lines | count | functions |
|---|---|---|---|
| `src/batch.rs` | 18-18 | 1 |  |
| `src/lib.rs` | 105-108 | 4 |  |
| `src/witness.rs` | 30-30 | 1 |  |
| `src/witness/rekor.rs` | 70-905 | 91 | `new_with_clock`, `entry_by_uuid_url`, `as_signature`, `rekor_public_key_material`, `rekor_signature_material`, `rekor_dsse_signature_material`, `extract_lane_body_hash`, `build_set_canonical_envelope` |
| `src/witness/rekor/input.rs` | 3-47 | 5 | `response` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/automation.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 0 | 1 | `chio.anchor-automation-job.v1` |
| `src/batch.rs` | test (inline mod) | 2 | 4 | 0 | 2 | 0 | 0 |  |
| `src/discovery.rs` | test (inline mod) | 3 | 0 | 0 | 1 | 0 | 0 |  |
| `src/evm.rs` | test (inline mod) | 0 | 4 | 1 | 0 | 0 | 15 |  |
| `src/functions.rs` | test (inline mod) | 1 | 1 | 0 | 1 | 1 | 3 | `chio.receipt.v1` |
| `src/fuzz.rs` | fuzz/kani | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/lib.rs` | test (inline mod) | 0 | 5 | 0 | 3 | 0 | 0 |  |
| `src/tests/reference_artifacts.rs` | test | 2 | 0 | 2 | 0 | 1 | 0 |  |
| `src/tests/versioning.rs` | test | 2 | 7 | 0 | 2 | 1 | 3 | `chio.anchor-inclusion-proof.v2`, `chio.anchor-proof-bundle.v2` |
| `src/witness.rs` | test (inline mod) | 8 | 1 | 0 | 7 | 0 | 0 |  |
| `src/witness/ots.rs` | test (inline mod) | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `src/witness/rekor.rs` | test (inline mod) | 1 | 2 | 0 | 3 | 0 | 0 |  |
| `src/witness/rekor/ingress_tests.rs` | test | 2 | 9 | 3 | 0 | 0 | 0 |  |
| `tests/integration_smoke.rs` | test | 1 | 0 | 0 | 2 | 0 | 2 | `chio.anchor-discovery.v1`, `chio.anchor-runtime-report.v1` |
| `tests/mutation_gap_closure.rs` | test | 0 | 0 | 1 | 0 | 0 | 0 |  |
| `tests/witness_egress.rs` | test | 0 | 1 | 1 | 0 | 0 | 0 |  |
| `tests/witness_refusals.rs` | test | 2 | 6 | 2 | 0 | 0 | 0 |  |

Read by hand [R]:
- `src/batch.rs:72` `AnchorBatch::sign` (`keypair.sign_wrapped(CHIO_ANCHOR_BATCH_V1_SCHEMA, ..)`; the constant is `"chio.anchor_batch.v1"`, `crates/core/chio-core-types/src/signed_artifact.rs:23`); `:79-81` `verify_integrity_embedded_key` (`verify_wrapped` under the batch's own key); `:105` `build_anchor_batch`; `:162-220` `verify_anchor_batch*` call it. RT: `build_anchor_batch` is called only in tests.
- `src/bundle.rs:70-72` `verify_proof_bundle(bundle)` takes no trust input at `2949907fc5` (card a8u not merged); `:73` and `:79` compare schemas; `:107` calls `verify_anchor_inclusion_proof` (`chio-web3`), which verifies the checkpoint statement and the key binding certificate inside the proof.
- `src/discovery.rs:210-214` `verify_proof_bundle_with_discovery` calls `verify_proof_bundle`; `AnchorDiscoveryArtifact` (`:123-131`) has no signature member.
- `src/lib.rs:193-221` `build_anchor_inclusion_proof` builds `chio.anchor-inclusion-proof.v1` (`CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA`, from `chio-web3`) with no wrapper signature and self-checks with `verify_anchor_inclusion_proof` (`:219`).
- `src/evm/hashing.rs:7-24` `operator_key_hash`: refuses any `chio_public_key` that is not `SigningAlgorithm::Ed25519` (`:8-16`) and returns `keccak256(ed25519_bytes())` (`:17-23`). It feeds `prepare_root_publication` (`src/evm/preparation.rs:59, 73`), `confirm_root_publication` and `inspect_publication_guard` (`src/evm/publication.rs:92-420`), `src/evm/records.rs:18` and `verify_inclusion_onchain` (`src/evm/verification.rs:17, 53`).
- `src/functions.rs:193` verifies each receipt's embedded-key signature before a Chainlink Functions submission.
- `src/witness/rekor.rs`: Rekor public key PEM default (`:56`, `:137`), `with_trusted_keys` (`:146-147`), `verify_set_signature` (`:428-456`, `p256::ecdsa::VerifyingKey::from_public_key_pem`, `Verifier::verify`), called from `publish` (`:725`) and `verify_inclusion` (`:790`); `rekor_public_key_material` and `rekor_signature_material` strip `p256:`/`p384:` prefixes (`:279-289`); `sign_set_with_test_key` (`:928-953`, `p256::ecdsa::SigningKey`) and `verifying_key_to_pem` (`:957-961`) are public test helpers outside the `#[cfg(test)]` module.
- `src/solana.rs:83` `verify_solana_anchor` and `src/bitcoin.rs:127, 160` (OTS) check chain records, not signatures (left out of the table).
- `src/lib.rs:25-26` `#[cfg(kani)] mod kani_public_harnesses`; `:33-34` `#[cfg(feature = "fuzz")] pub mod fuzz`.

### `crates/products/chio-mercury-core`

Counts: 98 production rows, 98 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign. 73 of the 98 production rows are `*_SCHEMA` constants and their literals (46 `chio.mercury.*.v1` ids in 23 files, listed in section 4); they are not passed to any sign or verify call and are left out of the table below. The 25 other production rows:

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/proof_package.rs:428` | `verify_integrity_only` | verify | verify_integrity_only |  |
| `src/proof_package.rs:433` | `verify_integrity_only` | verify | verify_chio_bundle |  |
| `src/proof_package.rs:466` | `verify_with_trusted_kernel_keys` | verify | verify_with_trusted_kernel_keys |  |
| `src/proof_package.rs:473` | `verify_with_trusted_kernel_keys` | verify | verify_trusted_checkpoint_requirements |  |
| `src/proof_package.rs:474` | `verify_with_trusted_kernel_keys` | verify | verify_chio_bundle |  |
| `src/proof_package.rs:479` | `verify_with_trusted_kernel_keys` | verify | verify_mercury_kernel_authority |  |
| `src/proof_package.rs:480` | `verify_with_trusted_kernel_keys` | verify | verify_signed_bundle_manifest_coverage |  |
| `src/proof_package.rs:658` | `verify_integrity_only` | verify | verify_integrity_only |  |
| `src/proof_package.rs:663` | `verify_integrity_only` | verify | verify_integrity_only |  |
| `src/proof_package.rs:686` | `verify_with_trusted_kernel_keys` | verify | verify_with_trusted_kernel_keys |  |
| `src/proof_package.rs:694` | `verify_with_trusted_kernel_keys` | verify | verify_with_trusted_kernel_keys |  |
| `src/proof_package.rs:942` | `authenticate_authoritative_receipt_order` | verify | verify |  |
| `src/proof_package.rs:1243` | `verify_mercury_kernel_authority` | verify | verify_mercury_kernel_authority |  |
| `src/proof_package.rs:1248` | `verify_mercury_kernel_authority` | key-encoding | _key.to_hex |  |
| `src/proof_package.rs:1257` | `verify_mercury_kernel_authority` | key-encoding | _key.to_hex |  |
| `src/proof_package.rs:1266` | `verify_mercury_kernel_authority` | key-encoding | _key.to_hex |  |
| `src/proof_package.rs:1277` | `verify_trusted_checkpoint_requirements` | verify | verify_trusted_checkpoint_requirements |  |
| `src/proof_package.rs:1334` | `verified_checkpoint` | verify | verify_checkpoint_signature |  |
| `src/proof_package.rs:1344` | `verify_signed_bundle_manifest_coverage` | verify | verify_signed_bundle_manifest_coverage |  |
| `src/proof_package.rs:1454` | `verify_chio_bundle` | verify | verify_chio_bundle |  |
| `src/proof_package.rs:1472` | `verify_chio_bundle` | verify | verify_integrity_embedded_key |  |
| `src/proof_package.rs:1503` | `verify_chio_bundle` | verify | verify_integrity_embedded_key |  |
| `src/proof_package.rs:1615` | `verify_chio_bundle` | verify | verify |  |
| `src/proof_package.rs:1708` | `derive_publication_materials_with_summary` | verify | verify_integrity_embedded_key,verify_integrity_embedded_key_set |  |
| `src/proof_package.rs:1715` | `derive_publication_materials_with_summary` | verify | verify_checkpoint_transparency_records |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/proof_package/tests.rs` | test | 4 | 32 | 0 | 30 | 5 | 17 | `chio.evidence_export_manifest.v1`, `chio.mercury.proof_package.v1` |
| `src/proof_package/tests/completeness.rs` | test | 0 | 7 | 0 | 2 | 0 | 1 | `chio.evidence_export_manifest.v1` |

Read by hand [R] (re-check of `skel-w6-products.md` lines 141-157, which listed these sites for this card; all rows confirmed at the cited lines):
- The crate only verifies. No `Keypair`, no `sign` call, no key generation in `src/` outside tests.
- `src/proof_package.rs:1454-1510` `verify_chio_bundle`: `verify_integrity_embedded_key()` on tool receipts (`:1472`) and child receipts (`:1503`), with the receipt's own key (`chio.receipt.v1`).
- `src/proof_package.rs:1330-1342` `verified_checkpoint`: `chio_kernel_core::evidence_verify::verify_checkpoint_signature(checkpoint, from_ref(&checkpoint.body.kernel_key))`, the checkpoint's own key (`chio.checkpoint_statement.v1`).
- `src/proof_package.rs:1243-1275` `verify_mercury_kernel_authority`: the pin. `trusted_kernel_keys: &BTreeSet<String>` membership of `receipt.kernel_key.to_hex()` and `checkpoint.body.kernel_key.to_hex()` (`:1248, 1257, 1266`).
- `verify_integrity_only` (`:424-432`, `:654-660`) checks self-signatures only; its doc says no signer is checked against a trusted kernel key. `verify_with_trusted_kernel_keys` (`:466-480`, `:686-694`) adds the pin.
- `:942`, `:1615` are Merkle `proof.verify(..)` calls, not signatures. `:1708, 1715` import `verify_integrity_embedded_key_set` and `verify_checkpoint_transparency_records` from `chio-kernel-core`.
- `src/bundle.rs:63-69` `manifest_sha256` is `sha256_hex` over canonical JSON of the unsigned `chio.mercury.bundle_manifest.v1`.

### `crates/observability/chio-otel-receipt-exporter`

Counts: 1 production rows, 23 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/sink.rs:284` | `canonical_receipt_for_span` | sign | sign |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/ingress.rs` | test (inline mod) | 0 | 0 | 0 | 8 | 0 | 0 |  |
| `src/sink.rs` | test (inline mod) | 0 | 1 | 0 | 1 | 0 | 0 |  |
| `tests/otel_retry_idempotence.rs` | test | 0 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/otlp_to_receipt.rs` | test | 0 | 1 | 0 | 11 | 0 | 0 |  |

Read by hand [R]: `src/sink.rs:26, 35` `ReceiptSinkConfig` holds `signing_keypair: Keypair`, passed in by the caller (`new(signing_keypair)`). `src/sink.rs:280-284` `canonical_receipt_for_span` sets `kernel_key` to that key's public key and signs a `ChioReceipt` (`chio.receipt.v1`) with `ChioReceipt::sign(body, &self.config.signing_keypair)`. So the exporter signs receipts as a kernel with its own key.

### `crates/security/chio-security-kernel`

Counts: 5 production rows, 46 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/tripwire.rs:48` | `verify_and_append` | verify | verify_and_append |  |
| `src/tripwire.rs:640` | `prepare_detection` | schema | "chio.security.tripwire-evidence-binding.v1" | `chio.security.tripwire-evidence-binding.v1` |
| `src/tripwire.rs:737` | `append_security_event` | sign | sign_with_backend |  |
| `src/tripwire.rs:742` | `append_security_event` | verify | verify_and_append |  |
| `src/tripwire.rs:807` | `append_tripwire_receipt` | sign | sign_and_append |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/active_defense_containment.rs` | test | 0 | 0 | 0 | 2 | 1 | 0 |  |
| `tests/adapters.rs` | test | 6 | 4 | 3 | 5 | 3 | 0 |  |
| `tests/adapters/post_output_watermark.rs` | test | 0 | 0 | 2 | 0 | 1 | 0 |  |
| `tests/capability_set_suspension.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `tests/dispatch_revalidation/support.rs` | test | 0 | 0 | 0 | 2 | 2 | 0 |  |
| `tests/egress_restriction.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `tests/session_throttle.rs` | test | 1 | 0 | 0 | 2 | 1 | 0 |  |
| `tests/session_throttle_kernel.rs` | test | 1 | 0 | 0 | 3 | 3 | 0 |  |

Read by hand [R]:
- `src/tripwire.rs:54, 67-81` `TripwireEventPublisher` holds `signer: Arc<dyn SigningBackend>` (from `chio_core`), passed in by the caller; `new` refuses a backend whose `public_key()` errors (`:75`).
- `src/tripwire.rs:737` `append_security_event`: `SignedSecurityEvent::sign_with_backend(body, publisher.signer)` (`chio.signed-security-event.v1`), then `ingress.verify_and_append` (`:742`). `SecurityEventIngress::verify_and_append` (`:48`) is a trait; the verifier lives in `chio-control-plane` (RT line 214).
- `src/tripwire.rs:807` `append_tripwire_receipt`: `receipt_evidence.sink.sign_and_append(&request)`; the signing is done by the sink implementation, not in this crate.
- `src/tripwire.rs:100-140` holds an `Option<Arc<WatermarkVerifier>>` (`watermark_only` at `:133`); RT line 215 cites `tripwire.rs:103-139` for `chio.signed-watermark-envelope.v1`. The verifier type is from `chio-decoy`.
- `src/tripwire.rs:640` `chio.security.tripwire-evidence-binding.v1` is a domain tag for the binding hash in `prepare_detection`; no signature over it was found.

### `crates/observability/chio-siem`

Counts: 7 production rows, 126 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/alerting.rs:136` | `derive_severity` | verify | verify_integrity_embedded_key |  |
| `src/alerting.rs:742` | `should_alert` | verify | verify_integrity_embedded_key |  |
| `src/event.rs:70` | `from_receipt_with_trusted_kernel_keys` | key-encoding | _key.to_hex |  |
| `src/event.rs:143` | `new` | verify | verify_integrity_embedded_key |  |
| `src/ocsf.rs:13` |  | schema | _SCHEMA_VERSION: &str = | `OCSF_SCHEMA_VERSION` |
| `src/sink_projection.rs:188` | `from_receipt` | schema | "chio.siem.sink-projection.v1" | `chio.siem.sink-projection.v1` |
| `src/sink_projection.rs:211` | `from_receipt` | key-encoding | _key.to_hex |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/alerting.rs` | test (inline mod) | 3 | 0 | 8 | 0 | 0 | 0 |  |
| `src/event.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 2 | 0 |  |
| `src/exporters/cef.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `src/exporters/datadog.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `src/exporters/sumo_logic.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `src/manager.rs` | test (inline mod) | 3 | 0 | 0 | 3 | 0 | 0 |  |
| `src/ocsf.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/alerting_dispatch.rs` | test | 2 | 0 | 11 | 0 | 0 | 0 |  |
| `tests/alerting_dispatch/authentication.rs` | test | 5 | 8 | 2 | 11 | 3 | 0 |  |
| `tests/alerting_dispatch/payload_minimization.rs` | test | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/cef_emitter.rs` | test | 1 | 0 | 1 | 0 | 0 | 0 |  |
| `tests/datadog_export.rs` | test | 2 | 0 | 0 | 2 | 1 | 0 |  |
| `tests/elastic_export.rs` | test | 3 | 0 | 0 | 3 | 0 | 0 |  |
| `tests/manager_integration.rs` | test | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/ocsf_mapping.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `tests/sink_payload_privacy.rs` | test | 8 | 2 | 10 | 0 | 6 | 0 |  |
| `tests/splunk_export.rs` | test | 3 | 0 | 0 | 3 | 0 | 0 |  |
| `tests/sumo_logic_export.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `tests/webhook_export.rs` | test | 2 | 0 | 0 | 2 | 0 | 0 |  |

Read by hand [R]: the crate only verifies receipts. `src/event.rs:138-146` `SourceVerification::new` checks `verify_integrity_embedded_key()`, the receipt id and the parameter hash, and sets `signer_trusted` if the kernel key equals a `trusted_pin`. `src/event.rs:61-72` `from_receipt_with_trusted_kernel_keys` takes `Option<&BTreeSet<String>>` of hex kernel keys (`receipt.kernel_key.to_hex()`). `src/alerting.rs:136, 742` re-check the embedded signature before alerting. `src/sink_projection.rs:188, 211` writes the kernel key hex into an unsigned projection tagged `chio.siem.sink-projection.v1`. `src/ocsf.rs:13` `OCSF_SCHEMA_VERSION` is the OCSF version, not a Chio id. Test file `tests/alerting_dispatch/authentication.rs` holds the P-256 pins that cards a1a (line 268) and a1b (line 62) delete.

### `crates/tooling/chio-trace-validate`

Counts: 11 production rows, 31 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/capture.rs:361` | `finish` | sign | sign | `TRACE_OBSERVATION_SCHEMA` |
| `src/decode.rs:86` | `decode_observations` | verify | verify |  |
| `src/main.rs:61` | `run` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/map/revocation.rs:150` | `project_revocation_trace` | key-encoding | _key.to_hex |  |
| `src/map/revocation.rs:151` | `project_revocation_trace` | key-encoding | _key.to_hex |  |
| `src/map/revocation.rs:185` | `project_revocation_trace` | verify | verify_integrity_embedded_key |  |
| `src/observation.rs:8` |  | schema | _SCHEMA: &str =,"chio.trace-observation.v1" | `chio.trace-observation.v1` |
| `src/observation.rs:208` | `sign` | sign | sign_wrapped | `chio.trace-observation.v1` |
| `src/observation.rs:227` | `verify` | key-encoding | _key.to_hex |  |
| `src/observation.rs:230` | `verify` | verify | verify_wrapped | `chio.trace-observation.v1` |
| `src/report.rs:6` |  | schema | _SCHEMA: &str =,"chio.trace-validation.v1" | `chio.trace-validation.v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/capture.rs` | test | 0 | 0 | 9 | 0 | 0 | 0 |  |
| `tests/checked_fixtures.rs` | test | 0 | 0 | 0 | 0 | 1 | 0 |  |
| `tests/observation_decode.rs` | test | 8 | 0 | 7 | 0 | 0 | 0 | `chio.trace-observation.v1` |
| `tests/support/mod.rs` | test | 5 | 0 | 4 | 0 | 0 | 0 | `chio.trace-observation.v1` |

Read by hand [R]: `src/capture.rs:92, 101, 110` the capture holds an `observer: Keypair` from its caller; `:361` signs each `ObservationBody` with `SignedObservation::sign` (`src/observation.rs:206-208`, `sign_wrapped`, `chio.trace-observation.v1`). `src/observation.rs:218-232` `verify` checks the signer hex against `trusted_observer_keys` and calls `verify_wrapped`. `src/main.rs:58-62` parses `--trusted-keys` hex with `PublicKey::from_hex`; `src/decode.rs:86` verifies every line. RT line 219: only `chio-conformance` signs (`native_suite.rs:889`, checked-in key). `src/report.rs:6` `chio.trace-validation.v1` is an unsigned report. `src/map/revocation.rs:150-185` reads revocation records and checks `verify_integrity_embedded_key`.

### `formal/diff-tests` (package `chio-formal-diff-tests`)

Counts: 5 production rows, 13 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/counterexample.rs:166` | `replay_receipt_before_allow` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/counterexample.rs:185` | `replay_receipt_before_allow` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/counterexample.rs:211` | `replay_receipt_before_allow` | key-encoding | public_key().to_hex |  |
| `src/counterexample.rs:239` | `replay_receipt_before_allow` | verify | verify_integrity_embedded_key |  |
| `src/counterexample.rs:259` | `replay_receipt_before_allow` | verify | verify_integrity_embedded_key |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/anchored_root.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/anchored_root_tamper.rs` | test | 0 | 4 | 0 | 0 | 0 | 0 |  |
| `tests/receipt_encoding_diff.rs` | test | 1 | 3 | 4 | 0 | 0 | 0 |  |

Already itemized line by line in `skel-w7-formal.md` lines 31-41 (including `src/counterexample.rs:11, 166, 185-186, 237-242, 257-262`); not repeated. Read by hand [R]: `src/counterexample.rs:165-186` builds a `ChioKernel` with `Keypair::generate()` and a fresh subject key for a replay witness; `:236-262` verify the response and persisted receipts with their embedded keys. Back edge: `xtask` (`w3x`) needs this crate in tests (map line 270).

### `examples/otel-genai`

Counts: 0 production rows, 2 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

Production (non-test) sites: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/bidirectional_lookup.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/support/mod.rs` | test | 0 | 0 | 0 | 1 | 0 | 0 |  |

Itemized in `skel-w7-examples.md` lines 104-109 (`tests/support/mod.rs:115` `Keypair::generate()`, `tests/bidirectional_lookup.rs:34` receipt verify); not repeated. No production site.

### `integrations/mcp-adapter` (package `chio-mcp-adapter-integration`)

Counts: 0 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

No crypto sites (patterns: the method note's sign, verify, key-load, key-gen, key-encoding, hash-for-id, schema and Sigstore patterns; also `jwt`, `key`, `Ed25519` case-insensitive in `src/`). Read by hand [R]: one algorithm name only. `src/prm.rs:21, 43` OAuth protected-resource metadata advertises `resource_signing_alg_values_supported: vec!["Ed25519"]`. The package has 15 files (`src/lib.rs`, `oauth.rs`, `prm.rs`, `transport.rs`, a registry `server.json` and fixtures). No skeleton or card found that names it.

### `examples/chio-3vendor` (package `chio-three-vendor-example`)

Counts: 29 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign. All 29 rows are in `src/commands.rs` (the fixture generator).

Itemized line by line in `skel-w7-examples.md` lines 45-62 (seeds, `sign_deposit`, `sign_wrapped` for the cost verifier root and cost statement, `sign_relay_directory`, `verify_package`, `verify_pheromone_gossip_frame`, `fixtures/runtime-spine/verifier.seed`, 122 signed fixture JSON files); the script's 29 rows match those lines (`src/commands.rs:26, 174-175, 249-253, 371-374, 403-407, 497, 584, 618, 671, 790-793, 832, 857-928, 965-1076`) and are not repeated.

### `examples/hello-mcp`

Counts: 5 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:95` | `demo_manifest` | key-gen | Keypair,generate,Keypair::generate | `TOOL_MANIFEST_SCHEMA` |
| `src/lib.rs:130` | `demo_manifest` | key-encoding | public_key().to_hex |  |
| `src/lib.rs:135` | `build_demo_state` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/lib.rs:139` | `build_demo_state` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/lib.rs:165` | `build_demo_state` | key-encoding | public_key().to_hex |  |

Itemized in `skel-w7-examples.md` lines 88-94: manifest, kernel and agent keys from `Keypair::generate()`; no `sign_manifest` call.

### `tests/e2e` (package `chio-e2e`)

Counts: 0 production rows, 48 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

Production (non-test) sites: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/full_flow.rs` | test | 4 | 15 | 0 | 18 | 6 | 0 |  |
| `tests/guard_platform_e2e.rs` | test | 1 | 1 | 0 | 3 | 0 | 0 |  |

Itemized in `skel-w7-tests.md` section 2.3 (lines 61-68): `Keypair::generate()` keys, capability issue, receipt verify in `tests/full_flow.rs` and `tests/guard_platform_e2e.rs`. No `src/` crypto. `skel-w7-tests.md` line 219: no deleted id in `tests/e2e`.

### `examples/cross-provider-policy`

Counts: 0 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

No crypto sites (patterns: the method note's patterns, plus `sign`, `verify`, `keypair` case-insensitive in `src/`). The example is a dry-run policy demo (`src/lib.rs`, `src/main.rs`, `policy.yaml`); `skel-w7-examples.md` line 41 also lists it as having no crypto site. Map hit count 0.

### `examples/hello-a2a`

Counts: 6 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:22` | `manifest_signer` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/lib.rs:90` | `kernel_config` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/lib.rs:139` | `demo_manifest` | key-encoding | public_key().to_hex |  |
| `src/lib.rs:145` | `demo_registry` | sign | sign_manifest |  |
| `src/lib.rs:155` | `build_demo_state` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/lib.rs:180` | `build_demo_state` | key-encoding | public_key().to_hex |  |

Itemized in `skel-w7-examples.md` lines 76-86 (hello-a2a and hello-acp have the same shape: manifest signer `Keypair::from_seed(&[75; 32])`, kernel `Keypair::generate()`, `chio_manifest::sign_manifest`, `register_public_only`, agent key hex).

### `examples/hello-acp`

Counts: 6 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:22` | `manifest_signer` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/lib.rs:85` | `kernel_config` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/lib.rs:135` | `demo_manifest` | key-encoding | public_key().to_hex |  |
| `src/lib.rs:141` | `demo_registry` | sign | sign_manifest |  |
| `src/lib.rs:151` | `build_demo_state` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/lib.rs:176` | `build_demo_state` | key-encoding | public_key().to_hex |  |

Itemized in `skel-w7-examples.md` lines 76-86 (hello-a2a and hello-acp have the same shape: manifest signer `Keypair::from_seed(&[75; 32])`, kernel `Keypair::generate()`, `chio_manifest::sign_manifest`, `register_public_only`, agent key hex).

### `examples/hello-tool`

Counts: 3 production rows, 3 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:100` | `run` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/lib.rs:101` | `run` | key-encoding | public_key().to_hex |  |
| `src/lib.rs:135` | `run` | sign | sign_manifest |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/lib.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 1 | 0 |  |

Itemized in `skel-w7-examples.md` lines 96-102 (`Keypair::generate()` into `NativeChioServiceBuilder`, `chio_manifest::sign_manifest`, `chio.manifest.v1`).

## 3. `cutover-wave-items.md` entries naming these crates

### `crates/economy/chio-anchor`

- Line 63, "**(e) The deletion**": "(last, after (a) to (d) and after `crates/economy/chio-anchor/src/witness/rekor.rs` goes in wave 4)".
- Line 64, "**Binding certificates are pinned, never trusted on their own signature**" (steward ruling: "owners are ... the wave 4 card for `chio-anchor`"). Line 67, "**Wave 4, `chio-anchor`**": `verify_proof_bundle` (`src/bundle.rs:70`), `verify_proof_bundle_with_discovery` (`src/discovery.rs:210`), `build_anchor_discovery_artifact` and `validate_binding_covers_targets` (`src/discovery.rs:133, 275`), `verify_inclusion_onchain` (`src/evm/verification.rs:17`; its registry call goes with c7), `build_anchor_inclusion_proof` (`src/lib.rs:193-221`, builder self-check, takes the builder's own key id). Line 68: "Required tests, in each crate: a self-consistent artifact made with an attacker's key is refused by every function above; an empty trusted set refuses; the refusal comes before signature verification."
- Line 242 (tests for the security-properties page): "[Binding certificates are pinned; one set per crate: `chio-web3`, `chio-settle`, `chio-anchor`] `binding_signed_by_an_unpinned_key_is_refused`; `empty_trusted_operator_key_set_is_refused`; `operator_key_id_mismatch_is_refused_before_any_signature_is_verified` (the last with a counting verifier that records no call) (property row 38)."
- Line 149-151, "**Body freeze question: the anchor discovery artifact is unsigned.**" `AnchorDiscoveryArtifact` (`discovery.rs:123-131`) has no signature member and `verify_proof_bundle_with_discovery` (`:210-272`) never verifies the binding inside it; "Either way the wave 4 card for `chio-anchor` carries a test that a discovery artifact not signed by the pinned operator cannot change the result."
- Line 8, "**Kani rebuild.**": names the wave 2 card and the `chio-attest-verify` card only; `chio-anchor`'s 5 harnesses (w0 line 197) are not named.
- Line 198 (hedged signing rule): applies to every wave. Not checked against this crate.

From other cards, text that goes into this card:
- `c7-registries-directory-anchor.md` section 3.6 (lines 91-104), "Wave 4 paragraph: `chio-anchor`'s EVM module": `src/evm/hashing.rs` returns the operator `KeyId` bytes and deletes the Ed25519 guard at `:8-16`; `src/evm/preparation.rs` builds `IChioAnchorRegistry::anchorCall` and deletes `prepare_delegate_registration` (`:79-110`); `src/evm/publication.rs` reads `anchoredAt(id)`; `src/evm/verification.rs` drops the on-chain `verifyInclusionDetailedForKeyHash` call; `src/evm/types.rs` loses the operator account; `src/evm.rs` delegate tests deleted; `src/discovery.rs:275-298` compares the binding's `KeyId` with the configured operator `KeyId`. "From the merge of c7 into the cutover until that wave, `chio-anchor`'s EVM module is red."
- `a8s-operator-files-off-sigstore.md` line 23 and line 178: "`chio-anchor` | `witness/rekor.rs` goes" (wave 4; master plan 5.6).
- `a8u-anchor-proof-bundle-signer-pin.md`: on `main` the bundle path takes `trusted_kernel_keys: &[PublicKey]`; `cutover-wave-items.md` line 64 says "its slice becomes `KeyId` values in wave 4".
- `a1b-delete-alt-key-types.md` lines 50-51: the `src/evm.rs` test at 454-469 and the `p256:`/`p384:` prefix lines in `witness/rekor.rs` (273-277, 281-282, 288-289).

### The other fifteen entries

Searched by crate name, short name and folder (`xref.py` over `cutover-wave-items.md`):
- `examples/chio-3vendor`: line 13 (item "**Workflow receipt carries no kernel signature**", line 9): "**Wave 8**: regenerate ... `examples/chio-3vendor/fixtures/*.json` and the BBS fixtures over a workflow receipt." Line 269 (Examples): "24 of 44 have crypto sites. `chio-3vendor`'s five pheromone ids are deleted with pheromone."
- `tests/e2e`: line 110 names `tests/runtime_devnet.rs` and `tests/web3_e2e_qualification.rs` (the c6 devnet item); those files are not in `tests/e2e` (`git ls-tree` lists 4 files: `Cargo.toml`, `src/lib.rs`, `tests/full_flow.rs`, `tests/guard_platform_e2e.rs`), so the match is on the word "e2e" only.
- No entry names `chio-mercury-core`, `chio-otel-receipt-exporter`, `chio-security-kernel`, `chio-siem`, `chio-trace-validate`, `formal/diff-tests`, `otel-genai`, `integrations/mcp-adapter`, `hello-mcp`, `cross-provider-policy`, `hello-a2a`, `hello-acp` or `hello-tool`.
- Line 266 (Formal: delete `ASSUME-ED25519`, Lean constant) names formal assets, not `formal/diff-tests`.

## 4. Role-table ids

### `crates/economy/chio-anchor`

| id | role | sign site | verify site | source |
|---|---|---|---|---|
| `chio.checkpoint_statement.v1` | `Checkpoint` | none (from the kernel checkpoint, `src/lib.rs:200`) | inside `verify_anchor_inclusion_proof` (`chio-web3`), called at `src/bundle.rs:107`, `src/lib.rs:219`, `src/evm/verification.rs:23` | w1b line 141; registry dump `checkpoint` |
| `chio.key-binding-certificate.v1` | `Subject` | none | same calls as above; hashed for the chain at `src/evm/hashing.rs:7-24` | w1b section 11 line 339; registry dump `subject` |
| `chio.receipt.v1` | `Receipt` | none | `src/functions.rs:193` | w1b line 136 |

- delete: `chio.anchor_batch.v1` (`src/batch.rs:72` sign, `:81` verify, `:105` builder). RT line 38, DELETE (D1); spec 9.34 line 1292.
- delete: `chio.anchor-inclusion-proof.v1` (`src/lib.rs:207-215`, built at `:208`; unsigned container). RT line 39, DELETE (unsigned); spec line 1292.
- delete: `chio.anchor-proof-bundle.v1` (`src/bundle.rs:12` constant, `:73` schema check; `src/lib.rs:438`). RT line 40, DELETE (unsigned in production); spec line 1293.
- Rekor signed entry timestamp (`src/witness/rekor.rs:428-456`): a third-party P-256 signature, no Chio id; the file is deleted in wave 4 (`cutover-wave-items.md` line 63; a8s line 178).

Other schema strings in this crate, not in `role-table-registry-dump.txt`: `chio.anchor-automation-job.v1` (`src/automation.rs:8`), `chio.anchor-discovery.v1` (`src/discovery.rs:13`), `chio.anchor-runtime-report.v1` (`src/ops.rs:8`), `chio.anchor.ots-submission.v1` (`src/bitcoin.rs:86`), `chio.anchor.ots-proof-inspection.v1` (`src/bitcoin.rs:114`), `chio.anchor.solana-memo-publication.v1` (`src/solana.rs:68`); test code also uses `chio.anchor-proof-bundle.v2` and `chio.anchor-inclusion-proof.v2`.

### The other fifteen entries

| id | role | sign site | verify site | source |
|---|---|---|---|---|
| `chio.receipt.v1` | `Receipt` | `chio-otel-receipt-exporter/src/sink.rs:284` (exporter's own `signing_keypair` as `kernel_key`) | `chio-mercury-core/src/proof_package.rs:1472, 1503`; `chio-siem/src/event.rs:143`, `src/alerting.rs:136, 742`; `formal/diff-tests/src/counterexample.rs:239, 259`; tests in `tests/e2e`, `examples/otel-genai` | w1b line 136 |
| `chio.checkpoint_statement.v1` | `Checkpoint` | none | `chio-mercury-core/src/proof_package.rs:1334` (checkpoint's own key, then the pin at `:1243-1275`) | w1b line 141 |
| `chio.manifest.v1` | `Manifest` | `hello-a2a/src/lib.rs:145`, `hello-acp/src/lib.rs:141`, `hello-tool/src/lib.rs:135` (example keys) | `register_public_only` in hello-a2a/acp | w1b line 151; `skel-w7-examples.md` line 239 |
| capability token | `Capability` | `formal/diff-tests/src/counterexample.rs:186` (`kernel.issue_capability`); tests in `tests/e2e` | kernel | w1b line 138 |

- delete: `chio.signed-security-event.v1` (`chio-security-kernel/src/tripwire.rs:737` signer, `append_security_event`). RT line 214, DELETE (D2; no SecurityEventProducer role); ruling RT line 292. The verifier is in `chio-control-plane` (`event_consumer/verification.rs:222-246`), outside this card.
- delete: `chio.signed-watermark-envelope.v1` (RT line 215, DELETE (D1), cites `chio-security-kernel/src/tripwire.rs:103-139`, the `WatermarkVerifier` holder; signer and verifier types are in `chio-decoy/src/watermark.rs:339, 609`).
- delete: `chio.trace-observation.v1` (`chio-trace-validate/src/observation.rs:8` constant, `:206-208` sign, `:218-232` verify; `src/capture.rs:361` signer call; `src/decode.rs:86` verify call). RT line 219, DELETE (D3 TraceObserver ruling, D2); RT names the remaining branches as `observation.rs:218-232` and `chio trust trace-verify` (`chio-cli/src/cli/trust/trace_verify.rs:18`, `w6-cli`).
- delete (fixtures only): `examples/chio-3vendor/fixtures/` carries 7 deleted or open ids: `chio.attest.selective-disclosure-proof.v1` (RT line 41, DELETE, BBS; `fixtures/selective-disclosure-proof.json:2`, `buyer-auditor-proof-package.json:507`), `chio.pheromone-deposit.v1` (RT 144, OPEN rec Subject), `chio.pheromone-observation-cost-statement.v1` (RT 145, OPEN), `chio.pheromone-observation-cost-verifier-root.v1` (RT 146, OPEN), `chio.pheromone-transit-policy.v1` (RT 147, OPEN), `chio.pheromone.peer-directory-bundle.v1` (RT 148, OPEN). All six are in the section 9.34 list used for `deleted-id-doc-references.md`. `chio.pheromone.relay-alert-assurance-export-manifest.v1` (RT line 150, TransportAuth, follow-up applied) is also in that list. Signer code: `src/commands.rs:174-175, 403, 584, 790, 832, 911, 995-1076` (`skel-w7-examples.md` lines 45-62).
- Unsigned or unregistered ids in these entries, not in RT and not in w1b: 46 `chio.mercury.*.v1` constants in 23 files of `chio-mercury-core` (for example `src/proof_package.rs:31-33`, `src/bundle.rs:7`, `src/assurance_suite.rs:7-13`; none passed to sign or verify); `chio.security.tripwire-evidence-binding.v1` (`chio-security-kernel/src/tripwire.rs:640`); `chio.siem.sink-projection.v1` (`chio-siem/src/sink_projection.rs:188`); `chio.trace-validation.v1` (`chio-trace-validate/src/report.rs:6`); `chio.pheromone.negative-fixture-corpus.v1` (`chio-3vendor/src/commands.rs:671`).
- `chio-otel-receipt-exporter`, `integrations/mcp-adapter`, `cross-provider-policy`, `hello-mcp`, `tests/e2e`: no id literal in the folder.

## 5. Doc references

### `crates/economy/chio-anchor`

- `deleted-id-doc-references.md:37`: `docs/security/public-witness-semantics.md:6:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:224`: `spec/CHIO-PQ-1.md:1314:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:320`: `spec/PROTOCOL.md:3407:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:321`: `spec/PROTOCOL.md:3410:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:370`: `spec/registries/claim-registry.v1.json:80:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:371`: `spec/registries/theorem-inventory.v1.json:122:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:467`: `spec/schemas/chio-wire/v1/README.md:77:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:562`: `spec/schemas/chio-wire/v1/anchor/anchor-batch-body.schema.json:4:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:563`: `spec/schemas/chio-wire/v1/anchor/anchor-batch-body.schema.json:71:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:564`: `spec/schemas/chio-wire/v1/anchor/batch.schema.json:35:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:757`: `spec/schemas/registry.json:2347:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:856`: `spec/schemas/signed-artifact-examples/chio.anchor_batch.v1/captured-1.json:31:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:857`: `spec/schemas/signed-artifact-examples/chio.anchor_batch.v1/captured-2.json:31:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:1061`: `spec/schemas/signed-artifact-schemas.json:79:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:1062`: `spec/schemas/signed-artifact-schemas.json:83:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:1197`: `spec/wire-schemas.lock:283:chio.anchor_batch.v1`
- `deleted-id-doc-references.md:26`: `docs/architecture/transparency/README.md:214:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:55`: `docs/security/toolchain/wire-schema-duplicates.md:292:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:95`: `docs/standards/CHIO_ANCHOR_INCLUSION_PROOF_EXAMPLE.json:2:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:97`: `docs/standards/CHIO_ANCHOR_PROFILE.md:45:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:99`: `docs/standards/CHIO_ANCHOR_PROOF_BUNDLE_EXAMPLE.json:4:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:141`: `docs/standards/CHIO_WEB3_PROFILE.md:74:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:148`: `docs/standards/CHIO_WEB3_SETTLEMENT_RECEIPT_EXAMPLE.json:145:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:225`: `spec/CHIO-PQ-1.md:1314:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:335`: `spec/PROTOCOL.md:5190:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:453`: `spec/schemas/chio-web3/v1/anchor-inclusion-proof.schema.json:15:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:701`: `spec/schemas/registry.json:14:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:1014`: `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-1.json:445:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:1020`: `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-2.json:434:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:1026`: `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-3.json:499:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:1032`: `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-4.json:402:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:1038`: `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-5.json:453:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:1044`: `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-6.json:412:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:1053`: `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-8.json:461:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:1195`: `spec/wire-schemas.lock:258:chio.anchor-inclusion-proof.v1`
- `deleted-id-doc-references.md:47`: `docs/security/toolchain/wire-schema-duplicates.md:121:chio.anchor-proof-bundle.v1`
- `deleted-id-doc-references.md:98`: `docs/standards/CHIO_ANCHOR_PROOF_BUNDLE_EXAMPLE.json:2:chio.anchor-proof-bundle.v1`
- `deleted-id-doc-references.md:226`: `spec/CHIO-PQ-1.md:1315:chio.anchor-proof-bundle.v1`
- `deleted-id-doc-references.md:454`: `spec/schemas/chio-web3/v1/anchor-proof-bundle.schema.json:9:chio.anchor-proof-bundle.v1`
- `deleted-id-doc-references.md:702`: `spec/schemas/registry.json:20:chio.anchor-proof-bundle.v1`
- `deleted-id-doc-references.md:1196`: `spec/wire-schemas.lock:263:chio.anchor-proof-bundle.v1`

Not listed: the 17 lines for `chio.economy.anchor-view.v1`. That id is signed in `crates/core/chio-core-types/src/economic_continuity/anchor.rs` and verified through `chio-settle` (RT line 76), not in `chio-anchor`.

### `crates/tooling/chio-trace-validate` (`chio.trace-observation.v1`)

- `deleted-id-doc-references.md:154`: `spec/CHIO-PQ-1.md:1241:chio.trace-observation.v1`
- `deleted-id-doc-references.md:547`: `spec/schemas/chio-wire/v1/README.md:391:chio.trace-observation.v1`
- `deleted-id-doc-references.md:629`: `spec/schemas/chio-wire/v1/provenance/trace-observation.schema.json:253:chio.trace-observation.v1`
- `deleted-id-doc-references.md:836`: `spec/schemas/registry.json:4383:chio.trace-observation.v1`
- `deleted-id-doc-references.md:997`: `spec/schemas/signed-artifact-examples/chio.trace-observation.v1/captured-1.json:61:chio.trace-observation.v1`
- `deleted-id-doc-references.md:998`: `spec/schemas/signed-artifact-examples/chio.trace-observation.v1/captured-2.json:61:chio.trace-observation.v1`
- `deleted-id-doc-references.md:999`: `spec/schemas/signed-artifact-examples/chio.trace-observation.v1/captured-3.json:10:chio.trace-observation.v1`
- `deleted-id-doc-references.md:1000`: `spec/schemas/signed-artifact-examples/chio.trace-observation.v1/captured-4.json:52:chio.trace-observation.v1`
- `deleted-id-doc-references.md:1166`: `spec/schemas/signed-artifact-schemas.json:3829:chio.trace-observation.v1`
- `deleted-id-doc-references.md:1313`: `spec/wire-schemas.lock:5783:chio.trace-observation.v1`

### `crates/security/chio-security-kernel` (`chio.signed-security-event.v1`, `chio.signed-watermark-envelope.v1`)

- `deleted-id-doc-references.md:152`: `spec/CHIO-PQ-1.md:1239:chio.signed-security-event.v1`
- `deleted-id-doc-references.md:746`: `spec/schemas/registry.json:1810:chio.signed-security-event.v1`
- `deleted-id-doc-references.md:1182`: `spec/schemas/signed-artifact-schemas.json:4014:chio.signed-security-event.v1`
- `deleted-id-doc-references.md:1309`: `spec/wire-schemas.lock:5618:chio.signed-security-event.v1`
- `deleted-id-doc-references.md:153`: `spec/CHIO-PQ-1.md:1239:chio.signed-watermark-envelope.v1`
- `deleted-id-doc-references.md:544`: `spec/schemas/chio-wire/v1/README.md:376:chio.signed-watermark-envelope.v1`
- `deleted-id-doc-references.md:833`: `spec/schemas/registry.json:4286:chio.signed-watermark-envelope.v1`
- `deleted-id-doc-references.md:1163`: `spec/schemas/signed-artifact-schemas.json:3717:chio.signed-watermark-envelope.v1`
- `deleted-id-doc-references.md:1310`: `spec/wire-schemas.lock:5623:chio.signed-watermark-envelope.v1`

These two ids are signed or held here, but the signer type of the watermark envelope and both verifiers are in `chio-decoy` and `chio-control-plane`; which card deletes these doc lines is not settled here (section 6).

### `examples/chio-3vendor`

84 lines of `deleted-id-doc-references.md` name the 7 ids its fixtures carry (section 4). They belong to the pheromone and BBS features, whose code is in `chio-pheromone`, `chio-pheromone-relay` and `chio-selective-disclosure`, not in this example; `skel-w7-examples.md` section 5 (lines 259-264) already lists the feature groups. Not repeated here.

### Other entries

No deleted id has code in `chio-mercury-core`, `chio-otel-receipt-exporter`, `chio-siem`, `formal/diff-tests`, `otel-genai`, `integrations/mcp-adapter`, `hello-mcp`, `tests/e2e`, `cross-provider-policy`, `hello-a2a`, `hello-acp` or `hello-tool`, so no line belongs to them.

## 6. Facts the skeleton could not settle

### `crates/economy/chio-anchor`

- At `2949907fc5` `verify_proof_bundle` takes no trusted set (`bundle.rs:70-72`), so card a8u is not merged at this ref; `cutover-wave-items.md` line 64 says a8u "pins the bundle path on `main`". Which commit carries it was not checked.
- RT deletes `chio.anchor-proof-bundle.v1` and `chio.anchor-inclusion-proof.v1` as registry rows, while `cutover-wave-items.md` line 67 keeps `verify_proof_bundle` and `build_anchor_inclusion_proof` as functions that take a pinned `KeyId`. Whether the types survive under another id or unregistered is not stated in either file.
- The anchor discovery artifact question (`cutover-wave-items.md` line 151) is open at the body freeze: signed artifact (role `Subject` or `OperatorConfig`) or the discovery-aware verifier deleted.
- `src/witness/rekor.rs` goes in wave 4, but `src/witness.rs`, `src/batch.rs` (verify with witness policy) and the `AnchorBatch` type depend on it; whether the witness module goes whole with `chio.anchor_batch.v1` was not read.
- The Solana memo lane (`src/solana.rs`) is left alone by a8d "until the orchestrator rules"; no ruling was found in the inputs read.
- Who rebuilds `chio-anchor`'s 5 Kani harnesses (`cutover-wave-items.md` line 8 names other cards).
- `src/evm/verification.rs:17` `verify_inclusion_onchain`: c7 marks the on-chain call lines as [U].
- `sign_set_with_test_key` and `verifying_key_to_pem` (`witness/rekor.rs:928-961`) are public, not `#[cfg(test)]`; they go with the file.

### The other fifteen entries

- `chio-otel-receipt-exporter` signs `chio.receipt.v1` with its own `signing_keypair` as the `kernel_key` (`src/sink.rs:280-284`). Whether that key is a `Receipt` role key, and who provisions it, is not stated in RT or w1b.
- `chio-siem` and `chio-mercury-core` pin kernel keys as hex strings (`BTreeSet<String>` of `PublicKey::to_hex()`; `chio-siem/src/event.rs:70`, `chio-mercury-core/src/proof_package.rs:1248-1266`). These callers of `to_hex` are not in `cutover-wave-items.md` lines 169-176.
- `chio-mercury-core` `verify_integrity_only` (`proof_package.rs:424-432, 654-660`) checks no trusted signer. Whether it survives the cutover is not stated.
- Which card deletes `chio.signed-security-event.v1` code: the signer is in `chio-security-kernel` (`w4-sweep`), the verifier and the test-only builders in `chio-control-plane` (`w5-control-plane`). Same split for `chio.signed-watermark-envelope.v1` (`chio-decoy`, owner not read here). RT gives the branches but no card.
- If `chio.signed-security-event.v1` is deleted, what `TripwireEventPublisher` (`tripwire.rs:54-81`) and `SecurityEventIngress` become was not read.
- `chio.trace-observation.v1`: the signer call that RT names is in `chio-conformance` (`native_suite.rs:889`, `w5-tooling`) and the CLI verifier in `chio-cli` (`w6-cli`); this card holds the type. Whether `chio-trace-validate` keeps any function after the deletion was not read.
- `integrations/mcp-adapter/src/prm.rs:43` advertises `"Ed25519"` in `resource_signing_alg_values_supported`. Whether the integration signs anything with it was not found (no sign site in `src/`); the value after the cutover is not stated in any input read.
- `chio-3vendor` fixtures are regenerated at wave 8 (`cutover-wave-items.md` line 13) while its pheromone ids are deleted or OPEN (RT 144-148); which wave changes `src/commands.rs` is not stated.
- `tests/e2e` and `chio-security-kernel` tests: the latter need `chio-store-sqlite` (`w5-store-sqlite`; map back edge, line 264).
- `CHIO-PQ-1.md` section 9.34 (lines 1225-1231) lists the pheromone ids among deleted ids, with `chio pheromone` `receive` and `query`, while RT rows 144-148 mark four of them OPEN and row 150 marks `chio.pheromone.relay-alert-assurance-export-manifest.v1` TransportAuth. Which one governs the `chio-3vendor` fixtures was not settled here.
- The map counts 2 hits for `chio-3vendor` and 1 for `otel-genai`; the script finds 29 production rows and 2 test rows. The map's counting rule was not checked.
