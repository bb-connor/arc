# skel-w4-sweep (part): `chio-anchor` (owner card `w4-sweep`)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: only `chio-anchor`, the one `w4-sweep` crate in this brief. `crate-migration-order.md` gives `w4-sweep` sixteen crates (rule 5: families under 60 hits); the others (`chio-mercury-core`, `chio-otel-receipt-exporter`, `chio-security-kernel`, `chio-siem`, `chio-trace-validate`, `chio-formal-diff-tests`, `otel-genai`, `chio-mcp-adapter-integration`, `chio-three-vendor-example`, `hello-mcp`, `chio-e2e`, `cross-provider-policy`, `hello-a2a`, `hello-acp`, `hello-tool`) are not read here. Read with `git show` and `git grep` on `origin/main` in this one crate folder. Nothing was built or run.

## 1. Crates

| crate path | purpose (`Cargo.toml` description) | owning card | other cards that touch it |
|---|---|---|---|
| `crates/economy/chio-anchor` | "Anchoring runtime and proof normalization for Chio checkpoints" | `w4-sweep` (map line 164) | Phase A: a8u (pin the proof bundle to trusted kernel keys), a8s (`witness/rekor.rs` goes in wave 4), a1b (`src/evm.rs` test 454-469; `witness/rekor.rs` 273-289), a8x (notes `rekor.rs:731, 802`), a8d (Solana memo lane left alone), a5, a7e, a8e. Cutover cards: c7 section 3.6 (the EVM lane paragraph that goes into this card), c3, c4, c6 (list it as red until its wave). w0: 5 Kani harnesses |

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

## 3. `cutover-wave-items.md` entries naming this crate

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

## 4. Role-table ids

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

## 5. Doc references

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

## 6. Facts the skeleton could not settle

- At `2949907fc5` `verify_proof_bundle` takes no trusted set (`bundle.rs:70-72`), so card a8u is not merged at this ref; `cutover-wave-items.md` line 64 says a8u "pins the bundle path on `main`". Which commit carries it was not checked.
- RT deletes `chio.anchor-proof-bundle.v1` and `chio.anchor-inclusion-proof.v1` as registry rows, while `cutover-wave-items.md` line 67 keeps `verify_proof_bundle` and `build_anchor_inclusion_proof` as functions that take a pinned `KeyId`. Whether the types survive under another id or unregistered is not stated in either file.
- The anchor discovery artifact question (`cutover-wave-items.md` line 151) is open at the body freeze: signed artifact (role `Subject` or `OperatorConfig`) or the discovery-aware verifier deleted.
- `src/witness/rekor.rs` goes in wave 4, but `src/witness.rs`, `src/batch.rs` (verify with witness policy) and the `AnchorBatch` type depend on it; whether the witness module goes whole with `chio.anchor_batch.v1` was not read.
- The Solana memo lane (`src/solana.rs`) is left alone by a8d "until the orchestrator rules"; no ruling was found in the inputs read.
- Who rebuilds `chio-anchor`'s 5 Kani harnesses (`cutover-wave-items.md` line 8 names other cards).
- `src/evm/verification.rs:17` `verify_inclusion_onchain`: c7 marks the on-chain call lines as [U].
- `sign_set_with_test_key` and `verifying_key_to_pem` (`witness/rekor.rs:928-961`) are public, not `#[cfg(test)]`; they go with the file.
