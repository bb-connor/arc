# skel-w7-formal: formal/, .kani and .loom

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Read with `git show` and `git grep` on `origin/main`, one named subfolder at a time (`formal/<sub>/`, `.kani/`, `.loom/`) and one crate `src/` file at a time for the Kani harness sources. Nothing was built or run.

## 1. Crates and folders

| Path | Purpose | Owning card |
|---|---|---|
| `formal/diff-tests` (package `chio-formal-diff-tests`, root workspace member, `Cargo.toml:213`) | "Differential testing: random inputs compared against reference spec and production implementation" (its `Cargo.toml`). Depends on `chio-core-types` (as `chio-core`), `chio-kernel-core`, `chio-anchor`, `chio-kernel`, `chio-runtime-core`. | none |
| `formal/lean4` (127 files; `Chio/` is Chio's own Lean, `vendor/aeneas/` is vendored) | Lean 4 models and proofs; `FormalAeneas/` is extracted from `chio-kernel-core/src/formal_aeneas.rs`. | `w2c` names `Core/Receipt.lean` (its line 147) |
| `formal/aeneas` (4 files) | Aeneas pilot (`pilot.toml`, `production.toml`, `verified_core.rs`). | `a8x` leaves `verified_core.rs` alone (its line 115) |
| `formal/tla` (43 files, with `trace/`) | TLA+ specs; `trace/` holds the native-conformance trace checker inputs and fixtures. | none |
| `formal/apalache` (71 files) | Apalache specs, negative tests, contractor sign-off. | none |
| `formal/rust-verification` (9 files) | Kani, Creusot and crypto-proof-scope registries; `creusot-core/` crate. | partial: `a1b` (cancelled; inventory moved to `w1a`), `w2c` |
| `formal/mutation` (6 files) | Proof and spec mutant registry and evidence JSON keyed by commit. | none |
| `formal/itf`, `formal/experiments`, `formal/issue-templates` | ITF trace (1 file), Verus evaluation, issue templates. | none |
| `formal/assumptions.toml`, `formal/proof-manifest.toml`, `formal/theorem-inventory.json`, `formal/MAPPING.md`, `formal/adapter-source-inventory.toml`, `formal/response-lifecycle.*`, `formal/revocation-progress.*`, `formal/OWNERS.md` | Proof assumptions, Rust-to-proof mirror hashes, theorem list, spec-to-code map. | partial: `a1a` (`proof-manifest.toml:1904-1922`), `a8r` (two mirror hashes), `a8x` (Lean mirror), `w2c` (new assumption, mirror rows) |
| `.kani/harnesses.toml` | "the only Kani harness registry" (`:21-23`); 65 harnesses in 11 crates: `chio-kernel-core` 34, `chio-anchor` 5, `chio-attest-verify` 4, `chio-predicate-dag` 4, `chio-security-types` 4, `chio-weights` 4, `chio-decision-model` 3, `chio-fixed` 3, `chio-credit` 2, `chio-open-market` 1, `chio-web3` 1. | `w2c` (kernel-core rows), the `chio-attest-verify` wave card (its rows), per `cutover-wave-items.md:8` |
| `.loom/harnesses.toml` | Loom concurrency harness registry. | none |

## 2. Crypto sites on origin/main

Patterns: `ed25519\|Ed25519\|signature\|verify\|Keypair\|SigningKey\|PublicKey\|public_key\|from_seed\|seed\|wrapper\|signing_body\|sign_wrapped\|p256\|P256\|ecdsa`, plus `\b88\b\|SIGNING_WRAPPER\|from_digests\|65-byte\|32-byte\|64-byte` for sizes. Lean `vendor/aeneas/` hits ("dischargeWrapper") and Merkle-only `verify` calls are filtered out.

### 2.1 Rust code under `formal/`

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `formal/diff-tests/tests/receipt_encoding_diff.rs:66` | key-gen (import) | `chio_core::crypto::Keypair` (package `chio-core-types`) | |
| `formal/diff-tests/tests/receipt_encoding_diff.rs:86-91, 106-114` | key-load | reads `tests/bindings/vectors/receipt/v1.json` (expects at least 15 cases) | `chio.receipt.v1` |
| `formal/diff-tests/tests/receipt_encoding_diff.rs:149-172` | verify | `signed_vector_receipts_verify_against_canonical_bytes`: `verify_integrity_embedded_key` on each vector marked `signature_valid=true` | `chio.receipt.v1` |
| `formal/diff-tests/tests/receipt_encoding_diff.rs:294-323` | sign | `build_receipt`: `ChioReceipt::sign(body, keypair)` | `chio.receipt.v1` |
| `formal/diff-tests/tests/receipt_encoding_diff.rs:333, 348, 363, 411` | key-gen | `Keypair::from_seed(&[31u8; 32])`, `[32u8; 32]`, `[33u8; 32]`, `[41u8; 32]` | |
| `formal/diff-tests/tests/receipt_encoding_diff.rs:358-368` | verify | doc: "The signature emitted by `ChioReceipt::sign` must verify ..."; `verify_integrity_embedded_key` | `chio.receipt.v1` |
| `formal/diff-tests/tests/receipt_encoding_diff.rs:11-27` | doc | names the cross-language vector readers `sdks/python/chio-py/tests/test_vectors.py` and `sdks/typescript/chio-ts/test/vectors.test.ts` | |
| `formal/diff-tests/src/counterexample.rs:11` | key-gen (import) | `chio_core::crypto::{canonical_json_bytes, Keypair}` | |
| `formal/diff-tests/src/counterexample.rs:166` | key-gen | `keypair: Keypair::generate()` in a `KernelConfig` (kernel signing key) | |
| `formal/diff-tests/src/counterexample.rs:185-186` | key-gen, sign | `Keypair::generate()` subject; `kernel.issue_capability(..)` | capability token |
| `formal/diff-tests/src/counterexample.rs:237-242, 257-262` | verify | `verify_integrity_embedded_key` on the response receipt and the persisted receipt | `chio.receipt.v1` |
| `formal/aeneas/verified_core.rs:35-42` | verify (model) | `evaluate_signature_time_scope(signature_valid: bool, ..)`: a boolean input, no crypto | |
| `formal/rust-verification/creusot-core/src/lib.rs` | none found | same patterns | |
| `formal/diff-tests/tests/anchored_root.rs`, `anchored_root_tamper.rs` | none (Merkle inclusion `proof.verify` only) | | |

### 2.2 Lean models

| Site | Kind | What it encodes |
|---|---|---|
| `formal/lean4/Chio/Chio/Treaty/AdmissionBinding.lean:291-292` | verify (model) | `.originAlg => .shape "the ed25519 algorithm constant"` |
| `formal/lean4/Chio/Chio/Treaty/AdmissionBinding.lean:297-298` | verify (model) | `.localAlg => .shape "the ed25519 algorithm constant"` |
| `formal/lean4/Chio/Chio/Treaty/AdmissionBinding.lean:289-290, 295-296` | key-load (model) | `originFingerprint` / `localFingerprint`: "the key id of the pinned public key of the ... signer" |
| `formal/lean4/Chio/Chio/Core/Capability.lean:17, 66-67, 76-77` | key-load (model) | `abbrev PublicKeyHex := String`; `delegator`, `delegatee`, `issuer`, `subject` typed as hex keys |
| `formal/lean4/Chio/Chio/Core/Revocation.lean:30-36` | verify (model) | `verifyCapabilitySignature`: "the Lean model has no signature field, so trusted issuer membership is the concrete, total predicate" |
| `formal/lean4/Chio/Chio/Proofs/Evaluation.lean:19-132` | verify (model) | eight theorems take `trustedKeys : List PublicKeyHex` |
| `formal/lean4/Chio/Chio/Core/Receipt.lean:11-14, 464-478` | sign, verify (model) | symbolic: `ReceiptSignature := ReceiptBody`, `signReceipt` sets `signature := body`, `verifyReceipt` checks equality |
| `formal/lean4/Chio/Chio/Proofs/Receipt.lean:122-136` | sign, verify (model) | `receipt_sign_then_verify` and the tampering theorem over the symbolic model |
| `formal/lean4/Chio/Chio/Treaty/BilateralAccept.lean:28-46, 69-70` | verify (model) | `SignatureBytes := String`, opaque; validity abstracted to trust-store membership |
| `formal/lean4/Chio/FormalAeneas/Funs.lean:119` | none | extracted from `chio-kernel-core/src/formal_aeneas.rs` lines 88-153 (the "88" is a line number) |

### 2.3 Registries, assumptions and mirrors

| Site | Kind | Content |
|---|---|---|
| `formal/assumptions.toml:6, 24` | assumption | `ASSUME-ED25519|audited_crypto|Ed25519 verification and signing are assumed to satisfy standard unforgeability for trusted public keys.|P2,P3,P4` |
| `formal/assumptions.toml:7, 25` | assumption | `ASSUME-SHA256` (receipt, checkpoint, model-weight, TEE report-data bindings) |
| `formal/assumptions.toml:17, 35` | assumption | `ASSUME-TRACE-OBSERVER` (the trace observer of 2.4) |
| `formal/proof-manifest.toml:103` | hash-for-id (mirror) | `chio_kernel_core::receipts::sign_receipt` |
| `formal/proof-manifest.toml:153` | hash-for-id (mirror) | `chio_kernel::ChioKernel::build_and_sign_receipt` |
| `formal/proof-manifest.toml:224` | assumption text | "concrete Ed25519, SHA-256, canonical JSON, TLS, OS clock, SQLite, chain, and hosted-registry implementations beyond their audited assumptions" |
| `formal/proof-manifest.toml:587-590` | hash-for-id (mirror) | `rust_symbols = ["sign_receipt"]`, symbol sha256 `7afeb2a9...` (`w2c` line 147 re-pins it) |
| `formal/proof-manifest.toml:1256-1266` | hash-for-id (mirror) | `build_and_sign_receipt_for_identity`, `build_and_sign_receipt_with_authority` |
| `formal/proof-manifest.toml:1911, 1920` | hash-for-id (mirror) | `FrozenReceiptSigningIdentityV1::crypto_floor` (owned by `a1a` line 300) |
| `formal/rust-verification/kani-public-harnesses.toml:17-18, 23-24, 31` | registry | "public sign_receipt kernel-key mismatch edge", "WYSIWYS content-hash recompute-and-refuse edge", "receipt sign/verify roundtrip algebra", "signing wrapper layout", "threshold distinct signers" |
| `formal/rust-verification/kani-public-harnesses.toml:44, 48, 61-62` | registry | symbols `chio_kernel_core::verify_capability`, `chio_kernel_core::sign_receipt`, `chio_core_types::crypto::verify_wrapped_bytes`, `chio_core_types::crypto::assemble_wrapper` |
| `formal/rust-verification/kani-harnesses.toml:20, 24` | registry | `capability_verify::verify_capability`, `receipts::sign_receipt` |
| `formal/rust-verification/creusot-contracts.toml:8-9, 18, 32, 36` | registry | `verify_capability`, `verify_capability_with_trusted`, `sign_receipt`; contract text "returns success only for trusted issuer, valid signature" and "receipt signing refuses kernel-key mismatch before invoking the signing backend" |
| `formal/rust-verification/crypto-proof-scope.toml` (two obligations) | registry | `chio-weights` and `chio-attest-verify` harnesses under `ASSUME-SHA256`, status `unproved`; each pins `mandatory_source_sha256` and `source_sha256` of the harness source (`a1b` line 54 says `chio-attest-verify/src/kani_public_harnesses.rs` is pinned here) |
| `formal/MAPPING.md:729, 735, 745` | registry | Kani rows for `public_verify_capability_rejects_untrusted_issuer_before_signature`, `public_evaluate_rejects_untrusted_issuer_before_dispatch`, `verify_receipt_roundtrip` (`sign_receipt`, `ChioReceipt::verify_..`) |
| `formal/MAPPING.md:762` | registry | `verify_signing_wrapper_layout` ~L1833 maps to `chio_core_types::crypto::assemble_wrapper`, `SIGNING_WRAPPER_PREFIX` |
| `formal/theorem-inventory.json:189-196, 431-448, 725-726` | registry | `evalToolCall_invalid_signature_denies`; `receipt_sign_then_verify` with note "symbolic sign/verify model, not Ed25519 implementation proofs"; `registry_publish_requires_valid_signature` |
| `formal/mutation/evidence/*.json` (4 files) | hash-for-id | evidence keyed to commits; the proof-mutant files list 224 mutants in `formal_aeneas.rs` and 108 in `formal_core.rs`, and pin input paths such as `crates/core/chio-core-types/Cargo.toml` and `src/canonical.rs` |

### 2.4 TLA trace inputs

| Site | Kind | Content | Schema id |
|---|---|---|---|
| `formal/tla/trace/fixtures/native-conformance-observer-key.txt` | key-load | 65 bytes (64 hex characters and a newline): the checked-in observer public key (`role-table-part2.md:121`) | |
| `formal/tla/trace/fixtures/trusted-observer-key.txt` | key-load | 65 bytes, same form | |
| `formal/tla/trace/fixtures/allow-after-revoke.ndjson:1-3` | verify (fixture) | three signed envelopes; each body carries `authorityKey` as 64 hex characters | `chio.trace-observation.v1` |
| `formal/tla/trace/fixtures/revocation-good.ndjson:1-3` | verify (fixture) | as above | `chio.trace-observation.v1` |
| `formal/tla/trace/README.md:15, 24-27, 45, 82` | doc | "one `chio.trace-observation.v1` envelope per line"; "The verifier requires an out-of-band observer public key"; `--trusted-key "$(cat observer-public-key.txt)"` | `chio.trace-observation.v1` |
| `formal/MAPPING.md:574-581` | registry | `ASSUME-TRACE-OBSERVER`; `TraceNotAccepted`, `TraceEvaluationIncomplete` mapped to `chio-kernel/src/runtime_trace.rs` and `chio-trace-validate` | |

`formal/tla/DistributedRevocation.tla` and `RevocationPropagation.tla` matched only on the words "signer" and "signature" in model comments [not read further]. `formal/MAPPING.md:470` maps `SignerPinnedHighWater` to `chio-federation/src/revocation_gossip.rs::RevocationRootGossip::validate_envelope`.

### 2.5 Kani harnesses (`.kani/harnesses.toml`) that encode keys, signing or the wrapper

The harness sources are in the crates; each crate's wave card owns its source and its manifest rows (`cutover-wave-items.md:8`).

| Manifest line | Crate | Harness | Source | What it encodes |
|---|---|---|---|---|
| `:52-56` | `chio-kernel-core` | `public_verify_capability_rejects_untrusted_issuer_before_signature` | `crates/kernel/chio-kernel-core/src/kani_public_harnesses.rs:128` | notes: "Concrete Ed25519 + canonical-JSON path" |
| `:109-118` | `chio-kernel-core` | `public_sign_receipt_rejects_kernel_key_mismatch_before_signing` | `:380` | `memcmp_unwind = 66`, comment "Compare the entire 65-byte SEC1 key" |
| `:121-130` | `chio-kernel-core` | `public_sign_receipt_accepts_matching_kernel_key` | `:399` | `memcmp_unwind = 66`, same comment |
| `:133-142` | `chio-kernel-core` | `public_sign_receipt_refuses_content_hash_mismatch` | `:415` | `default_unwind = 66`, `public_key_eq_unwind = 8` |
| `:145-154` | `chio-kernel-core` | `public_sign_receipt_accepts_matching_content_hash` | `:441` | as above |
| `:189` | `chio-kernel-core` | `verify_receipt_roundtrip` | `:911` (docs `:862-863`, `:903`, `:968` name ed25519-dalek, aws-lc-rs and "deterministic (Ed25519) or randomized (ECDSA)") | sign then verify |
| `:197-201` | `chio-kernel-core` | `verify_signing_wrapper_layout` (`default_unwind = 2`) | `:1833-1844` | the 88-byte wrapper: `[u8; 32]` schema digest and body digest, `assemble_wrapper`, `wrapper[..24] == SIGNING_WRAPPER_PREFIX`, `wrapper[23] == 0`, `[24..56]` schema digest, `[56..88]` body digest |
| `:282` | `chio-kernel-core` | `verify_threshold_distinct_signers` | `:1432` | distinct signer keys |
| key fixtures | `chio-kernel-core` | used by the harnesses above | `:45-50` `public_key(seed)`: `[seed; 65]`, `bytes[0] = 0x04`, `PublicKey::from_p256_sec1`; `:52-57` `p384_public_key(seed)`: `[seed; 97]`, `from_p384_sec1` | P-256 and P-384 key sizes |
| `:387-396` | `chio-attest-verify` | `public_expect_report_data_determinism_and_binding` | `crates/trust/chio-attest-verify/src/kani_public_harnesses.rs:116`; fixture `public_key` at `:101-106` (per `a1b` line 54) | `p256_encoder_bounds = true`, `default_unwind = 136`, `open_residual = "KANI-ATTEST-DECOMP"`; notes "over all 256 key seeds" |
| `:401, 410, 419` | `chio-attest-verify` | three `verify_quote` model harnesses (Nitro, SEV-SNP, TDX) | same file | "MODEL-ONLY"; TEE quote algebra, not Chio signatures |
| `:442-478` | `chio-anchor` | five harnesses (emergency controls, lane classification, indexer cursor, witness policy) | `crates/economy/chio-anchor/src/kani_public_harnesses.rs` | names carry no key or signature; `a8u` line 84 says `:28` names `verify_proof_bundle` in a comment |
| `:558` | not read | a harness with `memcmp_unwind = 41` | | not read |

`.loom/harnesses.toml`: none found. `:76` `protocol_primitives_three_key_all_or_nothing_admission` and `:88` mean quota keys, not crypto keys.

`formal/apalache/`: none found in specs; hits were the word "countersignature" in `CONTRACTOR-SIGNOFF.md:6` and prose in `_negative_tests/README.md`. The durable lifecycle checker that `apalache-safety.yml` runs is `scripts/formal/durable_lifecycle.py` (outside this family; `a8y` on main, `w1a` on the cutover branch).

Counts: 12 Rust sites (2.1), 10 Lean sites (2.2), 21 registry and assumption sites (2.3), 6 TLA trace sites (2.4), 13 Kani manifest rows (2.5, of which 9 are owned by `w2c` and 4 by the `chio-attest-verify` wave).

## 3. cutover-wave-items.md entries naming these folders

- Line 8: "**Kani rebuild.** The wave 2 card and the `chio-attest-verify` wave card own rebuilding the Kani harnesses their crates carry."
- Line 22 (under "Delete four federation export ids"): "No match under ... `formal` or `fuzz`."
- Lines 162-167, "## Durable lifecycle checker (found 2026-12-12, classified by the plan steward)": `apalache-safety.yml` step "Check durable trace refusal contract" fails on main; `scripts/formal/durable_lifecycle.py:45`; on main card `a8y`, on the cutover branch `w1a`.
- Lines 178-180, "## Whole-workspace generators on the cutover branch (ruled 2026-12-12)": proof coverage, `formal/COVERAGE.md` and "the proof report for `formal/assumptions.toml`" are not run and not hand-edited on intermediate waves; "Any wave that changes `formal/assumptions.toml` by hand lists the change in this section so the last wave can check the regenerated report against it."

## 4. Role-table ids

`role-table-ruled.md` has no row whose sign or verify site is in `formal/`, `.kani/` or `.loom/`. Ids exercised here with a role from `w1b-keyset-roles-seal.md` section 3.4: `chio.receipt.v1` (Receipt) and the capability token (Capability), both in `formal/diff-tests`.

- delete: `chio.trace-observation.v1` (`formal/tla/trace/fixtures/allow-after-revoke.ndjson:1-3`, `formal/tla/trace/fixtures/revocation-good.ndjson:1-3`, `formal/tla/trace/README.md:15`; the observer keys `formal/tla/trace/fixtures/native-conformance-observer-key.txt` and `trusted-observer-key.txt`). The signer is `crates/tooling/chio-trace-validate/src/observation.rs:208`, built at `crates/tooling/chio-conformance/src/native_suite.rs:889` (`role-table-ruled.md:219`).

`git grep -F -f <deleted ids>` found no other deleted id in `formal/` (all subfolders), `.kani/` or `.loom/`.

## 5. Doc references

`deleted-id-doc-references.md` lines that belong to formal features:

- `spec/registries/theorem-inventory.v1.json:122:chio.anchor_batch.v1` (its line 371)
- `spec/registries/claim-registry.v1.json:80:chio.anchor_batch.v1` (its line 370)

No line of that list is under `formal/`; it covers `spec/` and `docs/` only. `docs/formal/COVERAGE.md` is regenerated (`w2c` line 171, `w9` line 63) and is not in the list.

## 6. Facts the skeleton could not settle

- The brief cites CHIO-PQ-1 section 9.36 for deleted ids; in `/Users/connor/backbay/worktrees/arc/pq-spec/spec/CHIO-PQ-1.md` the section is 9.34 ("Deleted ids", line 1201).
- Who renames or replaces `ASSUME-ED25519` (`formal/assumptions.toml:6, 24`) and the Ed25519 text at `proof-manifest.toml:224`: no card names them. `w1a` line 345 points to "the formal assumptions file under `docs/formal/`"; the file on main is `formal/assumptions.toml`.
- Whether the Lean `AdmissionBinding.lean` alg constant (`:292`, `:298`) must change with the bilateral admission binding, and which wave holds that Rust code.
- What happens to the TLA trace check when `chio.trace-observation.v1` is deleted: the nightly trace verification (`formal/MAPPING.md:574-581`, `proof-manifest.toml:231, 246`, `ASSUME-TRACE-OBSERVER`) depends on signed observer envelopes.
- Whether `formal/diff-tests/tests/receipt_encoding_diff.rs` keeps its "at least 15 receipt vectors" floor after wave 8 regenerates `tests/bindings/vectors/receipt/v1.json`.
- Whether `formal/mutation/evidence/*.json` is regenerated or kept as history; the files are keyed to old commits.
- The `.kani/harnesses.toml:558` harness (`memcmp_unwind = 41`) and its crate were not read.
- Whether the Creusot crate `formal/rust-verification/creusot-core` depends on `chio-core-types` crypto (its `Cargo.toml` matched once on the patterns; not read).
- The chio-anchor Kani harness file beyond the manifest names was not read.
