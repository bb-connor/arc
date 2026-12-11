# A1b: delete the P-256, P-384 and hybrid key and signature forms

Master plan section 6, item A1, second of two cards. Size L. Owner WS1, with WS5 (SDK tests, vectors) and WS7 (Kani pins).

**Status: blocked on a ruling. Do not start.** The required Kani lane on main proves its harnesses over P-256 keys, because the Ed25519 key holds a decompressed curve point that Kani cannot handle and the P-256 key is a plain byte vector [V, section 4]. Removing the P-256 key type on main means redesigning those proofs against a type that wave 1 replaces a few weeks later. The author's recommendation is to cancel this card and let wave 1 delete these forms, where `PublicKey` becomes a plain byte container and the Kani fixtures move to it directly. The card is written out so the ruling can be made on the real file list. If the ruling is "do it on main", section 4 gives the design.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5` on 2026-12-11 by the card author or an inventory pass run for this card; **[U]** not verified (section 9).

## 1. Goal

On this branch `SigningAlgorithm` has one variant, `PublicKey` and `Signature` hold Ed25519 material only, and a string that starts with `p256:`, `p384:` or `hybrid:` fails to parse as a key or signature. The ECDSA cases leave the shared wrapper vectors and the TypeScript SDK loses its ECDSA verifier. Ed25519 bytes on the wire do not change.

## 2. Branch

`pq/a1b`, from `pq/a1a`. Merges to arc `main` as one green PR after A1a.

## 3. Files and crates

### crates/core/chio-core-types

| Path | Change |
|---|---|
| `src/crypto.rs` | Delete the constants at 73-82 (`HYBRID_*`, `ML_DSA_65_*`); `SigningAlgorithm::{P256, P384, Hybrid}` and their `prefix()` arms (98-133); `PublicKeyMaterial::{P256, P384, Hybrid}` and `SignatureMaterial::{P256, P384, Hybrid}` with every match arm on them; `PublicKey::from_p256_sec1` (329), `from_p384_sec1` (350), `from_hybrid_parts` (371); `Signature::from_p256_der` (664), `from_p384_der` (673), `from_hybrid_parts` (683); `verify_ecdsa_p256`, `verify_ecdsa_p384`, `verify_mldsa65_signature`, `expected_hybrid_alg_set`, `validate_hybrid_alg_set`, `validate_mldsa65_public_key_len`, `validate_mldsa65_signature_len` (1236-1316) [V]. `PublicKey::with_hex_bytes` (530-549) per section 4. `Error::SignatureAlgorithmMismatch` stays (C-ABI code 31, `crates/sdk/chio-bindings-ffi/include/chio/chio_ffi.h:88` [V]); `verify_message` keeps its comparison. Tests in `mod tests`: delete `rejects_non_matching_algorithm_pair` (1643) and `non_ed25519_byte_access_fails_closed` (1652); keep `algorithm_enum_defaults_to_ed25519` (1637). |
| `src/crypto/wire.rs` | Delete prefix and hybrid parsing, `P256_MAX_DER_BYTES`, `P384_MAX_DER_BYTES`, `HYBRID_OVERHEAD` (18-22). `MAX_KEY_WIRE_BYTES` and `MAX_SIGNATURE_WIRE_BYTES` become the Ed25519 text bounds (66 and 130 with the optional `0x`). Keep the order: whole-input size check with the existing message `crypto wire input exceeds its encoded size limit` (109-111), then `0x` strip, then non-hex rejection, then length [V]. |
| `src/crypto/encoding.rs` | Per section 4. The unit test at line 79 uses `p256:` / `p384:` prefixes; rewrite it over a neutral prefix. `scripts/check-kani-function-bound.py` pins lines 53 and 54 of this file [V]. |
| `src/capability/backend_identity_tests.rs` | Delete line 62 (fault 2 sets `SigningAlgorithm::P256`); line 15 import; line 176 `for fault in [1, 3]` [V]. |
| `src/receipt/tests/backend_identity.rs` | Delete line 41; line 4 import; line 73 `for fault in [1, 3]` [V]. |
| `tests/crypto_wire_bounds.rs` | Delete the import at 4-7, constants 19-23, tests at 169-174, 176-184, 262-274, 286-350, helper 276-284; in the test at 216-260 delete 238-258 and rename it `valid_ed25519_transport_encodings_round_trip`; in the table at 479-509 keep only the rows `("0X00", NonHex)`, `("\u{1F4A5}", NonHex)`, `("00\u{0000}", NonHex)`. The four `deeply_nested_*` tests (78-167) stay and must still see the size-limit message [V]. |
| `tests/hex_wire_compatibility.rs` | Import at 3-6 becomes `use chio_core_types::crypto::{sha256_hex, Keypair, PublicKey};`; the test at 20-56 is reduced to the Ed25519 case and renamed `ed25519_key_preserves_hex_and_serialized_bytes` [V]. |
| `tests/signing_wrapper_negatives.rs` | Delete 159-170 (`algorithm_prefix_mismatch_rejects_before_crypto`) and 352-369 (`verifier_choice_ignores_algorithm_member`); line 10 import [V]. |
| `tests/signing_wrapper_vectors.rs` | The vector file loses its ECDSA cases (below); delete the `"p256" \| "p384"` arm at 86 and fold key and signature parsing into the verdict at 104-105 so an unparseable key is a refusal, not a panic [V]. |

### crates/kernel

| Path | Change |
|---|---|
| `chio-kernel-core/src/kani_public_harnesses.rs` | Fixtures `public_key` (45-50) and `p384_public_key` (52-57) and their uses at 76-77, 333, 382, 401, 426, 450; docs at 322-328, 862-863, 968. Per section 4 [V]. |
| `chio-kernel/src/settlement_drain_trust.rs` | Delete 78-98 (`drain_trust_preserves_full_hybrid_key_identity`); line 50 import [V]. |
| `chio-kernel/src/finding_pool_tests.rs` | Delete the P-256 blocks 811-818 and 838-845; rename the test at 809 [V]. |
| `chio-kernel/tests/threshold_approval_records.rs` | Delete 33-67 (`registration_preserves_algorithm_aware_submitter_keys`) [V]. |
| `chio-kernel/src/kernel/active_response_artifact.rs` | `public_key_material_is_zero` (447-463) handles the three prefixes as strings; reduce it to the bare-hex case [U its tests]. |
| `chio-kernel/src/dpop.rs` | Doc line 18. |

### Other crates (tests that build non-Ed25519 keys; each production guard stays)

| Path | Change |
|---|---|
| `crates/platform/chio-http-core/src/receipt.rs` | Delete the test at 701-718 (`projection_verifier_rejects_outer_algorithm_mismatch`) [V]. |
| `crates/platform/chio-store-sqlite/tests/finding_pool_ledger.rs` | Delete the blocks 1087-1105 and 1133-1153 [V]. |
| `crates/economy/chio-anchor/src/evm.rs` | Delete the test at 454-469 [V]. |
| `crates/economy/chio-anchor/src/witness/rekor.rs` | Delete the four `.or_else` prefix-strip lines (281-282, 288-289) and `decode_prefixed_hex` (273-277) [V]. |
| `crates/economy/chio-finding/tests/finding.rs` | Delete the test at 453-467 [V]. |
| `crates/economy/chio-fiscal/src/fiscal.rs`, `ARCHITECTURE.md` | Delete the three match arms at 83-85 and `decode_prefixed_key` (810-818); ARCHITECTURE 56-57 [V]. |
| `crates/trust/chio-attest-verify/src/kani_public_harnesses.rs` | Fixture `public_key` (101-106) and the unwind doc (57-61). Per section 4. Its sha256 is pinned in `formal/rust-verification/crypto-proof-scope.toml` [V]. |
| `crates/trust/chio-attest-verify/tests/report_data_allocations.rs`, `tests/report_data_symbolic_domain.rs`, `src/quote.rs` | Fixtures at 133-136 and 11-14 switch to `Keypair::from_seed(&[seed; 32]).public_key()`; doc at `quote.rs:157-159` [V]. |
| `crates/trust/chio-federation-transport-iroh/src/identity.rs` | Delete the test at 1544-1571; doc 336-337 [V]. |
| `crates/trust/chio-federation-transport-iroh/src/lanes/bilateral.rs`, `src/lanes/limits.rs` | Doc lines 49 and 67 [V]. (A2 also edits `bilateral.rs`; A1 owns it.) |
| `crates/trust/chio-did/src/lib.rs`, `ARCHITECTURE.md` | Delete the test at 299-309; ARCHITECTURE 43 [V]. |
| `crates/trust/chio-credentials/src/portable_sd_jwt.rs` | In the test at 670-679 delete 671-675 and rename it [V]. |
| `crates/protocol/chio-acp-proxy/src/compliance/bundle_tests.rs` | Delete the test that starts at line 700 (`compliance_bundle_refuses_oversized_signature_material_before_receipt_work`) [U end line]. |
| `crates/security/chio-keyring/tests/event.rs` | Delete line 307 [V]. |
| `crates/observability/chio-siem/tests/alerting_dispatch/authentication.rs` | Delete `P256_PIN` (262), `P256_RECEIPT` (263) and `nonverifying_p256_signature_never_pages` (317 to its end) [V]. |
| `crates/products/chio-wall/src/commands/siem_pins.rs` | Delete the test at 178-186 [V]. |
| `crates/products/chio-cli/src/cli/replay/validate.rs` | Doc lines 205-206 [V]. (A2 also edits this file; A1 owns it.) |

### Vectors and SDKs (WS5 reviews)

| Path | Change |
|---|---|
| `scripts/gen-signing-wrapper-vectors.py` | Remove the `p256` and `p384` algorithms (line 381 and the code at 93-94, 246-313, 444-501, 1098-1125) [V]. |
| `tests/bindings/vectors/signing/wrapper/v1.json`, `tests/bindings/vectors/MANIFEST.sha256` | Regenerated; the manifest line is 108 [V]. This card authorises the regeneration. |
| `sdks/typescript/chio-ts/src/invariants/crypto.ts`, `src/invariants/errors.ts` | Delete the SPKI constants (18-34), `stripAlgorithmPrefix` (157-159), the ECDSA branch (185-191), `hexBodyToBuffer`, `createEcdsaPublicKey`, `verifyEcdsaSignature` (221-300); a prefixed key is refused by the existing `else` (192-197) [V]. |
| `sdks/typescript/chio-ts/test/vectors.test.ts` | The loop at 355-374 runs every vector case; no edit once the cases are gone [V]. |
| `sdks/python/chio-py/tests/test_vectors.py` | Line 228: the expected skipped set becomes `set()` [V]. |
| `sdks/go/chio-go/invariants/vectors_test.go` | Lines 354-361: same [V]. |
| `sdks/cpp/chio-cpp/tests/sdk_tests.cpp` | Lines 242-256: same [V]. |
| `sdks/python/chio-sdk-python/src/chio_sdk/testing.py` | Delete lines 155-156 [V]. |
| `sdks/typescript/packages/passkey/src/request.ts` | Comments at 14 and 391 name `HybridBackend`. |

### Kani pins (WS7 reviews)

`.kani/harnesses.toml` (114, 126, 138, 150, 392), `scripts/check-kani-function-bound.py`, `scripts/kani_open_residual.py`, `scripts/check-kani-public-harnesses.py` (232, 264-271), `scripts/check-rust-verification-gates.sh` (74, 129-142), `scripts/run-kani-manifest.sh` (105, 168, 241-269, 320-349), `formal/rust-verification/crypto-proof-scope.toml` [V]. All per section 4. Also regenerated at the end: `formal/proof-manifest.toml` (mirror hashes) and `docs/formal/COVERAGE.md`.

## 4. Plan corrections that apply

- Master plan section 6, A1 row, "P-256/P-384". Section 3.1 deletes `SigningAlgorithm` itself in wave 1; this card only narrows it.
- **The Kani dependency.** `PublicKeyMaterial::Ed25519` holds an `ed25519_dalek::VerifyingKey` (`crypto.rs:240-243`), built by point decompression in `from_bytes` (316-322). The harness fixtures therefore use `PublicKey::from_p256_sec1(&[seed; 65])`, and `with_hex_bytes` carries two `#[cfg(kani)]` panics that require the key to be P-256 (536-543) [V]. The pins follow: `memcmp_unwind = 66` for the 65-byte SEC1 key, `p256_encoder_bounds = true`, and line pins into `crypto/encoding.rs`.
- Design if this card proceeds: add a `#[cfg(kani)]`-only variant `PublicKeyMaterial::Model { bytes: [u8; 32] }` with a `#[cfg(kani)] pub fn kani_model(bytes: [u8; 32]) -> PublicKey`, in the style of the existing `SigningWrapper::from_digests` (`crypto/wrapper.rs:68-76`). It reports `SigningAlgorithm::Ed25519`, compares by bytes, never verifies, and renders 64 hex characters through `encoding::fill_prefixed_hex("", ..)`. The harness fixtures and `with_hex_bytes` move to it; the unwind values and the encoder-bound pins are recomputed from a 32-byte key. None of this has been run under Kani [U].

## 5. Dependencies and overlaps

- **Must merge first:** A1a.
- **A2:** shared files `crates/trust/chio-federation-transport-iroh/src/lanes/bilateral.rs` and `crates/products/chio-cli/src/cli/replay/validate.rs`; A1 owns both. A2 never edits `crypto.rs`. If A1b is cancelled, A2 edits those two files alone.
- **A3** owns the key and signature patterns in `spec/schemas`. This card does not narrow them; after it the schemas admit strings the parser refuses, until the cutover edits the canonical table.
- **A4:** `tests/bindings/vectors/**` is regenerated here once for the wrapper vectors.
- **Wave 1** rewrites `crypto.rs`, `crypto/wire.rs` and `crypto/encoding.rs` again.

## 6. Must not change

- Ed25519 keys, signatures, encodings, wrapper v1.
- `Error::SignatureAlgorithmMismatch` and FFI error code 31.
- `spec/schemas/**` and every generated file derived from it.
- The `p256` / `p384` crates used at boundaries: TEE quotes, Rekor log keys, JWT ES256/ES384, WebAuthn [V list in the inventory].
- `JwkCurve` in `chio-core-types/src/root_authority/jwk.rs`.
- Every `algorithm() == SigningAlgorithm::Ed25519` comparison (they compile against a one-variant enum and go in wave 1).

## 7. Tests

**Add**

- `crates/core/chio-core-types/tests/crypto_wire_bounds.rs`: `algorithm_prefixed_text_is_refused` (a `p256:`, `p384:` and `hybrid:` string each fails `PublicKey::from_hex` and `Signature::from_hex` with `Error::InvalidHex` or `InvalidPublicKey` / `InvalidSignature`, never a panic).
- `sdks/typescript/chio-ts/test/vectors.test.ts`: `prefixed keys are refused` (the same three strings).

**Delete.** No file is deleted whole and none matches `scripts/check-regression-tests.sh`. The PR body carries `refs #2054 <path>` for each file below, per the house rule.

- #2054 `crates/core/chio-core-types/tests/crypto_wire_bounds.rs`: `nested_hybrids_reject_before_decoding_inner_material`, `oversized_ecdsa_wire_signatures_are_rejected`, `p256_borrowed_hex_matches_wire_encoding_for_every_byte`, `ecdsa_and_hybrid_wire_bounds_preserve_maximal_encodings`.
- #2054 `crates/core/chio-core-types/tests/signing_wrapper_negatives.rs`: `algorithm_prefix_mismatch_rejects_before_crypto`, `verifier_choice_ignores_algorithm_member`.
- #2054 `crates/core/chio-core-types/src/crypto.rs`: `rejects_non_matching_algorithm_pair`, `non_ed25519_byte_access_fails_closed`.
- #2054 the tests named in section 3 in `chio-kernel` (three), `chio-http-core`, `chio-anchor`, `chio-finding`, `chio-federation-transport-iroh`, `chio-did`, `chio-acp-proxy`, `chio-siem`, `chio-wall`.

## 8. Acceptance evidence

Regeneration by the build lane, in order: `uv run --with-requirements scripts/gen-signing-wrapper-vectors.requirements.txt python3 -I scripts/gen-signing-wrapper-vectors.py write`; `cargo xtask freeze-vectors`; `make -C spec/ietf` if the draft embeds the vectors; `cargo xtask check formal-mirrors --bless`; the `Cargo.lock`-independent pins in `formal/rust-verification/crypto-proof-scope.toml`; `cargo xtask gen proof-coverage`.

Must print nothing:

```
git grep -nE 'from_p256|from_p384|from_hybrid_parts|HYBRID_(ED25519|P256|P384)|ML_DSA_65|SigningAlgorithm::(P256|P384|Hybrid)|mldsa65' HEAD -- crates xtask scripts
git grep -nE '"p256"|"p384"' HEAD -- tests/bindings/vectors/signing sdks/typescript/chio-ts/src
```

(`crates/core/chio-core-types/src/_generated/chio_wire_v1.rs` holds `mldsa65` inside schema patterns; exclude that one path from the first command.)

Must pass:

```
cargo check --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --locked -p chio-core-types -p chio-kernel-core -p chio-kernel -p chio-http-core -p chio-store-sqlite -p chio-anchor -p chio-finding -p chio-fiscal -p chio-attest-verify -p chio-federation-transport-iroh -p chio-did -p chio-credentials -p chio-acp-proxy -p chio-keyring -p chio-siem -p chio-wall
python3 -I scripts/gen-signing-wrapper-vectors.py check
sha256sum -c tests/bindings/vectors/MANIFEST.sha256
bash scripts/run-kani-manifest.sh
python3 scripts/check-kani-function-bound.py && python3 scripts/check-kani-public-harnesses.py && bash scripts/check-rust-verification-gates.sh
```

and the SDK test suites: `npm test` in `sdks/typescript/chio-ts`, `pytest` in `sdks/python/chio-py`, `go test ./...` in `sdks/go/chio-go`, the C++ SDK tests. The `kani-public-pr` context and the other required contexts are green.

## 9. Unverified

- Everything about Kani after the change: tractability of the model variant, the new unwind values, the line pins. This is why the card is blocked.
- The end line of the `chio-acp-proxy` test and the tests of `public_key_material_is_zero`.
- Whether `make -C spec/ietf` output embeds the wrapper vectors, and which rendered files change.
- The line numbers given for `scripts/gen-signing-wrapper-vectors.py`, the Kani scripts and the SDK files come from the inventory pass; the files were not reread by the card author.
- Whether `crates/tooling/chio-spec-validate/src/lib.rs:587-693` (schema tests with `p256` tuples) needs an edit. It validates JSON against an unchanged schema, so none is expected.
- Whether the Python and Go SDKs, which already refuse non-Ed25519 keys, should drop their "recognise then refuse" code (`sdks/python/chio-py/src/chio/invariants/signing.py:39-43,104-115`, `sdks/go/chio-go/invariants/signing.go:104-114,142-149`). Left as is.
- Script invocations are given without the arguments `ci.yml` passes; the lane uses the `ci.yml` form.
