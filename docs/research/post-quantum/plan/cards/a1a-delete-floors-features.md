# A1a: delete crypto floors, the hybrid and ECDSA signing backends, and features `pq`, `pq-kat`, `fips`

Master plan section 6, item A1, first of two cards. Size L. Owner WS1, with WS2 (kernel), WS5 (schema, codegen) and WS7 (workflow, contract checks) reviewing their parts.

A1 is split in two. **Order: A1a, then A1b** (`a1b-delete-alt-key-types.md`). Main is green after each.

- **A1a (this card):** everything that is a policy, a signer or a cargo feature. Floors in every layer, `pq.rs`, `HybridBackend`, `MlDsa65Backend`, `P256Backend`, `P384Backend`, features `pq` / `pq-kat` / `fips` in eleven manifests, the self-quote gate, the compliance-certificate `crypto_floor` member with schema and codegen, threat `pq_signature_downgrade`, the `chio-tee-fips.yml` steps and the checks that pin them, `accepts_hybrid_signatures`. It also adds `impl SigningBackend for Keypair`, which A2 needs.
- **A1b:** the inert data forms that remain: `SigningAlgorithm::{P256, P384, Hybrid}`, the non-Ed25519 key and signature variants, `p256:` / `p384:` / `hybrid:` wire parsing, the Kani fixtures built on P-256 keys, the ECDSA vector cases and the SDK ECDSA verifier.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5` on 2026-12-11 by the card author or by an inventory pass run for this card; **[U]** not verified (collected in section 9). Line numbers are `origin/main` line numbers.

## 1. Goal

On this branch there is no crypto floor anywhere, no signer other than Ed25519, and no cargo feature named `pq`, `pq-kat` or `fips`. The build that exists is today's default-feature build: non-Ed25519 keys and signatures still parse (A1b removes them) and never verify, exactly as they do today without the features [V `crates/core/chio-core-types/src/crypto.rs:1249-1275`]. `Keypair` implements `SigningBackend`.

## 2. Branch

`pq/a1a`, from arc `main`. Merges to `main` as one green PR. The mirror to chio freezes when it merges.

## 3. Files and crates

Rules for every file.

- Delete, do not default. Every parameter, field, config member, error variant and re-export that carried a floor goes. No `#[allow(dead_code)]` shim except the one named in `signing_task.rs`.
- Where a caller used `x.verify_signature_with_floor(key, floor)`, it now calls `x.verify_signature(key)`. The plain verifiers exist and return `chio_core_types::error::Result<bool>`: `CapabilityToken::verify_signature` (`capability/token.rs:876`), `verify_integrity_embedded_key` (`:869`), `verify_signature_at` (`:993`), `verify_integrity_embedded_key_at` (`:988`), `ChioReceipt::verify_signature` (`receipt/body.rs:490`), `ChildRequestReceipt::verify_signature` (`receipt/lineage.rs:204`) [V]. Error mapping: `Err(X::Crypto(e))` becomes `Err(e)`; `Err(X::RejectedByCryptoFloor { .. })` arms are deleted; `Ok(bool)` is unchanged.
- For every `#[cfg(feature = "pq")]` / `#[cfg(feature = "fips")]` item: delete it. For every `#[cfg(not(feature = ...))]` item: keep the body, drop the attribute.
- After deleting tests from a file, remove imports and `mut` bindings that became unused. The build lane runs clippy with `-D warnings`.
- `SigningAlgorithm`, `Error::SignatureAlgorithmMismatch`, `PublicKey::from_p256_sec1` and the other non-Ed25519 data forms are **not** touched here. Every `algorithm() == SigningAlgorithm::Ed25519` comparison stays.

### crates/core/chio-core-types

| Path | Change |
|---|---|
| `Cargo.toml` | Delete lines 43-46 (comment, optional `aws-lc-rs`, optional `fips204`) and 88-94 (features `fips`, `pq`, `pq-kat` with comments) [V]. Keep `kani`, `std`, `wrapper-capture`, `delegation`, `tenant-index`. |
| `src/pq.rs` | Delete the file. |
| `src/lib.rs` | Delete 60-61 (`pub mod pq`), 97-98 and 99-100 (feature-gated re-exports) [V]. |
| `src/crypto.rs` | (1) Delete the FIPS backend section, lines 1091-1235: `mod fips_backends` (1095-1229), `pub use fips_backends::{P256Backend, P384Backend}` (1231-1232), `pub use crate::pq::{HybridBackend, MlDsa65Backend}` (1234-1235) [V]. (2) Delete the `#[cfg(feature = "fips")]` bodies of `verify_ecdsa_p256` (1242-1247) and `verify_ecdsa_p384` (1255-1260) and the `#[cfg(feature = "pq")]` body of `verify_mldsa65_signature` (1267-1270); keep the three fail-closed bodies and drop their `cfg(not(..))` attributes [V]. (3) Add, directly after `impl SigningBackend for Ed25519Backend` (1081-1089): `impl SigningBackend for Keypair { fn public_key(&self) -> Result<PublicKey> { Ok(Keypair::public_key(self)) } fn sign_bytes(&self, message: SigningMessage<'_>) -> Result<Signature> { Ok(self.sign(message)) } }`. Inherent methods keep precedence, so `kp.public_key()` and `kp.sign_wrapped(..)` call sites do not change. (4) Delete the three feature-gated tests in `mod tests`: `p256_backend_round_trip` (1664-1666), `p384_backend_round_trip` (1687-1689), `p256_wrong_message_fails` (1701-1703) [V]. (5) Module doc lines 1-38: remove the sentences about the `fips` and `pq` features. Nothing else in this file changes in A1a. |
| `src/capability/crypto_floor.rs` | Delete the file. |
| `src/receipt/crypto_floor.rs` | Delete the file. |
| `src/capability/mod.rs` | Delete line 10 (`pub mod crypto_floor;`) [V]. |
| `src/receipt/mod.rs` | Delete line 12 [V]. |
| `src/capability/features.rs` | Delete lines 15-16, `ACCEPTS_HYBRID_SIGNATURES` and its doc [V]. No code uses the constant or the string anywhere under `crates` or `sdks` [V]. |
| `src/capability/token.rs` | Delete line 30 (floor import); 887-965 (`verify_integrity_embedded_key_with_floor`, `verify_signature_with_floor`, docs); 1001-1042 (the two `_with_floor_at` functions) [V]. Line 10: drop `SigningAlgorithm` from the import (its only uses were in the deleted code). Reword docs at 159-161, 723-724, 863-865 so they do not name P-256, P-384 or the `fips` feature. |
| `src/receipt/body.rs` | Delete 17-19 (import) and 524-564 (`verify_signature_with_floor` and doc) [V]. |
| `src/receipt/lineage.rs` | Delete 22-24 and 224-240 (`ChildRequestReceipt::verify_signature_with_floor`) [V]. |
| `src/receipt/signing.rs` | Doc lines 117-120 name `chio_kernel::sign_receipt_body_hybrid_canonical`; reword to `sign_receipt_body_with_backend`. |
| `src/signer_binding_tests.rs` | Delete 173-183 (the floor assertion block). The plain-path assertion at 169-172 stays [V]. |
| `src/capability/tests.rs` | Delete line 11; 1690-1776 (four `fips` tests, named in section 7); 2135-2187 (two `with_floor_at` tests); in `capability_token_pinned_verify_refuses_another_issuer_key` delete 3077, 3087-3094, 3099-3102 [V]. |
| `src/capability/tests/token_signing_input.rs` | Delete 70-73. Line 69 stays [V]. |
| `src/receipt/tests.rs` | Delete line 15; 241-304 (four floor tests); 1399-1414 (`fips` test); in `receipt_pinned_verify_refuses_another_kernel_key` delete 1426-1431 [V]. |
| `tests/capability_hybrid.rs` | Delete the file (`#![cfg(feature = "pq")]`, line 7) [V]. |
| `tests/hybrid_bitflip.rs` | Delete the file (`#![cfg(feature = "pq")]`, line 1) [V]. |
| `tests/crypto_wire_bounds.rs` | Delete 511-589 only: `ecdsa_backend_signatures_verify_after_wire_and_json_round_trip`, `hybrid_backend_signatures_verify_after_wire_and_json_round_trip`, helper `assert_signed_round_trip` [V]. The rest of the file is A1b's. |
| `tests/signing_wrapper_negatives.rs` | Delete 182-260 (`#[cfg(feature = "pq")] mod pq`, which uses `fips204` directly) [V]. |
| `tests/signing_wrapper_vectors.rs` | Line 86: `"p256" \| "p384" => cfg!(feature = "fips"),` becomes `=> false,` (an unknown `cfg` is a warning, and warnings fail the lane). Delete the `ecdsa` counter at 95, 101-103, 122-124 [V]. |
| `tests/wire_protocol_schema.rs` | Delete 273-307 (`make_hybrid_token`) and 801-816 (`capability_token_schema_accepts_live_hybrid_wire_values`) [V]. |
| `tests/threat_model_artifacts.rs` | Line 80: remove `"pq_signature_downgrade"` from the pinned id set (66-87) [V]. |
| `src/_generated/chio_wire_v1.rs` | Regenerated, not hand-edited. Expected diff: `ChioSessionComplianceCertificateSignedBody` loses `crypto_floor` (lines 111634, 111644, 111668) [V]. |
| `README.md`, `ARCHITECTURE.md` | README: delete the `fips` and `pq` rows (32-33). ARCHITECTURE: fix lines 57, 67, 81 [V]. |

### crates/core/chio-core

| Path | Change |
|---|---|
| `Cargo.toml` | Delete 44-45 (`pq`, `pq-kat`) and 52-54 (`[[test]] pq_kats`) [V]. Also delete line 37, the dead `ed25519-dalek` dependency (reported dead by the A2 card; A1 owns this file). |
| `src/lib.rs` | Delete 33-34 and 178-179 [V]. |
| `tests/pq_kats.rs`, `tests/fixtures/pq/mldsa65_kat.json` | Delete both. The KAT signer here calls `Sign_internal` and is ML-DSA-65; nothing replaces it on main (A6 adds the new one). |
| `tests/hybrid_canonical_roundtrip.rs`, `tests/golden/hybrid_signature_v1.json` | Delete both [V only reader]. |
| `README.md`, `ARCHITECTURE.md` | README line 34; ARCHITECTURE lines 58 and 70 [V]. |

### crates/guards/chio-policy

| Path | Change |
|---|---|
| `src/crypto_floor.rs` | Delete the file (`CryptoFloor`, `CryptoFloorLoadError`, `validate_with_pq_key`, inline tests). No caller exists outside its own tests [V]. |
| `tests/crypto_floor_load.rs` | Delete the file (9 tests). |
| `src/lib.rs` | Delete line 26 and line 50 [V]. |
| `src/weights.rs`, `ARCHITECTURE.md` | Reword the doc at `weights.rs:38` and `ARCHITECTURE.md:31` [V]. |

### crates/kernel/chio-kernel-core

New names, because a name that says "floor" for a function with no floor is a lie. No old name survives as an alias.

| Before | After |
|---|---|
| `verify_capability_with_floor(token, trusted_issuers, clock, crypto_floor, budgets)` | `verify_capability_with_budgets(token, trusted_issuers, clock, budgets)` |
| `verify_capability_with_negotiated_floor(token, trusted_issuers, clock, crypto_floor, peer)` | `verify_capability_with_negotiation(token, trusted_issuers, clock, peer)` |
| `verify_capability_with_trusted_and_floor(token, trusted_issuers, clock, crypto_floor)` | deleted; callers use the existing `verify_capability_with_trusted` (`capability_verify.rs:333`) |
| `verify_capability_with_floor_and_trust_root(.., crypto_floor, trust_root_scope_hash)` | `verify_capability_with_trust_root(token, trusted_issuers, clock, trust_root_scope_hash)` |
| `verify_capability_with_floor_and_resolver(.., crypto_floor, trust_root)` | `verify_capability_with_resolver(token, trusted_issuers, clock, trust_root)` |
| `verify_capability_full`, `verify_capability_full_with_root`, `verify_capability_full_with_evidence` | same names, `crypto_floor` parameter removed. `verify_capability_full_with_evidence` must keep its name: `xtask/src/adapter_no_bypass.rs:392,1223` pins it [V]. |
| `evaluate_with_crypto_floor(input, crypto_floor)` | deleted; identical to `evaluate` |
| `evaluate_with_crypto_floor_and_budgets(input, crypto_floor, budgets)` | `evaluate_with_budgets(input, budgets)` |
| `evaluate_with_full_floor(input, crypto_floor, peer, trust_root, budgets)` | `evaluate_full(input, peer, trust_root, budgets)` |
| `evaluate_with_full_floor_and_root(input, crypto_floor, peer, direct_root, trust_root, budgets)` | `evaluate_full_with_root(input, peer, direct_root, trust_root, budgets)` |
| `evaluate_with_full_floor_and_evidence(input, crypto_floor, evidence, trust_root, budgets)` | `evaluate_full_with_evidence(input, evidence, trust_root, budgets)` |
| `CapabilityError::CryptoFloorRejected(String)` (`capability_verify.rs:125`) | deleted |

None of the new names exists on main [V].

| Path | Change |
|---|---|
| `src/capability_verify.rs` | Line 32 import; variant 124-125; drop the floor parameter and argument at 166, 191/195, 204, 305/315, 353/360, 418/422, 438/442, 455/464, 480/489, 506/523/532/558 [V]. Replace the match at 226-238 with: `match token.verify_integrity_embedded_key() { Ok(true) => {} Ok(false) => return Err(CapabilityError::InvalidSignature), Err(CoreError::SignatureAlgorithmMismatch { .. }) => return Err(CapabilityError::InvalidSignature), Err(error) => return Err(CapabilityError::Internal(error.to_string())), }`. Fix the docs at 153-155, 345-348, 403, 429. |
| `src/capability_verify/lineage.rs` | Drop the parameter at line 13 and the argument at 53 [V]. |
| `src/evaluate.rs` | Line 37 and 44 imports; delete the match arm 149-153; apply the table to 260-414; delete the floor argument lines in the inline tests at 771, 814, 876 and rename the two `full_floor_*` tests (785, 830) [V]. |
| `src/lib.rs` | Re-export lists 107-113 and 116-120 follow the table [V]. |
| `src/capability_verify_tests.rs` | Delete `pq_required_rejects_classical_capability` (516-546) and `allow_classical_accepts_classical_capability` (548-578). Delete the standalone argument line `CapabilityCryptoFloor::AllowClassical,` at 142, 180, 252, 267, 335, 373, 388, 458, 473, 642, 666, 692, 717, 795, 857, 925, 981, 989, 1084, 1196, 1263; rename callees at 977, 985, 1259 [V]. |
| `tests/security_binding.rs` | Lines 8, 16-18, 115, 119-136, 206 [V]. |
| `tests/signed_lineage.rs` | Line 7 and the argument lines 169, 196 [V]. |
| `README.md`, `ARCHITECTURE.md` | README 23-24, ARCHITECTURE 32-33 [V]. |

### crates/kernel/chio-kernel-browser, chio-kernel-mobile, crates/sdk/chio-cpp-kernel-ffi

No exported wasm, UDL or C-header surface carries a floor [V]. Source edits only.

| Path | Change |
|---|---|
| `crates/kernel/chio-kernel-browser/src/pure.rs` | Import alias at line 10 follows the rename; delete argument lines 101, 117, 243, 256; delete 223-224; delete match arm 379-383; doc 214 [V]. |
| `crates/kernel/chio-kernel-browser/ARCHITECTURE.md` | Line 34. |
| `crates/kernel/chio-kernel-mobile/src/lib.rs` | Lines 90, 101 (imports), argument lines 442, 690, match arm 711-713, comment 417 [V]. |
| `crates/kernel/chio-kernel-mobile/ARCHITECTURE.md` | Line 32. |
| `crates/sdk/chio-cpp-kernel-ffi/src/lib.rs` | Lines 16, 23 (imports), argument lines 445, 626, match arm 641-643, comment 420-422 [V]. |
| `crates/sdk/chio-cpp-kernel-ffi/README.md`, `ARCHITECTURE.md` | README 65, ARCHITECTURE 51. |

### crates/kernel/chio-kernel

Decisions taken in this card: (D1) the `allowed_signing_algorithms` field of the threshold verification inputs is removed; (D2) `FrozenReceiptSigningIdentityV1::validate` is deleted and `new` is infallible; (D3) `src/kernel/tests/threshold_crypto_floor.rs` is renamed `threshold_verifiers.rs` and keeps its floor-agnostic tests and shared `Fixture`; (D4) `SharedSigningBackend` is deleted with its only constructor.

Files deleted whole:

| Path | Reference to remove |
|---|---|
| `src/boot.rs` (220 lines; every item exists for the self-quote gate) | `src/lib.rs:58-59` [V] |
| `src/kernel/signing_authority/forwarding_tests.rs` | `src/kernel/signing_authority.rs:6-8` [V] |
| `tests/hybrid_receipt_sign.rs`, `tests/compliance_certificate_hybrid.rs`, `tests/pq_key_load_after_self_quote.rs`, `tests/canonical_bytes_hybrid.rs` | `Cargo.toml:213-241` [V] |

Files edited:

| Path | Change |
|---|---|
| `Cargo.toml` | Delete 34-38 (comment and `pq = [..]`) and 213-242 (four `[[test]]` blocks with comments) [V]. No dependency changes. |
| `src/lib.rs` | Delete 58-59; delete the comment 226-231; 233-237 becomes `pub use receipt_support::{receipt_body_fields_coupled, scope_receipt_ids_for_current_thread, sign_receipt_body_with_backend, ReceiptCouplingExpectation, ReceiptIdScope};`; line 690 drop `HybridSigningConfig,` [V]. |
| `src/receipt_support/signing.rs` | Keep only `sign_receipt_body_with_backend` (81-138). Delete line 2; 4-79 (`KernelCryptoFloor`); 140-376 (`SignedHybridReceipt`, `sign_receipt_body_hybrid_canonical`); 378-405 (`KernelSigningBackendError`); 407-475 (both `kernel_signing_backend` variants) [V]. Rewrite the two tests in `mod borrowed_preimage_tests` (477-573) to call `sign_receipt_body_with_backend(body, &backend, PREIMAGE)` and assert `receipt.verify_signature(&kp.public_key())` is `Ok(true)`; the mismatch test keeps its message assertions ("content_hash mismatch", "WYSIWYS refused", lines 130-133). |
| `src/receipt_support/mod.rs` | 34-37 becomes `pub use signing::sign_receipt_body_with_backend;` [V]. |
| `src/kernel/mod.rs` | Line 102 drop `HybridSigningConfig,`; 145-147 becomes `pub(crate) use kernel_struct::{ReservedSiblingShare, RestartReservedHoldGate};`; 823-853 rename `LocalReceiptArtifact::verify_signature_with_floor` to `verify_signature(&self, trusted: &[chio_core::PublicKey]) -> Result<bool, KernelError>`, delete line 826, and call `.verify_signature(trusted_signer)` at 839 and 846 [V]. |
| `src/kernel/kernel_struct.rs` | Delete 324-362 (`HybridSigningConfig`), 364-378 (`capability_crypto_floor`), 380-394 (`receipt_crypto_floor`), field 677 [V]. |
| `src/kernel/construction.rs` | Delete line 385. The default path already builds the Ed25519 backend at 255-256 and 281-287 [V]. |
| `src/kernel/signing_authority.rs` | Line 4 becomes `use chio_core::crypto::SigningBackend;`; delete 6-8; delete field 13 and initializer 20; in `freeze_receipt_signing_identity` (36-50) lines 41-45 become `Ok(crate::tool_outcome::FrozenReceiptSigningIdentityV1::new(key))`; in `require_original_receipt_signer` delete 57-59; delete 73-132 (`with_hybrid_signing_backend`); in `receipt_signing_backend` (140-156) delete the floor block 145-154 and keep `signing_identity(backend)?;` as a statement; delete 158-162 (`receipt_signing_crypto_floor`) and 165-213 (`SharedSigningBackend`) [V]. |
| `src/kernel/signing_task.rs` | `reconfigured_with_backend` (447-459) loses its only non-test caller. Add `#[allow(dead_code)]` above line 449; the file already uses that pattern at 100, 158, 340, 409 and is `#[path]`-included by three integration tests [V]. |
| `src/kernel/validation.rs` | Delete 323-331 (`set_capability_crypto_floor`) [V]. |
| `src/kernel/validation/capability_evidence.rs` | Delete the floor argument at line 83 [V]. |
| `src/kernel/validation/portable.rs` | Line 109: call `evaluate_full_with_evidence`; delete the floor argument at 118 [V]. |
| `src/kernel/admission_coordinator/recovery_actor.rs` | Delete the match arm at line 35 [V]. |
| `src/kernel/error.rs` | Line 328: the payload of `ReceiptVerificationFailed` becomes `chio_core::Error` [V]. |
| `src/kernel/admission_coordinator/refusal.rs` | Replace the floor loop 521-528 with one `receipt.verify_signature(identity.public_key()).map_err(KernelError::ReceiptVerificationFailed)?` check that returns `Err(mismatch())` on `false` [V]. |
| `src/kernel/admission_coordinator/terminal.rs` | 697-717: one `receipt.verify_signature(signing_identity.public_key())` with the existing `DurableAdmission` error text [V]. |
| `src/kernel/admission_coordinator/terminal/compacted_replay.rs` | 151-165: one `receipt.verify_signature(&request.capability.issuer)`; `false` returns `KernelError::ReceiptVerificationFailed(chio_core::Error::SignatureVerificationFailed)` [V]. |
| `src/kernel/admission_coordinator/return_context/caller.rs` | Delete the `\|\| wire.receipt_signing_identity.validate().is_err()` line at 376 [V]. |
| `src/kernel/effect_obligation/recovery.rs` | 491-496: `.verify_signature(self.signing_identity.public_key())` [V]. |
| `src/kernel/effect_obligation.rs`, `src/kernel/kernel_drop_guard.rs`, `src/kernel/responses/receipt_persistence.rs`, `src/kernel/session_ops/protocol_refusal.rs`, `src/kernel/session_ops/reports.rs` | Delete the "boot signing floor" block in each: 534-544, 335-345, 113-122, 219-228, 83-92 [V]. |
| `src/kernel/governed_validation.rs` | Delete 627-629; 969-972 becomes `let signature_valid = parent_receipt.verify_signature(&trusted)?;` [V]. |
| `src/kernel/active_response_admission.rs` | Line 20 import; delete argument 617; drop the last parameter of `validate_active_response_submission` (691); delete the block 714-721 [V]. |
| `src/kernel/active_response_artifact.rs` | Delete the block 386-394 [V]. |
| `src/kernel/active_response_coordinator.rs`, `src/kernel/validation/cumulative.rs` | Delete the `allowed_signing_algorithms` initializer (911-913; 263-265) [V]. |
| `src/threshold_approval/verification.rs` | Line 15 import; delete the field at 32-34 and at 50, the initializer at 66, the block 259-266; 206-208 keeps only the `eligible` and integrity conditions [V]. |
| `src/kernel/threshold_issuance.rs` | Delete line 4; 45-60 becomes `pub(super) fn ensure_threshold_proposal_signer_ready(&self) -> Result<(), KernelError> { self.threshold_proposal_signing_key()?; Ok(()) }` [V]. |
| `src/tool_outcome/receipt_signing.rs` | Delete the `ReceiptCryptoFloor` import; the struct (10-13) becomes `{ public_key: PublicKey }`, keeping `deny_unknown_fields`; `pub(crate) fn new(public_key: PublicKey) -> Self`; delete `validate` (28-39) and `crypto_floor()` (45-47); in `supports_compacted_value_replay` delete line 69 only (the Ed25519 check at 70 stays); 96-101 becomes `&& receipt.verify_signature(&self.receipt_signing_identity.public_key).is_ok_and(\|valid\| valid)` [V]. |
| `src/tool_outcome.rs` | Delete the `validate()` call at line 592 [V]. |
| `src/admission_operation/retained_request.rs` | Delete the two three-line statements `...frozen_receipt_signing_identity.validate().map_err(..)?;` at 149-151 and 270-272 [V]. |
| `src/tool_outcome/test_support.rs` | 85-88 and 191-194: `FrozenReceiptSigningIdentityV1::new(key)`; delete field `receipt_crypto_floor` (128) and its destructure (145) [V]. |
| `src/compliance_certificate.rs` | Delete the body field `crypto_floor: String` (55-58), variants `CryptoFloorMismatch` (87-98) and `RejectedByCryptoFloor` (112-122), lines 143 and 146-151 in issue, 193 and 198-220 in verify, `signing_algorithm_label` (237-244), import line 30; narrow the import at 24-27. New signatures: `pub fn issue_session_compliance_certificate(body: SessionComplianceCertificateBody, backend: &dyn SigningBackend) -> Result<SessionComplianceCertificate, ComplianceCertificateError>` and `pub fn verify_session_compliance_certificate(cert: &SessionComplianceCertificate, expected_signer: &PublicKey) -> Result<(), ComplianceCertificateError>`. Verify keeps the signer pin (195-197) and `verify_wrapped` (223-232). Rewrite the module doc 1-22 [V]. |
| `src/compliance_certificate/tests.rs` | Delete 12, 17, 51, 56, 64; drop the floor argument at 21-26 and 31-35 [V]. |
| `src/kernel/tests.rs` | 235-236: the `mod` line follows the rename to `threshold_verifiers` [V]. |
| `src/kernel/tests/threshold_crypto_floor.rs` -> `src/kernel/tests/threshold_verifiers.rs` | Rename. `backend(seed)` returns `Box::new(Ed25519Backend::new(Keypair::from_seed(&[seed; 32])))`; `Fixture::new()` and `Fixture::with_grant(grant)` lose the two `bool` parameters; `verify_shared` and `verify_shared_with_resolver` lose `algorithms`; delete constants at 13-15 and helper `assert_tool_verification_denied` (25-34). Delete eight tests (section 7). Keep and adjust the rest [V]. |
| `src/kernel/tests/approval_reservation_cleanup.rs` | Line 3 import path; line 69 `Fixture::with_grant(grant)?` [V]. |
| `src/kernel/tests/boot_receipts.rs` | Delete imports 4-7, `QuoteVerifier` (34-42), `configure` (44-57), and every test listed in section 7. Keep `params`, `original_signing_body`, `classical_inline_and_channel_receipts_remain_identical` (delete line 93) and `boot_reconfiguration_preserves_channel_shutdown` (delete line 309) [V]. |
| `src/kernel/tests/execution_nonce/signing_authority.rs` | Delete 4, 11-73 (`AcceptedQuote`, `install_floor`, `admitted_capability`, `expected_algorithm`, `classical_only`); the four `*_under` helpers lose the `floor` parameter and take `let receipt_key = kernel.receipt_signing_public_key().unwrap();`; delete every `if floor.allows_hybrid()` block; keep the one test at 216-222; delete 224-240 [V]. |
| `src/kernel/tests/threshold_issuance.rs` | Delete 3-4, 6, 16-37, 112-131, the helpers at 425-451, 453-483, 502-515, and the tests in section 7. `classical_boot_preserves_canonical_proposal` reads the key with `fixture.kernel.receipt_signing_public_key()?` [V]. |
| `src/kernel/tests/session_reports.rs` | Delete 291-303 [V]. |
| `src/kernel/tests/capability_liveness.rs` | Delete 72-76 [V]. |
| `src/kernel/tests/capability_validation.rs` | Delete 39-69 [V]. |
| `src/kernel/tests/durable_admission/nonce_signing_identity.rs` | Delete 20-32 [V]. |
| `src/kernel/tests/durable_admission/signer_pins.rs` | Delete line 5; 29-32 and 36 call `verify_signature` [V]. |
| `src/kernel/tests/durable_admission/return_signing.rs` | Delete 127-146. In the codec test (148-218) delete 167-170 and mutation arm 2 with its expectation, renumber, loop `0..4`, and rename the test `raw_signing_identity_codec_rejects_missing_identity_and_wrong_schema` [V]. |
| `src/kernel/tests/durable_admission/return_signing/recovery_classification.rs` | In the test at 197-224 delete 201-216; 217-220 becomes `FrozenReceiptSigningIdentityV1::new(Keypair::generate().public_key())`; rename the test `replaced_retained_identity_stays_global_before_signer_comparison` [V]. |
| `src/admission_operation/retained_request/tests.rs` | Delete line 9; 52-53; in `retained_request_rejects_signer_substitution` keep only the `public_key` mutation; delete the test at 167-182 [V]. |
| `src/admission_operation/execution_nonce/coordinator_identity_tests.rs` | Delete 21-48 [V]. |
| `src/tool_outcome/security_release/context/tests.rs`, `src/tool_outcome_tests.rs`, `src/tool_outcome_tests/original_security_dispatch.rs` | `FrozenReceiptSigningIdentityV1::new(key)` at 73-76; 252-256; 61-64. In `tool_outcome_tests.rs` the golden at 520-521 loses the `crypto_floor` member [V]. |
| `src/tool_outcome_tests/original_security_dispatch/wire_shape.rs` | Delete line 61 [V]. |
| `tests/durable_admission_sqlite/recovery_sweep/authority_time.rs` | 69-71: `serde_json::json!({ "public_key": signer.public_key() })` [V]. |
| `src/execution_nonce.rs`, `src/kernel/nonce_admission.rs`, `src/approval/collector.rs` | Comment-only: 17-18; 92-93; 317 [V]. |
| `README.md`, `ARCHITECTURE.md` | README 67; ARCHITECTURE 118-119, 125-126 [V]. |

### crates/platform

| Path | Change |
|---|---|
| `chio-store-sqlite/Cargo.toml` | Delete line 17 [V]. |
| `chio-store-sqlite/src/receipt_store.rs` | Line 20: drop the floor import [V]. (A2 also edits this file at 2254-2256; A1 owns it.) |
| `chio-store-sqlite/src/receipt_store/support/receipt_verify.rs` | 99-106 and 133-140: `.verify_signature(&receipt.kernel_key)`, same `map_err` [V]. |
| `chio-store-sqlite/src/receipt_store/tests/bootstrap.rs` | Delete 136-155 [V]. |
| `chio-store-sqlite/src/receipt_store/tests/support.rs` | Delete 18-19 and 132-191 [V]. |
| `chio-store-sqlite/src/admission_operation_store_tests/factor_assignment.rs` | Lines 7, 51, 197, 233 [V]. |
| `chio-store-sqlite/src/admission_operation_store_tests/retained_request.rs` | 111-113: drop the `crypto_floor` member [V]. |
| `chio-store-sqlite/tests/execution_nonce_caller_execution.rs` | Delete 326-329 [V]. |
| `chio-store-sqlite/tests/execution_nonce_caller_execution/signing_identity.rs` | Delete the file. |
| `chio-store-sqlite/tests/execution_nonce_caller_execution/dispatch_context.rs` | Delete 82-85 [V]. |
| `chio-store-sqlite/tests/execution_nonce_kernel_lifecycle.rs` | Delete 4-6 [V]. |
| `chio-store-sqlite/tests/execution_nonce_kernel_lifecycle/signing_identity.rs` | Delete the file. |
| `chio-store-sqlite/tests/execution_nonce_kernel_lifecycle/support.rs` | Delete field 67, initializers 106 and 137, the block 189-198, `AcceptedSigningQuote` 387-399; 155-167 becomes `let authority_key = self.signer.public_key();` [V]. |
| `chio-store-sqlite/README.md` | Line 59. |
| `chio-control-plane/Cargo.toml` | Delete line 21 [V]. |
| `chio-control-plane/src/durable_admission/payload_maintenance_tests.rs` | Delete 1-4 [V]. |
| `chio-control-plane/src/durable_admission/payload_maintenance_tests/signing.rs` | Delete the file. |
| `chio-control-plane/src/evidence_export/tests.rs`, `src/evidence_export/tests/http_receipts.rs` | Line 6; 41-43 [V]. |
| `chio-control-plane/src/security/adapters/tests/native_flow/support/capture/output.rs`, `.../output/return_binding.rs` | Delete 141-144; 64-65 [V]. |
| `chio-control-plane/src/trust_control/finding_verified_fix_signing_tests.rs` | Delete 74-86 [V]. |
| `chio-control-plane/src/trust_control/service_runtime/router_tests/recovery_rpc_tests/retained_requests.rs` | Line 45: drop the `crypto_floor` member [V]. |
| `chio-control-plane/ARCHITECTURE.md`, `README.md` | 169-170; 69. |
| `chio-http-core/src/receipt.rs` | Line 9 import; 380-386 `.verify_signature(&self.kernel_key)`; in the test at 701-718 the expected text at 714 loses the words `receipt cryptographic verification failed: ` [V]. |

### crates/economy/chio-credit

No `pq` feature exists in any manifest under `crates/economy` or `crates/observability` [V]. The floor usage is here.

| Path | Change |
|---|---|
| `src/receivable_iou.rs` | Delete line 8; `ReceivableIouCryptoFloor` (57-83); the `crypto_floor` field, parameter, initializer and getter of `ReceivableIouReceiptTrust` (88, 93, 105, 114-117) and `ReceivableIouIssuerTrust` (131, 139, 147, 166-169); the condition at 581; 844-846 `.verify_signature(&receipt.kernel_key)` [V]. |
| `src/factor/claim.rs` | Delete preimage members at 28 and 36 and initializers 117, 124 [V]. **This changes every claim-trust `configuration_digest`.** No fixture pins one [V]. |
| `src/local_account.rs`, `src/lib.rs` | 29, 63-66, 79-82; `lib.rs:44` [V]. |
| `tests/factor_claim.rs`, `tests/factor_claim_support/mod.rs`, `tests/receivable_iou.rs` | Drop imports and floor arguments (lines listed in the inventory: `factor_claim.rs` 5, 14, 155-450; `mod.rs` 10, 36, 185, 232; `receivable_iou.rs` 8, 28, 351, 473-1015). In `receivable_iou.rs` delete 785-807 and 810-832 and rename the test `v2_rejects_payee_substitution_and_paid_receipts` [V]. |
| `ARCHITECTURE.md` | 64, 94. |

### crates/tooling, crates/guards, crates/trust, crates/protocol, crates/observability

| Path | Change |
|---|---|
| `crates/tooling/chio-conformance/tests/threats/pq_signature_downgrade.rs` | Delete the file. |
| `crates/tooling/chio-conformance/tests/threats.rs` | Delete line 18 and 59-60 [V]. |
| `crates/tooling/chio-conformance/tests/threats/mod.rs` | Generated by `chio-spec-codegen`; line 30 goes on regeneration [V]. |
| `crates/tooling/chio-conformance/tests/threats/tee_quote_forgery.rs` | Delete the tuple at 79-82 that pins `pq_key_load_after_self_quote.rs` [V]. |
| `crates/tooling/chio-conformance/tests/threats/capability_token_theft.rs` | Import 52, 57; four calls at 137-143, 186-193, 229-235, 262-268 become `verify_capability_with_budgets(..)` without the floor argument; comments and panic strings [V]. |
| `crates/tooling/chio-conformance/tests/threats/delegation_chain_abuse.rs` | Imports 24, 30; calls at 127-133, 168-174 use `verify_capability_with_budgets`; calls at 208, 251, 289, 323 use `verify_capability_with_trusted`; comments and panic strings [V]. |
| `crates/tooling/chio-conformance/tests/hot_path_enforcement.rs` | Line 10; argument lines 473, 566, 634 [V]. |
| `crates/tooling/chio-conformance/tests/attenuation_witness_rejects_inflated_parent_scope.rs` | Lines 11, 19, 26; calls at 112, 176 use `verify_capability_with_trust_root` [V]. |
| `crates/tooling/chio-conformance/tests/budget_split_cross_hop_rejects_amplification.rs`, `tests/budget_split_rejects_oversubscribed_siblings.rs` | Imports and calls follow the rename table (lines 20, 31, 139, 186, 196; 9, 15, 23, 161, 171) [V]. |
| `crates/tooling/chio-conformance/Cargo.toml` | Comments 136-140 name old functions; reword. |
| `crates/tooling/chio-bundle-verify/Cargo.toml` | Delete 31-33 [V]. |
| `crates/tooling/chio-bundle-verify/src/verify.rs` | Line 19; three call sites 514-520, 603-610, 817-823 use `.verify_signature(&record.receipt.kernel_key)` [V]. |
| `crates/tooling/chio-bundle-verify/tests/hybrid.rs` | Delete the file. |
| `crates/guards/chio-guard-registry/Cargo.toml` | Delete 21-26 and 28-31 [V]. |
| `crates/guards/chio-guard-registry/tests/cosign_under_crypto_floor.rs` | Delete the file. |
| `crates/guards/chio-guard-registry/ARCHITECTURE.md`, `README.md` | 92-94; 36. |
| `crates/trust/chio-attest-verify/Cargo.toml` | Delete line 38 (`fips204`), 46 (`pq`), 60-67 and 69-76 (two `[[test]]` blocks) [V]. |
| `crates/trust/chio-attest-verify/tests/migration.rs`, `tests/v318_migration.rs`, `tests/fixtures/migration/key_roll_state.json`, `tests/fixtures/v318/receipt_bundle.json` | Delete all four. Neither test calls `chio_attest_verify` [V]. |
| `crates/trust/chio-attest-verify/README.md`, `ARCHITECTURE.md` | 31; 79. |
| `crates/trust/chio-custody-hw/Cargo.toml` | Reword the description at line 3; delete 27-33 [V]. |
| `crates/trust/chio-custody-hw/tests/mint_signed.rs` | Delete `mod hybrid` (226-281); reword 1, 15-18, 79 [V]. |
| `crates/trust/chio-custody-hw/src/issuer.rs`, `src/mint.rs`, `src/lib.rs`, `src/capability.rs`, `tests/end_to_end.rs`, `README.md` | Doc-only: remove the floor and hybrid wording (`issuer.rs:90-94,160-161`, `mint.rs:8-14`, `lib.rs:6-7`, `capability.rs:5,21-22`, `end_to_end.rs:5`, `README.md:51`) [V]. |
| `crates/trust/chio-federation/Cargo.toml` | Delete line 16 [V]. |
| `crates/trust/chio-federation/tests/trust_establishment.rs` | Delete 440-480 (`handshake_accepts_hybrid_signing_backend`) [V]. |
| `crates/trust/chio-federation/README.md` | Line 37. |
| `crates/trust/chio-tee/Cargo.toml` | Delete 13-16 (comment and `fips = ["chio-core/fips"]`) [V]. |
| `crates/trust/chio-tee/README.md`, `ARCHITECTURE.md` | 32; 82-83. |
| `crates/protocol/chio-ag-ui-proxy/src/proxy/core.rs` | Line 4 import; delete the argument at 211 [V]. |
| `crates/protocol/chio-ag-ui-proxy/src/proxy/helpers.rs` | Delete the match arm at line 12 [V]. |
| `crates/protocol/chio-mcp-remote/src/remote_mcp/hosted_tests/protocol_refusal/projection_original.rs` | 364-366: drop the `crypto_floor` member [V]. |
| `crates/observability/chio-siem/tests/alerting_dispatch/authentication.rs` | Delete the `#[ignore]`d test `pinned_p256_receipt_pages` (attribute at line 292, function at 293 up to the test at 317); the attribute names `--features chio-core/fips`. Keep `P256_PIN` (262), `P256_RECEIPT` (263) if `nonverifying_p256_signature_never_pages` (317) still uses them, and keep that test [V]. |

### Schema, codegen and SDK generated files (WS5 reviews)

| Path | Change |
|---|---|
| `spec/schemas/signed-artifact-examples/chio.session-compliance-certificate.v1/captured-1.json` | Hand edit: delete line 3, `"crypto_floor": "allow_classical"`. It is an unsigned body example; its only reader validates it against the schema [V]. |
| `spec/schemas/chio-wire/v1/kernel/session-compliance-certificate.schema.json`, `spec/schemas/registry.json`, `spec/schemas/MANIFEST.sha256`, `spec/schemas/chio-wire/v1/README.md` | Regenerated by `python3 scripts/gen-signed-artifact-schemas.py` [V]. |
| `sdks/python/chio-sdk-python/src/chio_sdk/_generated/kernel/session_compliance_certificate_schema.py`, `sdks/typescript/packages/conformance/src/_generated/index.ts`, `sdks/go/chio-go-http/types.go` | Regenerated by `make codegen`. Expected diff: the `crypto_floor` member only (`.py:22`, `index.ts:9728`, `types.go:14634`) [V]. |

### Threat model (WS7 reviews)

| Path | Change |
|---|---|
| `spec/security/chio-threat-model.v1.json` | Delete the row at 405-437; remove the citation of `pq_key_load_after_self_quote.rs` at 469 [V]. |
| `audits/evidence/threats/pq_signature_downgrade.json` | Delete the file. |
| `spec/security/coverage.yaml` | Delete the row at 77-86; fix line 99 [V]. |
| `spec/SECURITY.md` | Delete the table row at line 64. Replace the body of section 2.13 (463-496) with one sentence saying the row was removed with the floors; keep the heading so 2.14 to 2.20 are not renumbered [V]. |
| `docs/security/threat-coverage.md` | Regenerated by `cargo run -p chio-spec-codegen -- --threat-model-doc` [V]. |
| `scripts/triage-threat-rows.sh` | Lines 18 and 26 name a deleted function and the deleted row; remove both entries [V]. |

### CI, contract checks, formal (WS7 reviews)

| Path | Change |
|---|---|
| `.github/workflows/chio-tee-fips.yml` | Keep the three job ids (`threshold-crypto-floor`, `session-reports`, `fips-smoke`); the contract check requires that exact set [V `scripts/check-security-ci-contract.py:5792-5836`]. Drop `--features pq` from the steps at 84, 115, 502, 512, 578, 605; at 523 `--features pq,finding-market` becomes `--features finding-market`; at 695 and 741 drop `--features fips`; at 84 the filter becomes `--lib threshold_verifiers`; delete the second build (line 738) of the step at 733. Prune every exact test-name list to the tests that still exist: the lists at 100-113, 122-182, 531-550, 590-602, and delete lines 728-729 from the `crypto_wire_bounds` list [V]. |
| `.github/workflows/README.md` | Lines 174-175 name three deleted pq-gated targets. |
| `scripts/check-security-ci-contract.py` | `EXPECTED_NONCE_FIPS_JOBS` (5642-5646): three new job hashes. `EXPECTED_CARGO_LOCK_SHA256` (103-105): new digest. Computed by the build lane (section 8) [V]. |
| `deploy/docker/Dockerfile.security-evidence-runner` | Line 88: the same new `Cargo.lock` digest [V]. |
| `scripts/check-flow-security.sh` | Delete the two entries for `completed_replay_does_not_weaken_the_current_crypto_floor` (898, 950); rename the two entries at 901 and 953 to the new codec test name; fix the expected counts [V]. |
| `scripts/negative-assertions-baseline.txt` | Delete lines 142 and 143 [V]. |
| `scripts/check-signing-exemptions.py`, `scripts/tests/check-signing-exemptions.test.py` | Delete the `pq.rs` / `pq-kat` clause (226-263) and its two tests (118-130) [V]. |
| `formal/proof-manifest.toml` | Remove the symbol `FrozenReceiptSigningIdentityV1::crypto_floor` (entry 1904-1922, lines 1911, 1920); every other mirror hash that drifts is re-blessed by the build lane [V]. |
| `xtask/src/formal_mirrors/dispatch_anchors.rs` | Line 718: remove the same symbol [V]. |
| `xtask/src/signed_fixtures.rs` | Delete the step "attestation v318 migration fixture" (769-794) and the closed-set entry for `crates/core/chio-core/tests/fixtures/pq/**` (1024-1030) [V]. (A4 also edits this file; A1 owns the two deletions.) |
| `docs/formal/COVERAGE.md` | Regenerated last by `cargo xtask gen proof-coverage` [V]. |
| `Cargo.toml` | Delete line 416, the `fips204` workspace dependency [V]. |
| `Cargo.lock`, `deploy/docker/chio-workspace/Cargo.toml`, `deploy/docker/chio-workspace/Cargo.lock`, `deploy/docker/proof-room-workspace/Cargo.toml`, `deploy/docker/proof-room-workspace/Cargo.lock` | Regenerated (section 8) [V]. |

## 4. Plan corrections that apply

- Master plan section 6, A1 row: all of its "same PR" items are in this card. "`pq` features in WS6's crates": none exists on main [V]; the economy floor usage is in `chio-credit` and is covered.
- Section 4, "Attested key release": the self-quote gate is removed with no replacement. `src/boot.rs` is deleted whole.
- Section 3.1: `SigningAlgorithm`, `SigningBackend` and `Ed25519Backend` are deleted in wave 1, not here. Main keeps them.
- `ASSUMPTIONS.md` KAT finding: the `pq-kat` signer used `Sign_internal`. It is deleted here and not replaced; A6 builds the new one.
- Orchestrator ruling: A1 owns every file A1 and A2 both touch, and A2 never edits `chio-core-types/src/crypto.rs`. Steward ruling 2026-12-11: A1 adds `impl SigningBackend for Keypair`.

## 5. Dependencies and overlaps

- **Must merge first:** A0 (the tracking issue cited in section 7).
- **A1b** branches from `pq/a1a`.
- **A2** needs `impl SigningBackend for Keypair` from this card. Shared files, all owned by A1: `crates/core/chio-core/Cargo.toml`, `crates/platform/chio-store-sqlite/src/receipt_store.rs`. A2's other flagged files (`crates/products/chio-cli/Cargo.toml`, `crates/products/chio-cli/src/cli/replay/validate.rs`, `crates/trust/chio-federation-transport-iroh/src/lanes/bilateral.rs`) are not edited by A1a; `chio-cli/Cargo.toml` has no `pq`, `fips` or hybrid text on main [V].
- **A4** shares `xtask/src/signed_fixtures.rs`; A1 owns the two deletions.
- **A5** observes the features this card removes; whichever of A1a and A5 merges second reruns A5's `--print` commands.
- **A6** also edits root `Cargo.toml`, `Cargo.lock`, the two `deploy/docker/*-workspace` manifests and locks, and the `Cargo.lock` digest in `scripts/check-security-ci-contract.py` and `deploy/docker/Dockerfile.security-evidence-runner`. Whichever merges second regenerates those.
- **A3** edits schema files under `spec/schemas`; the only schema this card changes is the session compliance certificate.

## 6. Must not change

- Ed25519 signing and verification, the 88-byte wrapper v1, every key and signature encoding, every schema id.
- `SigningAlgorithm` and its four variants, `Error::SignatureAlgorithmMismatch` (it is C-ABI error code 31), `PublicKey` / `Signature` constructors and parsers, `crypto/wire.rs`, `crypto/encoding.rs`, `crypto/wrapper.rs`, the Kani harness sources, `tests/bindings/vectors/**`, hand-written SDK code. All of that is A1b or the cutover.
- `pq_identity_regexps` in `crates/trust/chio-attest-verify/src/policy.rs` and its schema: a field of the signed tenant policy, not on the A1 list.
- The free-form signing labels in `chio-weights` and `chio-lineage`.
- Spec prose other than the two `spec/SECURITY.md` edits: `spec/PROTOCOL.md`, `spec/ietf/**`, `spec/CHIO_*.md`, `docs/**`. Wave 9 rewrites them. No gate reads them against code [V].
- `supply-chain/**` and `deny.toml` (WS7 and A6).
- Signed wire shapes other than the three named: the certificate body, `FrozenReceiptSigningIdentityV1` (loses `crypto_floor`; `deny_unknown_fields` then rejects old persisted rows, and no reader for them is added), and the `chio-credit` claim-trust preimage.

## 7. Tests

**Add**

- `crates/core/chio-core-types/src/crypto.rs`, `mod tests`: `keypair_is_a_signing_backend` (a `&Keypair` coerces to `&dyn SigningBackend`; `sign_wrapped` through the trait verifies under `kp.public_key()`; `SigningBackend::public_key(&kp)` equals `kp.public_key()`).
- `crates/kernel/chio-kernel/src/receipt_support/signing.rs`: the two rewritten tests in `mod borrowed_preimage_tests` keep their names.
- `crates/kernel/chio-kernel/src/compliance_certificate/tests.rs`: add `certificate_body_with_crypto_floor_member_changes_signed_bytes_and_fails` (a certificate whose serialized body gains a `crypto_floor` member does not verify).

**Delete.** No deleted file matches the guard in `scripts/check-regression-tests.sh` (`regression_*.rs` paths only [V]). The house rule still applies: the PR body carries one line per file below in the form `refs #2054 <path>`.

- #2054 `crates/core/chio-core-types/tests/capability_hybrid.rs`
- #2054 `crates/core/chio-core-types/tests/hybrid_bitflip.rs`
- #2054 `crates/core/chio-core/tests/pq_kats.rs`
- #2054 `crates/core/chio-core/tests/hybrid_canonical_roundtrip.rs`
- #2054 `crates/guards/chio-policy/tests/crypto_floor_load.rs`
- #2054 `crates/kernel/chio-kernel/src/kernel/signing_authority/forwarding_tests.rs`
- #2054 `crates/kernel/chio-kernel/tests/hybrid_receipt_sign.rs`
- #2054 `crates/kernel/chio-kernel/tests/compliance_certificate_hybrid.rs`
- #2054 `crates/kernel/chio-kernel/tests/pq_key_load_after_self_quote.rs`
- #2054 `crates/kernel/chio-kernel/tests/canonical_bytes_hybrid.rs`
- #2054 `crates/platform/chio-store-sqlite/tests/execution_nonce_caller_execution/signing_identity.rs`
- #2054 `crates/platform/chio-store-sqlite/tests/execution_nonce_kernel_lifecycle/signing_identity.rs`
- #2054 `crates/platform/chio-control-plane/src/durable_admission/payload_maintenance_tests/signing.rs`
- #2054 `crates/tooling/chio-bundle-verify/tests/hybrid.rs`
- #2054 `crates/tooling/chio-conformance/tests/threats/pq_signature_downgrade.rs`
- #2054 `crates/guards/chio-guard-registry/tests/cosign_under_crypto_floor.rs`
- #2054 `crates/trust/chio-attest-verify/tests/migration.rs`
- #2054 `crates/trust/chio-attest-verify/tests/v318_migration.rs`

Single tests deleted inside files that stay (each also covered by #2054 in the PR body, by file):

- `chio-core-types/src/capability/tests.rs`: `capability_token_p256_round_trip`, `capability_token_p384_round_trip`, `capability_token_p256_tampered_body_fails`, `governed_approval_token_p256_verifies`, `bac573_capability_token_verify_with_floor_at_folds_time_and_floor`, `bac573_capability_token_verify_with_floor_at_bad_signature_fails_first`.
- `chio-core-types/src/receipt/tests.rs`: `receipt_floor_rejects_ed25519_under_pq_required`, `receipt_floor_accepts_ed25519_under_allow_classical`, `receipt_floor_accepts_hybrid_under_pq_required`, `receipt_floor_rejects_hybrid_under_allow_classical`, `receipt_signs_and_verifies_under_p256_backend`.
- `chio-core-types/tests/signing_wrapper_negatives.rs`: `hybrid_wrapped_signature_verifies`, `stripped_hybrid_rejects`, `mldsa_nonempty_context_rejects`. `tests/wire_protocol_schema.rs`: `capability_token_schema_accepts_live_hybrid_wire_values`. `tests/crypto_wire_bounds.rs`: the two backend round-trip tests.
- `chio-kernel-core/src/capability_verify_tests.rs`: `pq_required_rejects_classical_capability`, `allow_classical_accepts_classical_capability`.
- `chio-kernel/src/kernel/tests/threshold_verifiers.rs`: `tool_threshold_verifier_enforces_pq_floor_independently`, `pq_capability_cannot_authorize_classical_threshold_votes`, `shared_threshold_verifier_rejects_classical_proposal_with_hybrid_votes`, `tool_threshold_verifier_rejects_classical_proposal_with_hybrid_votes`, `all_hybrid_threshold_artifacts_preserve_replay_identity_under_pq_floor`, `algorithm_allowlist_matches_floor_semantics`, `empty_algorithm_allowlist_denies`, `allow_classical_rejects_hybrid_threshold_artifacts`.
- `chio-kernel/src/kernel/tests/boot_receipts.rs`: `session_reports_use_boot_selected_hybrid_authority`, `hybrid_inline_receipt_uses_boot_verified_authority`, `hybrid_channel_receipt_uses_boot_verified_authority`, `hybrid_durable_dispatch_and_replay_retain_original_receipt`, `pq_required_capability_dispatch_produces_pq_receipt`, `pq_boot_denial_is_signed_without_dispatch`, `hybrid_inline_signer_refuses_changed_content`, `hybrid_channel_and_budget_fallback_refuse_changed_content`, `hybrid_budget_fallback_preserves_authority_and_byte_identity`, `hybrid_channel_refuses_stale_classical_identity`, `dropped_boot_handle_preserves_receipt_authority_without_issuer_trust`, `retained_hybrid_receipt_requires_original_authority_without_redispatch`, `hybrid_full_queue_fallback_uses_same_authority`, `failed_boot_quote_preserves_running_receipt_signer`, `failed_receipt_signing_recovers_tool_outcome_without_redispatch`, `capability_only_floor_setter_does_not_reconfigure_receipt_authority`, `hybrid_boot_preserves_separate_pool_receipt_authority`, `pq_boot_refuses_classical_pool_authority_without_substitution`.
- `chio-kernel/src/kernel/tests/threshold_issuance.rs`: `hybrid_signing_config_debug_omits_seed`, `installed_hybrid_backend_signs_cumulative_proposal`, `pq_required_proposal_uses_the_boot_verified_authority`, `hybrid_proposal_dispatches_and_replays_once`, `returned_backend_drop_keeps_installed_authority`, `failed_boot_reconfiguration_preserves_previous_authority_and_floor`, `missing_seed_preserves_previous_authority_and_floor`, `incompatible_installed_signer_denies_without_publishing_proposal`, `pending_retry_rechecks_crypto_floor_without_reissuing_proposal`, `reconstructed_kernel_preserves_pending_hybrid_artifact_and_dispatch_identity`, `reconstructed_kernel_without_signer_refuses_retained_hybrid_proposal`, `rotated_authority_does_not_resign_retained_proposal`, `pq_capability_without_boot_signer_cannot_publish_classical_proposal`.
- `chio-kernel`, others: `report_refuses_classical_signer_below_boot_floor`, `kernel_rejects_classical_capability_under_pq_required_floor`, `durable_nonce_identity_below_floor_refuses_attachment`, `completed_replay_does_not_weaken_the_current_crypto_floor`, `retained_request_rejects_signer_below_its_floor`, `durable_nonce_identity_distinguishes_pq_components`, and the two tests at `execution_nonce/signing_authority.rs:224-240`.
- `chio-store-sqlite`: `receipt_verify_accepts_hybrid_receipts_for_persistence`. `chio-control-plane`: `hybrid_production_backend_signs_hybrid_receipts_and_nonces`. `chio-custody-hw`: the tests in `mod hybrid`. `chio-federation`: `handshake_accepts_hybrid_signing_backend`. `chio-siem`: `pinned_p256_receipt_pages`. `chio-policy`: the inline tests of `crypto_floor.rs`.

## 8. Acceptance evidence

Run by the build lane on workstation2, on `pq/a1a`.

**Regeneration, in this order, committed to the branch by the build lane** (this card authorises these regenerations):

1. `cargo metadata --format-version 1 > /dev/null` to refresh `Cargo.lock` (it must lose `fips204` and nothing else); then `bash deploy/docker/chio-workspace/regenerate.sh` and `bash deploy/docker/chio-workspace/regenerate.sh --proof-room`.
2. `python3 scripts/gen-signed-artifact-schemas.py`, then `make codegen`.
3. `cargo run -p chio-spec-codegen -- --threat-model-doc`.
4. `cargo xtask check formal-mirrors --bless`.
5. New constants in `scripts/check-security-ci-contract.py`: each job hash is `sha256(json.dumps(jobs[id], sort_keys=True, separators=(",",":")))` over `yaml.load(text, Loader=yaml.BaseLoader)` of the workflow; the lock digest is `sha256sum Cargo.lock`. Write the same lock digest to `deploy/docker/Dockerfile.security-evidence-runner:88`.
6. `cargo xtask gen proof-coverage` (last; it hashes the lock, the manifest and the list of `.rs` files).

**Must print nothing:**

```
git grep -nE 'CryptoFloor|crypto_floor|allow_classical|allow_hybrid|pq_required|AllowClassical|AllowHybrid|PqRequired|FloorVerifyError|accepts_hybrid|ACCEPTS_HYBRID' HEAD -- crates xtask scripts sdks spec/schemas spec/security formal/proof-manifest.toml .github
git grep -nE 'HybridBackend|MlDsa65Backend|P256Backend|P384Backend|HybridSigningConfig|with_hybrid_signing_backend|kernel_signing_backend|sign_receipt_body_hybrid_canonical|KernelSelfQuote|fips204' HEAD -- crates xtask Cargo.toml Cargo.lock deploy/docker
git grep -nE '^(pq|pq-kat|fips) *=' HEAD -- '*Cargo.toml'
git grep -nE 'feature *= *"(pq|pq-kat|fips)"' HEAD -- crates
git grep -nE '/(pq|pq-kat|fips)"|--features [a-z,-]*(pq|fips)' HEAD -- crates xtask .github
git grep -n 'pq_signature_downgrade' HEAD -- crates spec/security scripts audits docs/security/threat-coverage.md
git grep -n 'cryptographic verification failed' HEAD -- crates
git ls-files crates/kernel/chio-kernel/src/boot.rs crates/core/chio-core-types/src/pq.rs
```

**Must pass:**

```
cargo check --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --locked -p chio-core-types --no-default-features --lib --target wasm32-unknown-unknown
cargo test --locked -p chio-core-types -p chio-core -p chio-policy -p chio-kernel-core -p chio-kernel-browser -p chio-kernel-mobile -p chio-cpp-kernel-ffi
cargo test --locked -p chio-kernel --features finding-market
cargo test --locked -p chio-store-sqlite -p chio-control-plane -p chio-http-core -p chio-credit
cargo test --locked -p chio-conformance -p chio-bundle-verify -p chio-guard-registry -p chio-attest-verify -p chio-custody-hw -p chio-federation -p chio-tee -p chio-ag-ui-proxy -p chio-mcp-remote -p chio-siem
python3 scripts/check-security-ci-contract.py
python3 scripts/tests/check-fips-ci-contract.test.py
python3 scripts/check-negative-assertions.py
python3 scripts/check-signing-exemptions.py && python3 scripts/tests/check-signing-exemptions.test.py
python3 scripts/gen-signed-artifact-schemas.py --check && bash scripts/check-chio-schema-registry.sh
make codegen-check
bash scripts/check-threat-coverage.sh
cargo xtask check formal-mirrors
bash deploy/docker/chio-workspace/regenerate.sh --check && bash deploy/docker/chio-workspace/regenerate.sh --check --proof-room
bash scripts/check-regression-tests.sh
```

Then every step of the edited `.github/workflows/chio-tee-fips.yml`, run as written. Each exact-inventory step must report listed equal to expected; if a name list is off, the step output names the difference and the list is corrected to match the surviving tests, never the reverse. After all of the above, `git status --porcelain` is empty and `git diff --exit-code` passes after rerunning regeneration step 6.

The four required CI contexts are green on the PR.

## 9. Unverified

- Nothing was compiled. Unused imports, `mut` bindings and helper functions left behind in the heavily cut test files (`boot_receipts.rs`, `threshold_issuance.rs`, `threshold_verifiers.rs`, `execution_nonce/signing_authority.rs`, `payload_maintenance_tests.rs`) are expected findings of the first clippy run.
- Whether `P256_PIN` and `P256_RECEIPT` in the `chio-siem` test file are still used after `pinned_p256_receipt_pages` is deleted.
- The exact surviving names in the five workflow inventories and in `scripts/check-flow-security.sh`; the card gives the deletions, the lane confirms the lists.
- Whether `scripts/tests/check-fips-ci-contract.test.py` needs an edit. It asserts more than 25 cargo steps; this card removes none (29 today, counted by the inventory pass), so no edit is expected.
- Whether any Kani pin (`scripts/check-kani-crypto-scope.py`, `scripts/check-kani-function-bound.py`, `formal/rust-verification/crypto-proof-scope.toml`) hashes `crypto.rs` or a file this card edits. The inventory found pins on `crypto/encoding.rs` line numbers and on two attest-verify harness files, none of which this card edits. If a pin fails only because of this card's edits, it is re-pinned in this PR and the WS7 reviewer signs it off.
- Whether the enterprise-hardening "adversarial evidence" job accepts a `Cargo.lock` that differs from the authorised image's lock (`vars.CHIO_AUTHORIZED_SECURITY_SOURCE_SHA`).
- Whether all generated Python files change (a shared header hash) or only the certificate file. The acceptance check is `make codegen-check`, which does not depend on the answer.
- Whether `cargo vet` accepts the now-unused `[[audits.fips204]]` in `supply-chain/audits.toml` (left in place; A6 and WS7 own that folder).
- That the plain verifiers reject exactly what the `AllowClassical` / `AllowHybrid` floor paths rejected for Ed25519 inputs. Read: both run `ensure_pinned_signer`, schema validation and `verify_wrapped`, and `verify_message` (`crypto.rs:1035-1049`) performs the algorithm-mismatch check [V]. Not run.
- Hard-coded digests derived from the bytes of `FrozenReceiptSigningIdentityV1` or the `chio-credit` claim-trust preimage. The literal fixtures found are listed in section 3; a digest pinned elsewhere would surface as a test failure.
- The script invocations in section 8 are written without arguments; where `ci.yml` passes arguments (lines 190, 193, 236-237, 286-288, 299, 308-314, 353), the lane uses the `ci.yml` form.
- `crates/core/chio-core/Cargo.toml:37` is `ed25519-dalek = { workspace = true }` [V]; that nothing in the crate uses it comes from the A2 card.

## 10. Steward notes at release (2026-12-11)

- Released to the worker pool on the steward's review; the card author had not yet reported it final. The steward read sections 1, 2 and 4 to 9 in full and the rules and first rows of section 3; the remaining rows of section 3 were not checked line by line against `origin/main`.
- If `pq/a4` has merged when the lane runs, also run `cargo xtask gen signed-fixtures --check` and regenerate with A4's tool if it reports drift caused by this card.
- If `pq/a3` has merged, also run `python3 -I scripts/check-schema-encodings.py --check`. This card does not edit the encodings table at `spec/schemas/crypto-encodings.v1.schema.json`.
- Branches in flight that touch the same crates: `pq/a8c` (entropy sites in `chio-kernel` and others) and `pq/a4` (`xtask`). Whichever merges second rebases; A1a owns its two deletions in `xtask/src/signed_fixtures.rs`.
- Interaction with A6: A6 adds `fips204` as a dev-dependency of the new crate `crates/tooling/chio-pq-crosscheck`. If `pq/a6` has merged first, the `fips204` term of the second "must print nothing" command applies to every path except `crates/tooling/chio-pq-crosscheck`, `Cargo.lock` and the two `deploy/docker/*-workspace/Cargo.lock` files, and `Cargo.lock` keeps its `fips204` entry. The workspace dependency line in root `Cargo.toml` is still deleted.
- **A1b is cancelled (chio-lead, 2026-12-11).** The P-256, P-384 and hybrid key and signature forms stay on main until wave 1. Condition on this card: they must be fail-closed, parsed and never verified. Add three tests to `crates/core/chio-core-types/src/crypto.rs`, `mod tests`, one per form, each building a well-formed key and signature of that form with the constructors that remain (`PublicKey::from_p256_sec1` with `Signature::from_p256_der`, the P-384 pair, and `from_hybrid_parts` for both) and asserting that `verify` and `verify_wrapped` refuse it (return `Ok(false)` or an error, never `Ok(true)`): `p256_form_parses_and_never_verifies`, `p384_form_parses_and_never_verifies`, `hybrid_form_parses_and_never_verifies`. The P-256 and P-384 cases use a real ECDSA signature over the message made in the test with the `p256` / `p384` crates if they are already dev-dependencies of the crate; if not, a structurally valid DER signature is enough and the test says so in a comment. If any of the three verifies, stop and report: that is a defect in this card.
- With A1b cancelled, A2 alone edits `crates/products/chio-cli/src/cli/replay/validate.rs` and `crates/trust/chio-federation-transport-iroh/src/lanes/bilateral.rs`.
- Card errors found by the worker (2026-12-12), both corrected here. (1) The added certificate test cannot be named with `crypto_floor`, since the first "must print nothing" grep would match it. It is `certificate_body_with_an_extra_member_changes_signed_bytes_and_fails`, injecting a member named `signing_policy`, and `SessionComplianceCertificateBody` gains `#[serde(deny_unknown_fields)]` (its schema already has `additionalProperties: false`). (2) The third grep must not reach vendored code: read it as `git grep -nE '^(pq|pq-kat|fips) *=' HEAD -- '*Cargo.toml' ':!third_party'`. `third_party/aws-lc-rs-chio/Cargo.toml` keeps its upstream `fips` feature.

## Tests added for the security-properties page (steward, 2026-12-12)

Row numbers are those of `security-properties-tests.md` in this folder.

- Row 5 moved out of this card (lead, 2026-12-12: a1a is review-clean and on the critical path, so it is not reopened). The test is in `a1c-floor-member-refusal-test.md`.

## Reconciliation at the 39-role checkpoint

Commit `09a347e4fc` removed the floor from the Rust certificate body and captured example. At `f666cc93d0` the generated kernel schema still requires it. Rendering that entry alone against its pinned example removes only the required member and property for `crypto_floor` (SHA-256 `4545ab35b5ccdd783e4201dc2a073c77add481caf1746aa7588d6c3b8db0e1b8` for this render). Confirm the schema and manifest as part of A1a with WS5 review. Preserve strict decoding, require refusal of the retired member and check the full generated diff on the integration commit. Ten missing registry rows still block full generation at this pin. Keep that failure visible until their owners complete the freezes or deletions.
