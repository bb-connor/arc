# W1a: `chio-core-types` signs and verifies with ML-DSA-87 over wrapper v2

Master plan section 6, wave 1, first of two cards. Size L. Owner WS1, one worker.

Wave 1 is split in two. **Order: W1a, then W1b** (`w1b-keyset-roles-seal.md`: `KeySet`, `AuthorityRole`, `RoleSigner`, seal types). W1a is the breaking rewrite; W1b only adds.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5` on 2026-12-11 by the card author or an inventory pass run for this card; **[A0]** `a0-results.md`; **[U]** not verified (section 9). Line numbers are `origin/main` numbers and shift once A1a and A2 land; the item names do not.

## 1. Goal

**W1A follow-up (lead 23:27 ET).** At the role-aware verifier boundary use only `resolve(role, id)`. Missing and wrong-role ids return the same `UnresolvedSigner { role }`. Never search other roles to diagnose a miss. Use a resolver spy and verifier call counter: one role-local lookup and zero verifier calls in either refusal, no key details in public errors. With the correct key resolved, require a separate invalid-signature refusal and a positive verification case.

At `c18fb537ed`, `src/crypto/role.rs:270-271` still collapses a resolution miss into `SignerKeyMismatch`. After W1b supplies the role type, add the typed unresolved error in `src/error.rs` with redacted std and no_std formatting and branch on `None` before testing the resolved key. Preserve actual signer/key mismatch (`:406`). The [w3x](w3x-binding-helpers-vector-gen.md) ABI 2 mapping assigns 41 to both misses, 33 to a mismatched signer and 32 to a rejected signature. Add `resolution_miss_precedes_bad_signature` using a well-formed invalid signature and each kind of miss, then the same signature with the correct pin. Require identical public miss errors without id, credential, presented role or pin-set details. A malformed wire value still fails the decoder first.

**Recovery coverage (w1a+, T2-10).** Coordinate with w2-sweep-1 and w3x. At `4a714068aa`, chio-flow recovery_authority.rs:460-469 and xtask recovery_authority_vectors.rs:127-136 canonicalize signed attestations. Replace both preimages together with the same sorted body references. Lead approved `chio.recovery.authority-coverage.v2` at 23:43 ET. Change `RecoveryDigestDomain::AuthorityCoverage` in `src/recovery/domains.rs:125`. Supply one shared core helper. Canonicalize typed unsigned body references including signer ids, sorted by typed principal then issuer id using the existing comparison in chio-flow. Exclude envelope signatures. Refuse duplicate principals or issuers, ambiguous ties, missing or extra references against the verified set and any other domain. Check every FlowRecovery signature, pin, assignment, binding, interval and obligation before counting its evidence. Require exact obligation coverage. A body digest alone grants nothing. Test reordered valid inputs and fresh signatures giving the same digest, changed signer or body giving a different digest, invalid proof despite equivalent digest, each set error and v1 refusal. Cross-check verifier and generator on one common vector.

**Freeze amendment (ARC #2054).** The f1-approval layer on w1b owns the KeyId conversion and changes `ThresholdApprovalProposal::artifact_digest` to hash the canonical unsigned proposal body including policy authority under the existing domain. Apply f1-approval sections 4.2 and 7 to all proposal, set and reload paths. The original signed-envelope implementation at `4a714068aa` does not satisfy acceptance.

On this branch `chio-core-types` has one signature scheme. `Keypair`, `PublicKey` and `Signature` keep their names and are ML-DSA-87; the signed bytes are the 152-byte wrapper v2; keys and signatures are `pk1.` and `sig1.` text; `KeyId` exists; one `Signer` trait replaces `SigningBackend`; `ed25519-dalek` is gone from the crate. The crate's own tests pass, apart from the tests listed in section 7 that wait for regenerated fixtures and are marked for wave 8. Every other crate in the workspace is expected to be red.

## 2. Branch

`pq/w1a`, from `project/pq-cutover`. Merges back into `project/pq-cutover`. The cutover branch starts from main with A1a, A2 and A6 merged. If A1b was cancelled, this card also deletes the P-256, P-384 and hybrid forms; the rewrite below leaves no room for them either way.

## 3. Files and crates

### 3.1 Public API after this card (`chio_core_types::crypto`)

```rust
pub const PUBLIC_KEY_LEN: usize = 2592;
pub const SIGNATURE_LEN: usize = 4627;
pub const SEED_LEN: usize = 32;
pub const PUBLIC_KEY_TEXT_LEN: usize = 3460;   // "pk1."  + 3456 base64url characters
pub const SIGNATURE_TEXT_LEN: usize = 6175;    // "sig1." + 6170 base64url characters
pub const SIGNING_WRAPPER_PREFIX: &[u8; 24] = b"chio.signing-wrapper.v2\0";
pub const SIGNING_WRAPPER_LEN: usize = 152;    // 24 + SHA-512(schema id) + SHA-512(canonical body)

/// SHA-256("chio.key-id.v1\0" || kind constant || key bytes). 64 lowercase hex in text.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId([u8; 32]);
impl KeyId {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self;
    pub const fn as_bytes(&self) -> &[u8; 32];
    pub fn from_hex(text: &str) -> Result<Self>;   // exactly 64 characters of [0-9a-f]; no "0x", no upper case
    pub fn to_hex(&self) -> String;
}

#[derive(Clone)]
pub struct PublicKey { /* shared 2,592 bytes and the cached KeyId */ }
impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self>;        // length check, then id
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN];
    pub fn id(&self) -> KeyId;
    pub fn from_text(text: &str) -> Result<Self>;
    pub fn to_text(&self) -> String;
}
// PublicKey: PartialEq, Eq, Hash, PartialOrd, Ord (all by id; see section 10 for why), Debug (prints the id only),
// Display (text form), Serialize and Deserialize (text form).

#[derive(Clone, PartialEq, Eq)]
pub struct Signature { /* shared 4,627 bytes */ }
impl Signature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self>;
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN];
    pub fn from_text(text: &str) -> Result<Self>;
    pub fn to_text(&self) -> String;
}

pub struct Keypair { /* 32-byte seed (zeroized on drop), PublicKey, backend key */ }
impl Keypair {
    pub fn generate() -> Self;                               // infallible; ends the process if the OS RNG fails
    pub fn from_seed(seed: &[u8; 32]) -> Self;               // infallible
    pub fn from_seed_hex(hex_str: &str) -> Result<Self>;
    pub fn public_key(&self) -> PublicKey;
    pub fn sign_wrapped(&self, schema_id: &str, canonical: &CanonicalBytes<CanonicalJsonWitness>) -> Result<Signature>;
    pub fn sign_exempt(&self, format: ExemptFormat, bytes: &[u8]) -> Result<Signature>;   // now fallible
    pub fn seed_bytes(&self) -> [u8; 32];
    pub fn seed_hex(&self) -> String;
}

pub struct SigningOutcome { pub public_key: PublicKey, pub signature: Signature }

pub trait Signer: Send + Sync {
    fn public_key(&self) -> Result<PublicKey>;
    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome>;
}
impl Signer for Keypair { .. }

pub fn sign_wrapped<T: Serialize>(signer: &dyn Signer, schema_id: &str, value: &T)
    -> Result<(SigningOutcome, CanonicalBytes<CanonicalJsonWitness>)>;
pub fn sign_wrapped_for_identity<T: Serialize>(signer: &dyn Signer, expected_key: &PublicKey, schema_id: &str, value: &T)
    -> Result<(SigningOutcome, CanonicalBytes<CanonicalJsonWitness>)>;
pub fn sign_wrapped_bytes(signer: &dyn Signer, schema_id: &str, canonical: &CanonicalBytes<CanonicalJsonWitness>) -> Result<SigningOutcome>;
pub fn sign_shared_wrapped(signer: &dyn Signer, schema_id: &str, canonical: SharedCanonicalBytes) -> Result<SignedCanonicalPayload>;
pub fn verify_wrapped<T: Serialize>(pinned: &PublicKey, schema_id: &str, value: &T, signature: &Signature) -> Result<()>;
pub fn verify_wrapped_bytes(..) -> Result<()>;   // parameters as today
pub fn verify_wrapper(..) -> Result<()>;         // parameters as today
pub fn verify_exempt(pinned: &PublicKey, format: ExemptFormat, bytes: &[u8], signature: &Signature) -> Result<()>;
pub fn ensure_pinned_signer(carried: &PublicKey, pinned: &PublicKey) -> Result<()>;

impl SigningWrapper {
    pub fn new(schema_id: &str, canonical: &[u8]) -> Result<Self>;       // as today; SHA-512 digests
    pub fn from_bytes(bytes: &[u8]) -> Result<Self>;                      // exactly 152 bytes with the v2 prefix
    pub fn as_bytes(&self) -> &[u8; SIGNING_WRAPPER_LEN];
    pub fn schema_digest(&self) -> &[u8; 64];                             // bytes 24..88
}
impl<'a> SigningMessage<'a> {
    pub fn exempt(format: ExemptFormat, bytes: &'a [u8]) -> Result<Self>; // now validates shape
    pub fn exempt_format(&self) -> Option<ExemptFormat>;
    pub fn wrapper_schema_digest(&self) -> Option<&[u8; 64]>;
}

#[cfg(feature = "kat")]
pub mod kat {
    /// Deterministic signer for vector generation. Test builds only.
    pub struct KatSigner(/* Keypair */);
    impl KatSigner { pub fn from_seed(seed: &[u8; 32]) -> Self; }
    impl super::Signer for KatSigner { .. }
}
```

Rules behind the signatures.

- **Signing.** Pure ML-DSA-87 (FIPS 204 `ML-DSA.Sign`), empty context, hedged. A failed entropy draw is `Err`, never a fallback to deterministic signing. Every signature is verified under the signer's own public key before it is returned; a failure is `Error::SigningFailed`.
- **Backends.** With feature `std` on a target that is not wasm32: aws-lc-rs signs, verifies and does the post-sign check (hedged and seed-keeping [A0 row 1]; `PqdsaKeyPair::from_seed`, `third_party/aws-lc-rs-chio/aws-lc-rs/src/pqdsa/key_pair.rs:175`, sign and verify with no context at `pqdsa.rs:155,161` [V]). Without `std`, or on wasm32: RustCrypto `ml-dsa` through `sign_randomized`. The RustCrypto `signature::Signer` trait is deterministic on these keys [A0 row 2] and is never imported outside `crypto/kat.rs`.
- **`generate()` and `from_seed`** stay infallible (master plan 3.1; 3,864 call sites). Key expansion from a seed cannot fail mathematically; a backend error there is handled like an RNG failure, by one private `fn fatal_keygen() -> !`.
- **Text forms.** `pk1.` and `sig1.` followed by base64url without padding. Decoding checks, in this order: total encoded byte length, exact expected label, canonical unpadded base64url alphabet and zero unused trailing bits, decoded length, then key validity. Never normalize text. Anything else is an error: no hex form, no `0x`, no upper-case label, no whitespace, no padding.
- **`KeyId` kind constant.** `"pk1\0"` for these keys (W1b uses `"rpk1\0"` for seal keys). It is private to `crypto/key_id.rs`. Next to the type, write the argument from master plan section 3 for why 32 bytes is enough.
- **Wrapper v2.** `"chio.signing-wrapper.v2\0"` ‖ SHA-512(schema id) ‖ SHA-512(canonical body). The schema id must be registered, as today.
- **Exempt formats.** `SigningMessage::exempt` refuses: any input that starts with `chio.signing-wrapper.`; a `JwsSigningInput` that is not two non-empty runs of base64url characters joined by exactly one `.`; a `DssePae` that does not start with `DSSEv1 `. `verify_exempt` applies the same checks before verifying.
- **Key equality.** `PartialEq`, `Eq`, `Hash` and `Ord` on `PublicKey` use the cached `KeyId` only (steward ruling; section 10 gives the Kani reason). Condition: outside `cfg(kani)` there is no way to build a `PublicKey` whose id was not computed from its bytes. `from_bytes`, `from_text` and `Deserialize` all recompute it; no public or crate-visible constructor takes an id. The doc comment on the type says that equality rests on SHA-256 collision resistance. `from_bytes_with_id` exists only under `#[cfg(kani)]`.
- **Seed.** `Keypair` keeps its own 32-byte seed. Nothing reads the seed back from aws-lc: no PKCS#8 offset read and no getter added to the fork.
- **`kat`.** `KatSigner` signs through the external pure interface with an empty context and `rnd` of 32 zero bytes, using `ml-dsa`. It never calls a `Sign_internal` entry point with the bare message. Its output for the A0 reference message must equal the digests pinned in the A6 card.

Deleted with no replacement: `SigningAlgorithm`, `SigningBackend` and its provided methods, `Ed25519Backend`, `SigningOutcome.algorithm`, `Error::SignatureAlgorithmMismatch`, `PublicKey::{from_hex, to_hex, algorithm, is_weak_ed25519, verify_strict, with_hex_bytes, ed25519_bytes}`, `Keypair::public_key_bytes`, `Signature::{from_hex, to_hex, to_bytes, encoded_text_len, algorithm}`, `MAX_KEY_WIRE_BYTES`, the per-thread verification cache.

### 3.2 crates/core/chio-core-types

| Path | Change |
|---|---|
| `Cargo.toml` | Delete `ed25519-dalek` (line 28) and `"ed25519-dalek/std"` in `std` (line 76) [V]. Add `ml-dsa = { version = "=0.1.3", default-features = false, features = ["rand_core"] }` and a direct `zeroize` dependency. Under `[target.'cfg(not(target_arch = "wasm32"))'.dependencies]` add `aws-lc-rs = { version = "=1.18.1", default-features = false, features = ["aws-lc-sys"], optional = true }`; `std` gains `"dep:aws-lc-rs"`. Add `kat = []`. Keep `rand_core`, `hex`, `sha2`, `subtle`, the wasm `getrandom` block, `kani`, `wrapper-capture`, `tenant-index`. |
| `src/crypto.rs` | Rewrite to the API in 3.1. Keep `SharedCanonicalBytes`, `SignedCanonicalPayload`, `sha256_hex`, `sha256_hex_bytes`, `canonical_json_bytes`, `canonical_json_shared_bytes`, `canonical_json_string`, `wrapped_verdict`. Rewrite the module doc (lines 1-38). |
| `src/crypto/suite.rs` (new) | The constants of 3.1 and the labels `pk1.`, `sig1.`. |
| `src/crypto/key_id.rs` (new) | `KeyId` and its derivation. |
| `src/crypto/base64url.rs` (new) | `pub(crate) fn encode_into(bytes: &[u8], out: &mut String)` and `pub(crate) fn decode_exact(text: &str, out: &mut [u8]) -> Result<()>`; `no_std`, strict, no padding. |
| `src/crypto/wire.rs` | Rewrite: the two text codecs with the checks of 3.1, and `seed_from_hex` (unchanged). The hex key and signature decoders and every length constant at lines 18-25 go [V]. |
| `src/crypto/backend_awslc.rs`, `src/crypto/backend_portable.rs` (new) | Each exposes `pub(super) fn keypair_from_seed`, `sign_hedged`, `verify`. The portable module is compiled under `cfg(any(not(feature = "std"), target_arch = "wasm32", feature = "kat", test))`. |
| `src/crypto/kat.rs` (new) | 3.1. |
| `src/crypto/wrapper.rs` | Prefix v2, length 152, SHA-512, `schema_digest()`, shape checks in `SigningMessage::exempt`, `wrapper_schema_digest()`. The `#[cfg(kani)]` constructor becomes `from_digests(schema_digest: [u8; 64], body_digest: [u8; 64])` (lines 68-76) [V]. |
| `src/crypto/wrapper_capture.rs` | Follows `SIGNING_WRAPPER_LEN` (lines 30, 42, 56) [V]. |
| `src/crypto/encoding.rs` | Keep the digest hex encoder used by `sha256_hex`; delete the prefix handling and its Kani branches [V]. |
| `src/crypto/ed25519_verification.rs` | Delete the file. |
| `src/error.rs` | Delete `SignatureAlgorithmMismatch` (84-91, 150-153). Add `SigningFailed(String)`, `EntropyUnavailable`, `InvalidKeyId(String)`, `ExemptFormatRejected(&'static str)`, each with a `std` message and a `no_std` `Display` arm [V shape]. |
| `src/lib.rs` | Re-export block 91-100: remove `Ed25519Backend`, `SigningAlgorithm`, `SigningBackend`; add `KeyId`, `Signer`, `sign_wrapped_bytes`, the constants. Fix the `AgentId` doc at 178-179 [V]. |
| `src/signer_binding.rs` | One `pub(crate) fn ensure_signer_matches_embedded_key(signer: &dyn Signer, embedded: &PublicKey) -> Result<()>` replaces `ensure_keypair_matches_embedded_key` (18 call sites) and `ensure_backend_matches_embedded_key` (10); `sign_wrapped_for_embedded_key` (7 call sites) keeps its name and takes `&dyn Signer` [V]. |
| `src/capability/token.rs` | Collapse the five pairs to `sign`, `sign_with_security_binding`, `sign_aggregate_family_root`, `sign_cumulative_approval_family_root`, `sign_cumulative_approval_family_root_at_epoch`, each taking `signer: &dyn Signer` in place of `keypair: &Keypair`; delete the five `*_with_backend*` functions (727-859); `sign_attenuated` (610) takes `&dyn Signer` [V]. |
| `src/capability/aggregate_invocation.rs`, `src/capability/cumulative_approval.rs` | One `sign(body, signer: &dyn Signer)` each; delete `sign_with_backend` (124; 127) and the `_with_backend` helper of each pair (192; 279) [V]. |
| `src/capability/governance.rs` | `GovernedApprovalToken::sign` (1475) and `ThresholdApprovalProposal::sign` (1794) absorb their `sign_with_backend` twins (1503, 1809); `GovernedUpstreamCallChainProof::sign` (273) and `CallChainContinuationToken::sign` (474) take `&dyn Signer` [V]. |
| `src/capability/attenuation.rs` | `DelegationLink::sign` (118) and `delegate` (1037) take `&dyn Signer`; the error text at 1058-1059 prints `id().to_hex()` [V]. |
| `src/capability/caveat.rs` | Lines 59 and 66: `from_text`, and the canonical-spelling check compares with `to_text()` [V]. |
| `src/capability/threshold_approval.rs` | Lines 106, 107, 131: order and de-duplicate by `KeyId`, not by hex text [V]. |
| `src/declassification.rs`, `src/security_event.rs`, `src/session/anchor.rs` | `SignedDeclassificationGrant::sign(body, signer: &dyn Signer)` replaces both functions (32, 36); `SignedSecurityEvent::sign_with_backend` (30) is renamed `sign` and takes `&dyn Signer`; `SessionAnchor::sign` (165) takes `&dyn Signer` [V]. |
| `src/receipt/body.rs` | `ChioReceipt::sign` and `sign_with_handle` take `&dyn Signer`; delete `sign_with_backend` (305) and `sign_with_backend_using_handle` (371); the three BBS signers (382, 401, 447) take `&dyn Signer`; the algorithm comparison at 313-314 goes [V]. |
| `src/receipt/lineage.rs` | `ChildRequestReceipt::sign` (125), `ReceiptLineageStatement::sign` (374), `SignedExportEnvelope::sign` (481) take `&dyn Signer`; delete the two `sign_with_backend` (153, 492) [V]. |
| `src/receipt/evidence.rs` | 530-531, 570, 572: text form [V]. |
| `src/receipt/checkpoint.rs`, `src/receipt/signing.rs` | Doc lines 202 and 50. |
| `src/recovery/authority.rs` | In `macro_rules! signed_authority` (53-110) one `pub fn sign(body: $body, signer: &dyn Signer) -> Result<Self>` replaces `sign` and `sign_with_backend`; it expands to 19 types [V]. |
| `src/recovery/confinement.rs`, `explanation.rs`, `knowledge.rs`, `product.rs`, `semantic.rs` | Import lines only (3, 3, 4, 3, 4); the `compile_fail` doctest at `semantic.rs:109-112` is checked to still fail for its intended reason [V]. |
| `src/economic_continuity.rs`, `src/economic_continuity/anchor.rs` | `seal` (909; 249) and `EconomicEffectDispatchCommitV1::sign` (1020) take `&dyn Signer`. The private helpers at 1479 and 1492 become `sign_wrapped_text` and `verify_wrapped_text`. The three `validate_fixed_hex("anchor_signature", .., 128)` calls (`economic_continuity.rs:927`; `anchor.rs:263, 1085`) are replaced by `Signature::from_text` on the field; the field stays a `String` [V]. See B2 below for the required identity and role changes. |
| `src/root_authority/root_policy.rs`, `src/root_authority/verifier_trust.rs` | Delete the weak-key checks (503; 173, 261) and the variants `RootPolicyLoadError::WeakExchangeKey` and `VerifierTrustError::WeakKey`; 193 and 257 use the text form [V]. |
| `src/root_authority/wire.rs` | `canonical_public_key` (412-413) and `canonical_signature` (439-440): parse with `from_text` and require `to_text() == text` [V]. |
| `src/signed_artifact/schema_specs/core_artifacts.rs`, `ecosystem_artifacts.rs` | The crypto-context label `"signing-wrapper-v1"` (24 lines; fn `signing_wrapper` at 779-784) becomes `"signing-wrapper-v2"` [V]. |
| `README.md`, `ARCHITECTURE.md` | README 25-49: feature table (`kat` in, no `fips` / `pq`), signing text. ARCHITECTURE 7, 18, 34-40, 57-58, 63-64, 67, 81 [V]. |

Test files in the crate, grouped by what happens to them.

| Path | Change |
|---|---|
| `src/crypto.rs` `mod tests` (1365-1708) | Rewrite. Deleted and new tests are in section 7. |
| `src/capability/backend_identity_tests.rs`, `src/receipt/tests/backend_identity.rs`, `tests/signing_backend_identity.rs` | Rewrite over a custom `impl Signer` (the fault that lied about the algorithm goes; the faults that return another key or another key's signature stay). Rename the third file `tests/signer_identity.rs`. |
| `src/capability/aggregate_invocation_tests.rs`, `src/capability/cumulative_approval_tests.rs`, `src/capability/tests.rs`, `src/capability/caveat_and_delegation_guard_tests.rs`, `src/receipt/tests.rs`, `src/signer_binding_tests.rs`, `src/delegation_receipt.rs` (test module), `src/declassification.rs` (test module), `tests/canonical_signature_boundary.rs`, `tests/signer_binding.rs`, `tests/signed_security_event.rs`, `tests/no_std_build.rs`, `tests/signing_wrapper_negatives.rs`, `tests/wire_protocol_schema.rs`, `tests/signed_artifact_schema.rs` | Mechanical: `Ed25519Backend::new(kp)` becomes `kp`; `*_with_backend` calls become `sign`; `to_hex()` on a key or signature becomes `to_text()`; `.algorithm()` assertions go; `sign_exempt(..)` gains `?`. Two tests compare two separately made signatures for equality and must compare verification results instead: `crypto.rs:1527` and `tests/signer_binding.rs:457` [V]. |
| `src/receipt/tests/strict_evidence.rs` | The three identity-point forgery tests are Ed25519-specific; delete them (section 7). |
| `src/economic_continuity_tests.rs` | The test at line 100 flips the first character of `anchor_signature` between `'0'` and `'1'` (118-123); flip a character after the `sig1.` label [V]. |
| `tests/root_authority_consistency.rs` | The placeholder `"signature": "00".repeat(64)` in `policy_json` (98-110) and `snapshot_signed_by` (750-760) becomes a well-formed all-zero `sig1.` text; delete `policy_load_refuses_a_weak_exchange_key` (881) [V]. |
| `tests/verifier_trust.rs` | Delete `WEAK_KEY` (9) and `weak_ed25519_key_refuses` (93) [V]. |
| `tests/crypto_wire_bounds.rs` | Rewrite for the text codecs (section 7). The two `Hash` tests (378, 399) stay as they are. |
| `tests/hex_wire_compatibility.rs` | Delete the key test at 21; keep the digest test at 59 [V]. |
| Fixture-bound tests (list in section 7) | Compile fix, then `#[ignore = "pq-cutover-wave-8: <fixture path>"]` or `#[ignore = "pq-cutover-freeze: <schema path>"]`. |

### 3.3 Outside the crate

| Path | Change |
|---|---|
| `crates/tooling/chio-test-support/src/lib.rs`, `src/stack.rs` (new), `README.md` | `pub mod stack` with `pub fn on_big_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T` (4 MiB thread; lead decision D3). The crate does not depend on `chio-core-types` [V] and must not start to; key fixtures stay local to each test file. |
| `supply-chain/audits.toml` | The `ml-dsa` 0.1.3 audit and those of its dependencies move from `safe-to-run` (A6) to `safe-to-deploy`. WS7 reviews. |
| `Cargo.lock` | Regenerated by the build lane. |
| The cutover frontier file | Add `chio-core-types` and `chio-test-support` [U path; owned by WS7's cutover workflow card]. |

### 3.4 Scope inherited from A1b

A1b is cancelled (section 10). Its Rust scope is already inside the rewrite of 3.2: `SigningAlgorithm`, the P-256, P-384 and hybrid forms and their prefix parsing cannot survive it. Outside this crate, the tests that build such keys (inventory in `a1b-delete-alt-key-types.md` section 3, "crates/kernel" and "Other crates") are deleted by the wave that makes each crate compile, with `refs #2054`; this card deletes only those in `chio-core-types`. The wrapper vector file, its generator and the SDK ECDSA verifier are in the inventory too; they are not this card's (wave 8 and the SDK wave, steward ruling).

### N6 receipt projection (00:01 ET)

At `1189e74770`, `src/receipt/body.rs:106,177-247` and `src/receipt/signing.rs:100-154` share the receipt ID input between hashing and signing. Apply [F1 section 5.5](f1-kernel-artifacts.md) and [N6](f2-disclosure.md) to the record, body, both conversions and signed input together. Require the verified effective capability subject on every presentable receipt. No fallback to the Receipt signer, agent text or metadata.

Signing preparation folds the original caller nonce into metadata before computing the ID. Do this once, after binding the verified subject. On verification or reload, compute `chio_receipt_id` on the stored validated body directly. Never pass a finished ID back through `bind_receipt_signing_nonce`. The caller nonce and the short-lived verifier challenge for N6 are distinct. Test empty and nonempty original nonces, object and non-object metadata, equivalent re-signatures and a changed subject with every other input fixed. Require stable IDs through reload and reject stale IDs, stale signatures and subjectless presentations.

## 4. Plan corrections that apply

- Master plan section 3 and 3.1 in full; they override `ws1-core-suite.md` wherever the two differ.
- Section 12 row for `ws1-core-suite.md`: no `KeyKind`, no kind byte, no `SUITE` constant, no `fips-module` feature, no KEM types, no `chio-seal`; `generate()` infallible; `ml-dsa` is not in the std signing path.
- Section 3, "Hashes": SHA-512 only inside the wrapper; every identifier is SHA-256. The 128-hex validators go.
- Section 3, "Encodings": no `kind` member anywhere; SQLite forms are raw BLOBs (a later wave; this crate only supplies `as_bytes` and `from_bytes`).
- Lead decision D3: `signature::Signer` stays out of non-KAT code; KATs come from `ml-dsa` or `fips204`, never aws-lc; test thread stack of 4 MiB for the portable code.
- Section 5.2: fields of type `PublicKey` inside signed bodies become key ids at the body freeze, **not here**. This card changes how a key is encoded, not which fields exist.
- Section 6, wave table: "a wave is done when its crates' tests pass" and "only the wave-8 worker regenerates". Section 7 reconciles the two with the ignore markers.

## 5. Dependencies and overlaps

- **Must be on the cutover branch first:** A1a (floors and features gone), A2 (no direct `ed25519_dalek` user outside this crate), A6 (pins, vet entries, profile overrides, the reference digests).
- **B2 after B3 (lead 23:43 ET).** Preserve the 36-role checkpoint and B3's 39 roles. Add EconomicAnchor as the 40th role in the reviewed map and isolated core follow-up. Keep all three `chio.economy.{anchor-view,state-batch,effect-dispatch-commit}.v1` signing ids and independently pin anchor, namespace, key and epoch. Replace the signed checkpoint preimage at `src/economic_continuity.rs:888-919` with domain `chio.economy.state-batch.checkpoint.v2` over canonical `EconomicBatchSigningPreimage` including `batchId`, excluding `checkpointDigest` and `anchorSignature`. Reverify signed evidence before accepting the predecessor or changing state. Require stable checkpoint under hedged re-signing, changes under body substitution and refusal of bad proofs, stale predecessors, wrong pins and replay. Coordinate the control-plane CAS test with two valid contenders and exactly one successful consumption.
- **W1b** stacks on this card and owns `src/signed_artifact.rs` and the new `key_set.rs`, `role.rs`, `seal.rs`.
- **Body freeze** (WS2 with WS1) follows W1b and changes body fields; it owns `spec/schemas/**`.
- **Wave 2** fixes `chio-kernel-core`, including its Kani harness that calls `SigningWrapper::from_digests([0; 32], [0; 32])` and `SigningMessage::of_wrapper` (`crates/kernel/chio-kernel-core/src/receipts.rs:174-178`; `kani_public_harnesses.rs:1832-1842`) [V]. **Wave 3** fixes `chio-core` re-exports (`crates/core/chio-core/src/lib.rs:172-179`) and the FFI error code 31 mapping in `chio-binding-helpers` and `chio-bindings-ffi`.
- No file of this card is shared with an open Phase A card once the cutover branch exists.

## 6. Must not change

- Which fields a signed body has, and every schema id. The BBS members of the receipt stay until the disclosure work.
- Canonical JSON, `Hash`, `sha256_hex`, Merkle code, HMAC subkeys in `tenant_index`, `JwkCurve` in `root_authority/jwk.rs` (external IdP vocabulary).
- `src/_generated/chio_wire_v1.rs` and everything under `spec/`, `tests/bindings/`, `fuzz/corpus/`: regenerated at the freeze and in wave 8.
- `chio-test-support` gains no cryptographic dependency.
- The seed stays 32 bytes; `from_seed`, `from_seed_hex`, `seed_bytes`, `seed_hex` keep their signatures.
- No type alias, re-export or function with an old name is left behind.

## 7. Tests

**Add**

`src/crypto.rs` `mod tests`
- `sizes_match_the_suite` (2,592; 4,627; text lengths 3,460 and 6,175)
- `sign_and_verify`, `wrong_message_fails`, `wrong_key_fails`
- `hedged_signatures_differ_and_both_verify`
- `from_seed_is_deterministic_for_the_public_key`
- `key_id_matches_the_definition` (recomputed in the test with `sha2`)
- `different_key_bytes_give_unequal_keys` (two byte strings that differ in one bit; unequal keys, unequal ids, unequal hashes)
- `deserialization_recomputes_the_key_id` (a key read from JSON has the id the test computes from its bytes)
- `key_id_hex_is_strict` (63 and 65 characters, upper case and `0x` refused)
- `signer_trait_round_trip` and `sign_wrapped_for_identity_refuses_another_key`
- `signer_returning_a_bad_signature_is_refused` (a custom `Signer` whose signature does not verify)
- `backends_agree` (std only, on the big stack: aws-lc and `ml-dsa` derive the same public key from a seed and accept each other's signatures)

`src/crypto/wrapper.rs` tests
- `wrapper_is_152_bytes_with_nul_at_23`
- `wrapper_matches_the_reference_bytes` (expected hex produced by `python3 -I -c 'import hashlib;p=b"chio.signing-wrapper.v2\0";print((p+hashlib.sha512(SCHEMA).digest()+hashlib.sha512(b"{}").digest()).hex())'` with `SCHEMA` set to the value of `CHIO_RECEIPT_SCHEMA`; the command is quoted in a comment)
- `v1_wrapper_bytes_are_refused`
- `exempt_refuses_wrapper_prefixed_input`, `exempt_jws_requires_exactly_one_dot`, `exempt_pae_requires_the_dsse_prefix`

`tests/crypto_wire_bounds.rs`
- `oversized_text_is_refused_before_decoding`
- `wrong_label_padding_whitespace_and_case_are_refused`
- `nonzero_trailing_bits_are_refused` (signature text)
- `wrong_length_precedes_wrong_label` uses both faults together for public key and signature, then correct length with a wrong label. Verify the specific internal errors and no decoder invocation before both checks pass.
- `hex_and_legacy_prefixed_forms_are_refused` (a 64-hex key, a 128-hex signature, `p256:`, `hybrid:`)
- `text_round_trips_for_keys_and_signatures` (property test)
- `serde_accepts_borrowed_and_owned_strings_without_requesting_a_copy` (kept, new encodings)

`tests/signing_wrapper_negatives.rs`
- `nonempty_context_signature_is_refused` (made with `ml-dsa` in the test, on the big stack)
- `signature_over_the_bare_body_is_refused`
- keep `capability_with_algorithm_member_fails_decoding` and `receipt_with_algorithm_member_fails_decoding`

`tests/kat_signer.rs` (new, `required-features = ["kat"]`)
- `kat_signer_matches_the_crosscheck_reference` (same seed, message and digests as the A6 card)
- `kat_signer_is_deterministic`, `kat_signature_verifies_with_the_production_verifier`

`crates/tooling/chio-test-support`: `on_big_stack_runs_and_returns` in `src/stack.rs`.

**Delete** (PR body: `refs #2054 <path>` per file; none matches the `regression_*.rs` guard)

- #2054 `crates/core/chio-core-types/src/crypto/ed25519_verification.rs`: its four cache tests.
- #2054 `crates/core/chio-core-types/src/crypto.rs`: `signature_encoded_text_len_matches_existing_encoding`, `signature_encoded_text_len_overflow_refuses`, `strict_verification_rejects_weak_ed25519_key`, `pubkey_hex_roundtrip`, `pubkey_hex_with_0x_prefix`, `signature_hex_roundtrip`, `ed25519_backend_round_trip`, `ed25519_hex_is_bare_64_chars`, `algorithm_enum_defaults_to_ed25519`, and the two that A1b would have deleted if it was cancelled.
- #2054 `crates/core/chio-core-types/src/receipt/tests/strict_evidence.rs`: `tool_receipt_rejects_identity_key_forgery`, `child_receipt_rejects_identity_key_forgery` and the third test built on `identity_forgery()`.
- #2054 `crates/core/chio-core-types/tests/root_authority_consistency.rs`: `policy_load_refuses_a_weak_exchange_key`.
- #2054 `crates/core/chio-core-types/tests/verifier_trust.rs`: `weak_ed25519_key_refuses`.
- #2054 `crates/core/chio-core-types/tests/hex_wire_compatibility.rs`: `every_key_family_preserves_hex_and_serialized_bytes`.
- #2054 `crates/core/chio-core-types/tests/crypto_wire_bounds.rs`: every hex, `0x`, prefix and `with_hex_bytes` test (replaced by the list above).
- #2054 `crates/core/chio-core-types/tests/signing_wrapper_negatives.rs`: `wrapper_is_88_bytes_with_nul_at_23` (replaced).

**Ignored until later waves.** These tests compare against committed files that hold Ed25519 keys or signatures, or validate live values against published schema patterns. They are compile-fixed and carry one of two markers, so that `git grep -c` can count them and wave 8 can prove the count is zero.

- Marker `pq-cutover-wave-8`: every test in `tests/signing_wrapper_vectors.rs`; `tests/signed_wire_vectors.rs::committed_signed_security_event_matches_the_signing_path`; in `tests/protocol_primitives_generated.rs` the tests at 114, 389, 413; in `tests/wire_protocol_schema/security_binding.rs` the tests at 50 and 389; `tests/recovery_semantic_contracts.rs` (720, 729, 406), `tests/recovery_explanation_contracts.rs` (183, 57), `tests/recovery_knowledge_contracts.rs` (193, 200), `tests/recovery_product_contracts.rs` (393), `tests/recovery_authority_contracts.rs` (73); `tests/root_authority_generated_examples.rs::placeholder_example_signatures_are_refused`; `tests/placeholder_child_request_receipt.rs::committed_placeholder_child_request_receipt_is_refused` [V].
- Marker `pq-cutover-freeze`: `tests/wire_protocol_schema.rs` (94, 118 and any test that validates a freshly signed value against `spec/schemas/chio-wire/v1/**`); `src/economic_continuity_anchor_tests.rs` (1037); the schema checks in `src/economic_continuity_tests.rs` (672-711); and whichever tests in `tests/recovery_contracts.rs`, `tests/recovery_confinement_contracts.rs`, `tests/signed_artifact_registration.rs`, `tests/security_generated_vectors.rs`, `tests/root_authority_examples.rs`, `tests/root_authority_decoders.rs`, `tests/root_authority_presentation.rs` fail for that reason [U which].

No test may be ignored for any other reason, and none without a marker.

## 8. Acceptance evidence

Run by the build lane on `pq/w1a`.

```
cargo test --locked -p chio-core-types
cargo test --locked -p chio-core-types --features kat
cargo test --locked -p chio-test-support
cargo clippy --locked -p chio-core-types --all-targets --features kat -- -D warnings
cargo build --locked -p chio-core-types --no-default-features --lib
cargo build --locked -p chio-core-types --no-default-features --lib --target wasm32-unknown-unknown
cargo tree --locked -p chio-core-types -e normal -i ed25519-dalek        # must fail: package not found in the tree
cargo tree --locked -p chio-core-types -e normal --target wasm32-unknown-unknown -i aws-lc-rs   # must fail the same way
cargo vet --locked
```

The first command prints the count of ignored tests; the lane records it. `git grep -c 'pq-cutover-wave-8\|pq-cutover-freeze' HEAD -- crates/core/chio-core-types` must equal that count, and `git grep -n '#\[ignore' HEAD -- crates/core/chio-core-types` must show no ignore without a marker other than the ones on main today (the `#[ignore]` regenerators).

Must print nothing:

```
git grep -nE 'ed25519|Ed25519|dalek' HEAD -- crates/core/chio-core-types/src crates/core/chio-core-types/Cargo.toml ':!crates/core/chio-core-types/src/_generated' ':!crates/core/chio-core-types/src/root_authority/jwk.rs'
git grep -nE 'SigningAlgorithm|SigningBackend|Ed25519Backend|sign_with_backend|sign_bytes|signing-wrapper\.v1|signing-wrapper-v1|is_weak_ed25519|verify_strict|with_hex_bytes|public_key_bytes|encoded_text_len|KeyKind' HEAD -- crates/core/chio-core-types/src crates/core/chio-core-types/tests ':!crates/core/chio-core-types/src/_generated'
git grep -nE 'signature::Signer|sign_internal|_internal_sign' HEAD -- crates/core/chio-core-types/src ':!crates/core/chio-core-types/src/crypto/kat.rs'
git grep -nE 'validate_fixed_hex\([^)]*128' HEAD -- crates/core/chio-core-types/src
git grep -n 'from_bytes_with_id' HEAD -- crates/core crates/tooling crates/platform crates/products crates/guards crates/economy crates/protocol crates/security crates/observability crates/sdk ':!crates/core/chio-core-types/src/crypto.rs'
```

In `src/crypto.rs`, the only lines that name `from_bytes_with_id` are its definition and doc, and the line above the definition is `#[cfg(kani)]`. (`crates/kernel` and `crates/trust` are left out of the grep because their Kani harnesses call it from wave 2 on, inside `cfg(kani)` modules.)

The cutover frontier workflow is green for `chio-core-types` and `chio-test-support`.

After the merge, the lane measures sign and verify time on workstation2 and writes the numbers to `bench/budgets.toml` as provisional entries (master plan section 3, "Speed") [U whether the file exists yet].

## 9. Unverified

- Nothing was compiled. The API in 3.1 is a design, and the call-site lists come from greps and partial reads of about 20,000 test lines.
- That `Keypair` built on aws-lc-rs is `Send + Sync` and cheap enough to clone; if the aws-lc key type is not `Clone`, `Keypair` holds it behind the same shared-pointer switch `crypto.rs:42-47` uses.
- The exact aws-lc-rs 1.18.1 paths for ML-DSA-87 in the vendored fork, and whether a feature beyond `aws-lc-sys` is needed.
- Whether `ml-dsa` 0.1.3 offers a public deterministic external signing function for `KatSigner`, or only `ExpandedSigningKey::sign_internal` with a hand-built `0x00 ‖ 0x00 ‖ M` prefix [A0 row 2]. Either gives the same bytes; the gate pattern in section 8 allows `crypto/kat.rs` only.
- Whether workspace lints allow the `fatal_keygen` path (`panic!` or `abort`); `unwrap` and `expect` are denied.
- Whether any hard-coded ordering or digest inside the crate depends on the old hex text of a key (for example sorted approver sets in signed bodies). The known sites are in 3.2.
- Whether `Hash` deserialization shares `wire_text::deserialize` and whether `Error::InvalidHex` is still produced once the key decoders go; the variant is kept.
- The contents of the fixture files outside the crate; the ignore list is inferred from the Rust that reads them.
- Whether renaming the `"signing-wrapper-v1"` label changes a generated schema output outside the crate (`spec/schemas/registry.json`). If it does, that output is regenerated at the freeze.
- The path and format of the cutover frontier file, and the existence of `bench/budgets.toml`.
- A `no_std` test run. Section 8 builds `no_std` and wasm32; running tests there is the differential lane's job.
- Other crates that implement `SigningBackend` or call `from_digests` / `of_wrapper` were searched only under `crates/kernel` and `crates/core`.

## 10. Steward additions (2026-12-11)

- **A1b is cancelled, so this card owns its Rust scope.** W1a deletes `SigningAlgorithm` with the P-256, P-384 and hybrid key and signature forms and the `p256:` / `p384:` / `hybrid:` parsing. It does not touch the ECDSA cases in `tests/bindings/vectors/signing/wrapper/v1.json` (regenerated only in wave 8) or the TypeScript SDK ECDSA verifier (SDK wave, 7). `a1b-delete-alt-key-types.md` is the file inventory; its line numbers are for main before A1a.
- **W1a owns keeping the Kani lane provable (chio-lead condition), corrected by the card author.** Facts on main [V]: `chio-core-types` has no `#[kani::proof]`; every harness that builds a key lives in `crates/kernel/chio-kernel-core/src/kani_public_harnesses.rs` (and `src/receipts.rs:174-179`) or `crates/trust/chio-attest-verify/src/kani_public_harnesses.rs`. Neither crate compiles on the cutover branch until its own wave (kernel-core is wave 2), so W1a cannot run one harness. What each party does:
  - *W1a, in `chio-core-types`:* `PublicKey` is a plain byte container with no `#[cfg(kani)]` variant. Two things would be intractable under Kani and are designed out here. (1) `PublicKey::from_bytes` hashes 2,592 bytes with SHA-256 (41 compression calls) to get the id; add `#[cfg(kani)] pub fn from_bytes_with_id(bytes: [u8; PUBLIC_KEY_LEN], id: KeyId) -> Self`, which skips the hash. This is the pattern `SigningWrapper::from_digests` already uses (`src/crypto/wrapper.rs:68-76`); it is a constructor, not a model variant. (2) A byte comparison of two keys needs a `memcmp` unwind of 2,593 against 66 today; `PartialEq for PublicKey` therefore compares the cached `KeyId` only (32 bytes, unwind 33). That is sound because the id is always computed by this crate from the bytes, never supplied, outside `cfg(kani)`. The `#[cfg(kani)]` branches of `with_hex_bytes` and `crypto/encoding.rs` go with those functions. W1a re-pins what points into this crate: the line pins 53 and 54 of `src/crypto/encoding.rs` in `scripts/check-kani-function-bound.py`, and `p256_encoder_bounds` in `.kani/harnesses.toml`, which loses its subject and is replaced by a bound on the `KeyId` hex encoder.
  - *Wave 2 (kernel-core) and the wave that takes `chio-attest-verify`:* rebuild the fixtures as `PublicKey::from_bytes_with_id([seed; PUBLIC_KEY_LEN], KeyId::from_bytes([seed; 32]))`, change `SigningWrapper::from_digests` calls to 64-byte digests, recompute `memcmp_unwind` (expected 33 if every comparison goes through the id, 153 where a wrapper is compared), re-pin `scripts/check-kani-public-harnesses.py`, `scripts/check-rust-verification-gates.sh`, `scripts/run-kani-manifest.sh`, `scripts/kani_open_residual.py`, `formal/rust-verification/crypto-proof-scope.toml`, and run `bash scripts/run-kani-manifest.sh`. Their cards must say so; W1a's PR lists every harness by name with the wave that restores it. None is deleted.
  - *Acceptance for W1a:* `cargo kani` cannot run here. Instead: `cargo check --locked -p chio-core-types --features kani` with `RUSTFLAGS="--cfg kani"` if the lane supports it [U], and `python3 scripts/check-kani-function-bound.py` passes for the entries that name this crate.
  - Nothing here has been run under Kani. The unwind numbers are arithmetic, not measurements. If a harness needs two keys with equal ids and different bytes, the id-only equality hides the difference; no harness on main does that with keys [U, read of fixtures only].
- The canonical encodings table is `spec/schemas/crypto-encodings.v1.schema.json` (moved from `spec/schemas/chio-crypto/v1/` on 2026-12-11).

## 11. Release notes (steward, 2026-12-11)

- Released early by chio-lead's instruction: `project/pq-cutover` exists on origin at main `2949907fc5`. The worker branches `pq/w1a` from it now and rebases when A1a, A2, A3 and A6 have merged to main and the cutover branch is moved onto them. Line numbers in this card are for main before A1a.
- Until that rebase, the P-256, P-384 and hybrid forms and the floors are still present on the branch base. Write against the names in this card; expect the rebase to remove code A1a deletes.
- **Proof assumption (chio-lead condition).** The `#[cfg(kani)]` constructor `from_bytes_with_id` skips the hash that links a key's id to its bytes. Record it in the formal assumptions file under `docs/formal/` (the file that lists `ASSUME-ED25519` today; find it by `git grep -n 'ASSUME-ED25519' -- docs/formal formal`), as a new entry stating that the KeyId-from-bytes link is established by tests in this crate, not by Kani, and naming those tests. If no such file exists, stop and ask the steward.
- Outside `cfg(kani)` no `PublicKey` can exist whose id was not computed from its bytes; the tests for that are part of acceptance.
- The frontier workflow (card w0) is not written yet. Until it exists, the acceptance evidence is the lane commands in section 8.

## Added by the plan steward (2026-12-12)

Section 7 gains `malformed_text_is_refused_without_panicking` in `tests/crypto_wire_bounds.rs`. It replaces the property of the deleted `malformed_unicode_and_prefixes_reject_without_panicking` on the new text forms. Fixed cases: a body of exactly `PUBLIC_KEY_TEXT_LEN` or `SIGNATURE_TEXT_LEN` bytes holding multi-byte UTF-8 (byte length right, character count off), NUL and U+FFFD in the body, non-ASCII in the label. A proptest over arbitrary strings, and over arbitrary strings padded or truncated to each exact length. Every case asserts a text-decoding error from `from_text` and from serde, and no panic. A panic found by this test is a decoder bug fixed in this card.

## Quorum counting (steward and lead rulings, 2026-12-12)

- `GovernedApprovalToken::artifact_digest` becomes body-only under a v2 domain and serves identity only.
- `VerifiedApproval` is constructible only by the threshold verifier. `ApprovalSetBody::new` takes verified approvals, never digests. It checks the eligible set itself and counts the deduplicated set of approver `KeyId`s. A duplicate approver key refuses the whole set.
- Every path that rebuilds an `ApprovalSetBody` from stored tokens (the receipt-store reconstruction, the SQLite nonce capture) goes through the same verifier, re-verifying on load, and never through a raw constructor.
- Negative tests:
  - same key, same body signed twice: refused;
  - same key, two different bodies: refused;
  - two distinct keys: counts 2;
  - a key outside the approver set: refused;
  - threshold minus one distinct keys plus a duplicate: refused;
  - a reconstruction from a stored set with a duplicate approver: refused.
- Finding on main, read 2026-12-12: no live bypass. `threshold_approval/verification.rs` and the collector (`collector_validation.rs:161`) already refuse a duplicate signer, so this change makes that invariant structural.
- `Signature` has no `Hash`/`Ord` (pinned by `assert_not_impl_any!`).

### Placement and frontier for quorum counting (steward, 2026-12-12, after the worker's read-only audit)

- **Placement (carrier superseded by the Amendment below):** the verifier moves into `chio-core-types`.** `VerifiedApproval` and `EligibleApproverSet` live next to `ApprovalSetBody`, with private fields.
  - `EligibleApproverSet::new(keys)` computes its own digest.
  - `VerifiedApproval::verify(token, proposal, eligible)` is the only constructor. It refuses unless `eligible.digest() == proposal.body.eligible_set_digest`, the approver key is in the set, the token's signature verifies under that key, and the token is bound to the proposal hash.
  - `ApprovalSetBody::new(approvals: &[VerifiedApproval], proposal, eligible)` counts distinct approver `KeyId`s and refuses a duplicate.
  - The kernel keeps its policy checks (route, timeouts, submitter separation) and calls this API for everything that counts.
- **Frontier: w1a carries the core API, the v2 body-only digest and the six negative tests in `chio-core-types`, nothing else.** The callers move in their own waves and are listed in `cutover-wave-items.md`.

### Amendment after the worker's second stop (steward, 2026-12-12)

- **Carrier:** `ThresholdApprovalRequirement`, the existing type, replaces the proposed `EligibleApproverSet`. The API is `verify_approvals(tokens, proposal, requirement) -> Result<VerifiedApprovals>`, with private fields (token, `KeyId`, digest).
  - The verifier computes the requirement's digest itself, from the requirement's content, and compares it with the signed proposal's. It never trusts a digest field carried by the requirement.
  - Then eligibility by `KeyId`, the signature under the eligible key, the full token binding, token times inside the proposal window, distinct `KeyId`s and token ids, and the threshold.
  - Checks against `now` stay in the kernel wrapper, because reloads replay past sets.
- **Reload:** the retained proposal persists its eligible requirement (option (a)). On load the verifier recomputes the requirement digest and refuses unless it equals the signed proposal's `eligible_set_digest`, so the stored list authenticates itself against the signature. This adds a reservation field (wave 3) and an SQLite column (wave 5), recorded in `cutover-wave-items.md`. Re-resolving the live policy at load is rejected because it breaks replay after rotation, and so is skipping eligibility.
- Tests: a reload with a tampered stored requirement is refused, and a reload after the live policy rotated still verifies against the stored requirement.

### ApprovalSetBody has no raw constructor (steward, 2026-12-12)

- `ApprovalSetBody` gets private fields with accessors, in w1a.
- `ApprovalSetBody::new` over verified approvals is the only way to build the type the kernel trusts.
- The wire form stays decodable, as a separate `ApprovalSetBodyWire` (or an equivalent unverified type) with no path into `ApprovalSetBody` except back through `verify_approvals`.
- A compile-fail doctest proves a struct literal from another crate does not build.
- Accepted as the worker built it (stack bf722b3067):
  - the approver identities (identifier plus key) taken from `ThresholdApprovalRequirement`, whose `eligible_set()` refuses unless the list reproduces the signed digest (the Amendment carrier stands; any `EligibleApproverSet` is only an internal helper of the requirement);
  - the extra binding checks;
  - duplicate `KeyId` and duplicate token id refusals;
  - the domain `chio.governed-approval-token-digest.v2\0`;
  - `Error::ThresholdApprovalRefused`.

## Tests added for the security-properties page (steward, 2026-12-12)

Row numbers are those of `security-properties-tests.md` in this folder.

- `failed_entropy_draw_returns_entropy_unavailable_and_never_signs_deterministically` (`src/crypto.rs` tests): on the `ml-dsa` backend, `sign_wrapped` and `sign_exempt` driven with an RNG that fails return `Error::EntropyUnavailable` and produce no signature; no code path then calls a deterministic signing entry point. Whether a failure can be injected into the aws-lc backend is [U]; if it cannot, the test runs on the `ml-dsa` backend only and the PR says so (property row 1).
- `signature_wrapped_for_one_schema_fails_under_every_other_schema_id` (`tests/signing_wrapper_negatives.rs`): a signature made with `sign_wrapped` under one registered schema id fails `verify_wrapped` and `verify_wrapped_bytes` under every other registered id, over the same body and key. The verifier's schema id is its call-site argument; nothing in the artifact selects it (property row 2).
- `no_byte_string_is_both_a_wrapper_and_an_exempt_message` (`tests/signing_wrapper_negatives.rs`, proptest): for arbitrary bytes and for every valid 152-byte wrapper, at most one of `SigningWrapper::from_bytes` and `SigningMessage::exempt` (each format) accepts the input. This is the unit form of the disjointness obligation; the Kani layout harness is w2c's `verify_signing_wrapper_layout` (property row 3).
- `keypair_exposes_and_persists_only_its_32_byte_seed` (`src/crypto.rs` tests): `seed_bytes` and `seed_hex` are the only private-key exports of `Keypair`; their output is 32 bytes (64 hex characters) and `from_seed` of it gives the same public key. A compile-fail doctest shows no expanded-key or PKCS#8 getter exists (property row 7).
- `evidence_body_with_an_algorithm_member_is_refused` (`tests/signing_wrapper_negatives.rs`, beside the capability and receipt cases): an evidence body that records a third-party artifact with an `algorithm` member fails decoding. The digest-and-register-tag form is fixed at the body freeze; until then this test covers the refusal half only (property row 45).
- `key_id_and_merkle_root_are_32_byte_sha256_outputs` (`src/crypto.rs` and `src/merkle.rs` tests): the `KeyId` and a Merkle root over two leaves equal SHA-256 values recomputed in the test with `sha2`, 32 bytes each. Pins the 128-bit collision layer the residual names (property row 50).
- **Also accepted (stack 0189a56312, e5f8383728):**
  - the requirement's `threshold` and `policy_hash` must equal the signed proposal's, because the proposal's digest covers only the approver list;
  - the count uses the signed proposal's threshold;
  - `ApprovalSetBody` is Serialize-only;
  - `ApprovalSetBodyWire` has `deny_unknown_fields` and no `From` into the body;
  - a reload re-verifies, rebuilds, and compares `to_wire`;
  - two compile-fail doctests.
  - Test: `requirement_with_a_lower_threshold_than_the_signed_proposal_is_refused`.
