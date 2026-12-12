# W2c: `chio-kernel-core` on ML-DSA-87: role-resolved verifiers, role-bound signers, typed key ids, rebuilt Kani harnesses

Master plan section 6, wave 2, the `chio-kernel-core` row. Size L (about a week: 15 source and test files with crypto call sites, 8 Kani harnesses, 6 gate scripts). Owner WS2, one worker.

Evidence tags: **[V]** read by the card author with `git show <ref>:<path>` on arc `origin/main` at `2949907fc5` (also the base of `origin/project/pq-cutover` at `8289ac7a64`, which changes no file in this crate), on `origin/pq/w1a` at `a8dbaf718b`, or on `origin/pq/a1a` at `0ce57e0a90` where the ref is named; **[U]** not verified (section 9). The crate lives at `crates/kernel/chio-kernel-core` [V `ls-tree`; 49 files]. Line numbers are `origin/main` numbers unless tagged `a1a`. A1a renames the floor entry points and deletes `CryptoFloorRejected` in this crate (9 files [V `git diff --stat origin/main...origin/pq/a1a`]); this card uses the A1a names.

## 1. Goal

On this branch `chio-kernel-core` uses only w1a's and w1b's types: ML-DSA-87 `PublicKey` and `Signature`, `KeyId`, `Signer`, wrapper v2, `AuthorityRole`, `RoleSigner`, `RoleKeyResolver`. Every verifier resolves its trusted key by a role fixed inside the verifier (capabilities `Capability`, checkpoints `Checkpoint`) and verifies under that resolved key, never under a key the artifact carries. Receipt and checkpoint signing accept only a signer bound to the `Receipt` or `Checkpoint` role. Identities, digests and comparisons are over bodies and `KeyId`s, never over signature bytes or hex text. The crate's tests, its portable build and its 34 Kani harnesses pass, apart from the items held in section 9. There is no Ed25519 path, no algorithm member, no feature flag that keeps an old path.

## 2. Branch

`pq/w2c`, from `project/pq-cutover` after w1b has merged into it and the body freeze has delivered the schema files named in section 5. Merges back into `project/pq-cutover`.

## 3. Files and crates

### 3.1 Public API after this card (`chio_kernel_core`)

```rust
use chio_core_types::crypto::{AuthorityRole, KeyId, KeyResolver, PublicKey, RoleKeyResolver, RoleSigner, SealSignature, Signer};

// capability_verify.rs
pub struct VerifiedCapability {                 // fields private; no Deserialize (compile_fail doctest kept)
    id: String,
    subject: KeyId,                             // was subject_hex: String
    issuer: KeyId,                              // was issuer_hex: String
    scope: ChioScope,
    issued_at: u64, expires_at: u64, evaluated_at: u64,
    delegated_budget: Option<DelegatedBudget>,  // new: parent capability id and requested share, read from the verified token
    security_bound: bool,                       // new: token carried a security binding
    aggregate_budget: bool,                     // new
    cumulative_approval: bool,                  // new
}
impl VerifiedCapability { pub fn subject(&self) -> KeyId; pub fn issuer(&self) -> KeyId; /* id, scope, times as today */ }

pub trait TrustRootResolver { fn trust_root_scope_hash(&self, issuer: &KeyId) -> Option<ScopeHash>; }

// Every public entry point (A1a names): verify_capability, verify_capability_with_budgets,
// verify_capability_with_negotiation, verify_capability_with_trusted (deleted, see 3.2),
// verify_capability_with_trust_root, verify_capability_with_resolver, verify_capability_full,
// verify_capability_full_with_root, verify_capability_full_with_evidence:
//     `trusted_issuers: &[PublicKey]`  becomes  `keys: &dyn RoleKeyResolver`.
pub fn verify_capability(token: &CapabilityToken, keys: &dyn RoleKeyResolver, clock: &dyn Clock)
    -> Result<VerifiedCapability, CapabilityError>;
pub(crate) fn admit_delegated_budget(verified: &VerifiedCapability, budgets: &mut dyn BudgetRegistry)
    -> Result<(), CapabilityError>;           // takes the verified value, not the token

// evaluate.rs
pub struct EvaluateInput<'a> { pub request: &'a PortableToolCallRequest, pub capability: &'a CapabilityToken,
    pub keys: &'a dyn RoleKeyResolver,         // was trusted_issuers
    pub clock: &'a dyn Clock, pub guards: &'a [&'a dyn Guard], pub session_filesystem_roots: Option<&'a [String]> }
KernelCoreError::SubjectMismatch { expected: KeyId, actual: String }

// receipts.rs
pub struct ReceiptSigner<'a>(/* &'a RoleSigner whose role() is Receipt; cfg(kani) model variant */);
impl<'a> ReceiptSigner<'a> { pub fn new(signer: &'a RoleSigner) -> Result<Self, ReceiptSigningError>; }
pub enum ReceiptSigningError {
    RoleMismatch { role: AuthorityRole },      // new: the RoleSigner is not Receipt
    SignerKeyMismatch,                         // was KernelKeyMismatch
    ContentHashMismatch { recomputed: String, claimed: String },
    SigningFailed(String),
}
pub fn sign_receipt(body: ChioReceiptBody, signer: &ReceiptSigner<'_>, canonical_content: &[u8]) -> Result<ChioReceipt, ReceiptSigningError>;
pub fn sign_receipt_relaying_trusted_body(body: ChioReceiptBody, signer: &ReceiptSigner<'_>) -> Result<ChioReceipt, ReceiptSigningError>;
pub fn sign_receipt_with_handle(body: ChioReceiptBody, signer: &ReceiptSigner<'_>, handle: ReceiptSigningHandle) -> Result<ChioReceipt, ReceiptSigningError>;

// evidence_verify.rs
pub struct CheckpointSigner<'a>(/* &'a RoleSigner whose role() is Checkpoint; cfg(kani) model variant */);
impl<'a> CheckpointSigner<'a> { pub fn new(signer: &'a RoleSigner) -> Result<Self, CheckpointError>; }
pub struct CheckpointSigningContext<'a> { pub signer: CheckpointSigner<'a>, pub issued_at: UnixMillis, pub receipt_key_log: ReceiptKeyLog }
pub struct SignatureVerifiedCheckpoint<'a> { checkpoint: &'a KernelCheckpoint }   // was VerifiedCheckpoint
pub struct IntegrityOnlyCheckpoint<'a> { checkpoint: &'a KernelCheckpoint }       // new; never converts to the type above
pub struct SealedCheckpoint<'a> { checkpoint: SignatureVerifiedCheckpoint<'a>, seal_key: KeyId }  // new; held (B1 and S-S4)
pub fn verify_checkpoint_signature<'a>(checkpoint: &'a KernelCheckpoint, keys: &dyn RoleKeyResolver) -> Result<SignatureVerifiedCheckpoint<'a>, CheckpointError>;
pub fn validate_checkpoint<'a>(checkpoint: &'a KernelCheckpoint, keys: &dyn RoleKeyResolver) -> Result<SignatureVerifiedCheckpoint<'a>, CheckpointError>;
pub fn verify_checkpoint_integrity<'a>(checkpoint: &'a KernelCheckpoint, keys: &dyn KeyResolver) -> Result<IntegrityOnlyCheckpoint<'a>, CheckpointError>;
pub fn verify_checkpoint_seal<'a>(checkpoint: SignatureVerifiedCheckpoint<'a>, seal: &SealSignature) -> Result<SealedCheckpoint<'a>, CheckpointError>;  // interim only; refuses until B1 and S-S4
pub fn checkpoint_log_id(checkpoint: &KernelCheckpoint) -> String;   // "local-log-" + signer KeyId hex
// Every other public function of evidence_verify.rs that takes `trusted_kernel_keys: &[PublicKey]` takes `keys: &dyn RoleKeyResolver`.
// Deleted: verify_integrity_embedded_key, verify_integrity_embedded_key_set, verify_integrity_embedded_key_predecessor.
CheckpointError::{RoleMismatch { role: AuthorityRole }, UntrustedSigner /* was UntrustedKernelKey */, SealDelegationUnavailable}

// passport_verify.rs (interim; section 9, B3)
pub struct PortablePassportBody { /* .. */ pub issuer: KeyId, /* .. */ }   // was PublicKey
pub fn verify_parsed_passport(envelope: &PortablePassportEnvelope, authority_keys: &[PublicKey], clock: &dyn Clock) -> Result<VerifiedPassport, VerifyError>;

// normalized.rs
pub struct NormalizedCapability { pub id: String, pub issuer: KeyId, pub subject: KeyId, /* scope, times */ }  // was issuer_hex, subject_hex
```

Rules behind the API.

- **Verification resolves, then verifies under the resolved key.** Each verifier reads the artifact's signer `KeyId` (`token.issuer`, `checkpoint.body` signer), calls `ensure_schema_role(<schema>, <role>)` once, resolves `keys.resolve(<role>, &id)`, refuses `None` as `UntrustedIssuer` / `UntrustedSigner`, and verifies with the core type's pinned verifier (`CapabilityToken::verify_signature(&resolved)`, `origin/pq/w1a:crates/core/chio-core-types/src/capability/token.rs:735` [V]; `verify_wrapped_bytes(&resolved, CHECKPOINT_SCHEMA, ..)`). The role is a constant in the verifier, never a caller parameter. Roles used: `Capability` for `CHIO_CAPABILITY_SCHEMA` and the aggregate budget and cumulative approval root bindings; `Checkpoint` for `chio.checkpoint_statement.v1`; `Receipt` for `chio.receipt.v1`; `Subject` for the delegation link (all four named in w1b section 3.4 [V]).
- **Optional-family roots** (`verify_aggregate_invocation_budget`, `verify_cumulative_approval_constraints` in `chio-core-types`) receive `core::slice::from_ref(&resolved_issuer_key)`, the one key that verified the token, not the caller's whole trust set (today `capability_verify.rs:607, 629` pass `trusted_issuers` [V]).
- **Role-bound signers.** `ReceiptSigner::new` and `CheckpointSigner::new` refuse a `RoleSigner` whose `role()` is not `Receipt` / `Checkpoint` with `RoleMismatch`, before any key read. The w1b `RoleSigner` also refuses a wrapper outside its role, so the check is made twice by design: once by type at construction (cheap, Kani-visible), once by schema digest at signing. Under `cfg(kani)` each newtype has a `pub(crate) fn from_model(&'a dyn Signer)` constructor and no other path builds the model variant; the role refusal is then established by w1b's `RoleSigner` tests, recorded as a new entry in `formal/assumptions.toml` (proposed name `ASSUME-ROLE-SIGNER-REFUSAL`, naming w1b's `role_refuses_a_schema_with_no_row` and `receipt_role_refuses_execution_nonce_schemas`).
- **Receipt signer identity.** `sign_receipt_relaying_trusted_body` compares `body` signer `KeyId` with `signer.public_key()?.id()` (32-byte compare) and refuses with `SignerKeyMismatch` before signing; the core `ChioReceipt::sign` repeats the check against the outcome key (`origin/pq/w1a:.../receipt/body.rs:286-298` [V]), which covers a rotating signer.
- **N6 issuance.** Source the [presentable receipt subject](f2-disclosure.md) from the verified effective `VerifiedCapability::subject()` for the same operation and tenant. Carry it through receipt signing and handle-based paths before computing the ID. A relayed body needs independent evidence of the same binding. Never backfill from the request or signer. Test two valid subjects against otherwise identical bodies, refusal on mismatch and no N6 eligibility for legacy records or refusals without verified capability evidence.
- **Subject binding is typed.** `evaluate` parses `request.agent_id` with `KeyId::from_hex` (strict: 64 lowercase hex; `origin/pq/w1a:.../crypto/key_id.rs:59` [V]) and compares `KeyId`s. A malformed `agent_id` is a `SubjectMismatch` deny, never a string comparison.
- **Post-verify steps read only the verified value.** `finish_verified_evaluation` reads the security-binding flag, the aggregate and cumulative flags and the delegated-budget admission from `VerifiedCapability`, which `verify_capability_base` fills from the same token value it verified. `admit_delegated_budget` takes `&VerifiedCapability`.
- **Identity over bodies.** `lineage.rs` compares the negotiated root and the delegation prefix by the canonical bytes of the signing bodies (`signing_body()`, `DelegationLink::body()`), not the whole signed values; each copy's signature is still verified on its own path.
- **Domain-separated digests owned by this crate.** `checkpoint_body_sha256` becomes SHA-256(`"chio.checkpoint-body-digest.v1\0"` ‖ canonical body); the chain leaf becomes the RFC 6962 leaf hash of (`"chio.checkpoint-chain-leaf.v1\0"` ‖ canonical leaf JSON). Both change signed fields (`previous_checkpoint_sha256`, `chain_root`), so the body freeze records the two domains (the hedged-signing rule in `cutover-wave-items.md` asks the freeze to record changed digest domains). If the freeze owner refuses either, the worker stops and asks.
- **Two results for checkpoints.** No function returns a bare success for a signature-only check: `SignatureVerifiedCheckpoint` names its level, `IntegrityOnlyCheckpoint` names a check under an untrusted key table, and `SealedCheckpoint` is the only route to archive evidence. Until B1 and S-S4 land, `verify_checkpoint_seal` returns `SealDelegationUnavailable` for every seal and does not call `verify_sealed`, so the crate takes no `slh-dsa` path in its portable build yet.

**Writer handoff.** Keep the w2c core context borrowed and scoped to one batch. The std host (w3a) passes an owned issuance provider through the store interface. Resolve a fresh role-checked signer and verified Receipt head at the writer before each batch. Never retain a borrowed signer, a raw key or the head captured at registration in the writer. No thread or storage dependency enters this core API.

**S-S4, lead 23:27 and 23:28 ET.** The freeze supplies the core `ReceiptKeyLog` wire type and required `KernelCheckpointBody.receipt_key_log` (f1-kernel-artifacts section 5.6). Copy the full binding into the canonical body before the Checkpoint-role signature. The SLH-DSA checkpoint seal covers the very same wrapper. The enclosing receipt `tree_size` remains the batch count (`2cf155dc0e` evidence_verify.rs:1665-1674). The local display id and chain-leaf projection (lines 204-246) do not prove the binding.

The two-argument seal verifier above is a refusal stub (`2cf155dc0e`:1614-1619). Replace it when enabled with a verifier requiring independent policy pins and evidence for the binding. No bare position, deserialized verification flag or caller-selected log is sufficient. Keep the portable verifier free of SQLite. Validate the signed closed tuple against the independently trusted Receipt log, the exact witnessed key-log checkpoint body hash and its checked tree size. Verify cold-root delegation, authoritative revocation state, both signatures, and the exact history proof per f1-seal section 10 before constructing `SealedCheckpoint`. Use portable proof validation with private constructors. The host supplies evidence bytes, never a verdict. A later seal can cover the exact bound checkpoint through a verified chain of checkpoint body digests and consistent Merkle history. A later tree root by itself cannot prove the earlier checkpoint body. Leave all constructors closed until the checks exist. Wave 3 still owns the artifact-level comparison and both-proof result.

### 3.2 crates/kernel/chio-kernel-core/src

| Path | Change |
|---|---|
| `capability_verify.rs` | Lines 38-39: imports `KeyId`, `RoleKeyResolver`, `AuthorityRole`, `ensure_schema_role`. 61-108: struct and accessors per 3.1 (`subject_hex`, `issuer_hex` deleted). 200-260 (`verify_capability_base`; a1a 186-240): replace `trusted_issuers.contains(&token.issuer)` (211; a1a 196) and `verify_integrity_embedded_key()` (a1a 211-217, including the `SignatureAlgorithmMismatch` arm, which w1a deletes) with resolve-then-`verify_signature(&resolved)`; `Ok(false)` and `Err(SignatureRejected)` are `InvalidSignature`, any other error `Internal`; fill the four new fields from the token at 251-259 (a1a 231-239); `to_hex()` at 253-254 goes. 262-295: `admit_delegated_budget(&VerifiedCapability, ..)`. 333-343 `verify_capability_with_trusted`: delete (its only job was collecting a `Vec<PublicKey>`; no caller outside this crate [U: grep under `crates/kernel` only]). 367-382 `TrustRootResolver` keyed by `&KeyId`; the closure impl follows. 590-632: pass the resolved issuer key, not `trusted_issuers`. 646-662 `verify_delegation_chain_shape`: `final_delegatee != token.subject` compares `KeyId`s after the freeze. 681-682: `trust_root_scope_hash(&token.issuer)` with the id. |
| `capability_verify/lineage.rs` | 8-16: `trusted: &dyn RoleKeyResolver`. 26-28: resolver by `KeyId`. 29-37: compare `canonical_json_bytes(&direct_root.signing_body())` with the root's, not the whole tokens [V both sides include `signature`]. 53: base verify through the resolver. 60-63: `KeyId` comparisons. 64-71: compare the canonical bytes of `link.body()` for each link of the two prefixes, not the signed links. |
| `evaluate.rs` | 34-52 imports. 57-71 `EvaluateInput.keys`. 122-137 and 174-180: `SubjectMismatch { expected: KeyId, actual: String }`, reason text prints `expected.to_hex()`. 394-411 (a1a 368-385) and 424-444 (a1a 398-418): read the flags from `verified`, not `input.capability`. 447-453 (a1a 421-427): parse `agent_id` as `KeyId`. 504 (a1a 478): `admit_delegated_budget(&verified, budgets)`. Module docs 6-8 and 246-259: "agent_id equals the capability subject key id". Test module 530-886: `trusted_issuers` becomes a local `PinnedRoleKeys` test resolver; `to_hex()` on keys becomes `id().to_hex()`. |
| `receipts.rs` | Whole file. 1-12: module doc and imports (`SigningBackend` goes; "FIPS-capable" text goes). 14-35: error enum per 3.1. 72-101: `signer: &ReceiptSigner<'_>`. 133-164: key read through the newtype; 153-154 (`algorithm()` comparison and key equality) become one `KeyId` comparison. 166-205 (`cfg(kani)` model): `SigningWrapper::from_digests([0; 64], [0; 64])` (w1a 64-byte digests, `origin/pq/w1a:.../crypto/wrapper.rs:100` [V]); `signer.sign(SigningMessage::of_wrapper(&w))?` returns a `SigningOutcome`; refuse with `SignerKeyMismatch` when `outcome.public_key.id()` differs from the body signer id (the model now mirrors the production post-sign identity check); take `outcome.signature`. 207-209: `ChioReceipt::sign(body, signer.as_signer())`. 245-256 unchanged apart from the type. |
| `evidence_verify.rs` | 27: imports. 53-63, 75-77: error variants per 3.1. 119-126 `checkpoint_log_id`: `format!("local-log-{}", signer_key_id.to_hex())`; the `ed25519_bytes()` branch and the hex-text fallback go [V 121-123]. 145-150 and 152-191: domain-separated digests per 3.1. Every `trusted_kernel_keys: &[PublicKey]` parameter (276, 327, 340, 467, 544, 574, 599, 724, 811, 949, 1133, 1150, 1223, 1303, 1365, 1392, 1557, 1565 [V grep]) becomes `keys: &dyn RoleKeyResolver`. 1329-1353: rename to `SignatureVerifiedCheckpoint`; add `IntegrityOnlyCheckpoint` and `SealedCheckpoint` with private fields and no `Deref` into each other. 1363-1387 `verify_checkpoint_signature`: already verifies under the matched trusted key [V 1371-1382]; it now resolves by role `Checkpoint` and calls `ensure_schema_role(CHECKPOINT_SCHEMA, Checkpoint)`. 1398-1439: delete the three `verify_integrity_embedded_key*` functions; add `verify_checkpoint_integrity` over a `KeyResolver` (a `KeySet` from the envelope's `keys` table, re-hashed by w1b). Add `verify_checkpoint_seal` (held). |
| `evidence_verify/builders.rs` | 3, 8-11: `CheckpointSigningContext { signer: CheckpointSigner<'a>, issued_at, receipt_key_log }` (A2 first makes it `&dyn SigningBackend`, card a2 section 3 [V]). 121: body signer from `signer.public_key()?.id()` (or `public_key()` until the freeze renames the field). 127-131: sign through `sign_wrapped_for_identity` with the signer's own key, error to `CheckpointError::Serialization`. |
| `evidence_verify/consistency.rs`, `evidence_verify/claims.rs` | No key or signature use [V grep]; they follow the digest change only. |
| `passport_verify.rs` | 39: imports. 62-63: `issuer: KeyId`. 96-97, 115-118: `VerifiedPassport.issuer: KeyId`. 203-216: find the pinned key whose `id()` equals `issuer` and verify under that key, not under a carried key. 243-296: `from_hex_nibble` refuses upper case (292-293), so one payload has one text form. Docs 39 and 239-242 ("lowercase hex for Signature / PublicKey") are rewritten. Everything else waits for B3. |
| `normalized.rs` | 302-309, 347-378: `issuer`, `subject` as `KeyId` from `token.issuer` / `verified.issuer()`. 837-857 test: resolver in place of the slice. |
| `fuzz.rs` | 50-149: every receipt is verified with `verify_signature(&fuzz_receipt_key())`, where `fuzz_receipt_key()` is `Keypair::from_seed(&[0x5a; 32]).public_key()`; only receipts that verify are pushed into `verified` (today every decoded receipt is pushed, 98-99 [V]); the chain check compares signer `KeyId`s. Docs 17-48 and 117-129 updated. Wave 8 re-signs the corpus seeds under that seed. |
| `lib.rs` | 37-44 doc ("`SigningBackend`" names); re-exports 107-143 per 3.1 (`ReceiptSigner`, `CheckpointSigner`, the three checkpoint types; `verify_capability_with_trusted` gone). |
| `kani_public_harnesses.rs` | Section 3.3. |
| `capability_verify_tests.rs`, `evidence_verify/tests.rs`, `evidence_verify/tests/consistency.rs`, `evidence_verify/claims_tests.rs` | Mechanical: a local `PinnedRoleKeys` resolver replaces `&[PublicKey]` and `std::slice::from_ref(&checkpoint.body.kernel_key)`; `RoleSigner::new(AuthorityRole::Checkpoint, Arc::new(kp))` builds signing contexts; `signature.to_hex()` becomes `to_text()` (`evidence_verify/tests.rs:1352`). Deletions and new tests in section 7. |

Not changed [V grep: no key or signature use]: `accounting.rs`, `accounting/*`, `budget_split.rs`, `budget_split/*`, `clock.rs`, `formal_aeneas.rs`, `formal_core.rs`, `guard.rs`, `scope.rs`, `revocation_view.rs`, `kani_harnesses.rs`, `kani_public_harnesses/revocation.rs`, `accounting/kani.rs`.

### 3.3 Kani harnesses (cutover item "Kani rebuild"; w1a section 10 hands these to wave 2)

All in `src/kani_public_harnesses.rs`. No harness is deleted or renamed: names are the keys of `.kani/harnesses.toml`, `scripts/check-kani-public-harnesses.py` (lines 39-46, 305-306 [V]) and `docs/formal/COVERAGE.md`.

| Lines | Item | Change |
|---|---|---|
| 15 | imports | `SigningBackend` goes; `Signer`, `SigningOutcome`, `KeyId`, `PUBLIC_KEY_LEN`, `SIGNATURE_LEN`. |
| 45-57 | `public_key`, `p384_public_key` | One fixture: `PublicKey::from_bytes_with_id([seed; PUBLIC_KEY_LEN], KeyId::from_bytes([seed; 32]))` (`origin/pq/w1a:.../crypto.rs:128` [V], `cfg(kani)` only). The P-384 fixture goes; the mismatch harness uses seed 11 against seed 12. |
| 72-92 | `unsigned_capability` | Issuer and subject from the fixture (or `KeyId`s after the freeze); `signature: Signature::from_bytes(&[0; SIGNATURE_LEN]).unwrap_or_else(|_| unreachable!(..))`. |
| 127-135, 300-318 | `public_verify_capability_rejects_untrusted_issuer_before_signature`, `public_evaluate_rejects_untrusted_issuer_before_dispatch` | An empty `RoleKeyResolver` (resolves nothing) in place of `&[]`. Property unchanged: refusal before any signature work. |
| 320-343 | `DeterministicBackend` | Becomes `ModelSigner`, `impl Signer`: `public_key()` returns the seed-12 fixture; `sign()` returns `SigningOutcome { public_key: fixture(12), signature: zeros }`. Used only through `ReceiptSigner::from_model`. The doc comment about the recursive hybrid key variant goes (w1a removed it). |
| 345-376 | `receipt_body` | Signer field from the fixture id. |
| 378-461 | the four `public_sign_receipt_*` harnesses | Through `ReceiptSigner::from_model(&ModelSigner)`. The two accept harnesses (399-411, 441-461) stop asserting `receipt.signature == Signature::from_bytes(&[0; 64])` (a 4,627-byte compare, and an assertion about one signer's output); they assert `Ok`, the receipt id and the signer key id. That the signature is the signer's is covered by `sign_receipt_returns_a_signature_that_verifies_under_the_signer` (section 7). |
| 859-975 | `verify_receipt_roundtrip` | Delete the determinism arm's `assert_eq!(honest, resigned)` (974) and its comment (964-971): it asserts that re-signing gives the same signature, which ML-DSA hedged signing does not. Keep `assert!(model_verify(signer_id, message_class, resigned))`. Comments 859-867, 903-906 name ML-DSA-87 and aws-lc-rs, not ed25519-dalek or ECDSA. |
| 1832-1845 | `verify_signing_wrapper_layout` | 64-byte digests; asserts `&wrapper[..24]`, `wrapper[23] == 0`, `&wrapper[24..88]`, `&wrapper[88..152]`. |

Manifest and gates (`.kani/harnesses.toml` [V lines 49-200]):

- `public_sign_receipt_rejects_kernel_key_mismatch_before_signing` and `public_sign_receipt_accepts_matching_kernel_key` (109-127): `memcmp_unwind = 66` with the comment "65-byte SEC1 key" becomes 33 (every key comparison is a 32-byte `KeyId` compare; w1a section 10 arithmetic).
- `public_sign_receipt_refuses_content_hash_mismatch` and `public_sign_receipt_accepts_matching_content_hash` (133-151): `public_key_eq_unwind = 8` becomes 33.
- `verify_signing_wrapper_layout` (197-200): `default_unwind = 2` is recomputed for 64-byte slice compares (expected 65) [U].
- The note at 56 ("Concrete Ed25519 + canonical-JSON path") is rewritten.
- `scripts/check-kani-public-harnesses.py`, `scripts/check-rust-verification-gates.sh` and `scripts/run-kani-manifest.sh` validate the fields; they are re-run, and edited only if a pin names a changed line [U].
- `formal/assumptions.toml`: the new `ASSUME-ROLE-SIGNER-REFUSAL` entry (3.1).
- `formal/proof-manifest.toml` mirror rows for `receipts.rs::sign_receipt` (586-592 [V]), `evaluate.rs` (546, 1314) and `evidence_verify.rs` (668): `normalized_sha256` and `symbol_sha256` re-pinned; the Lean transliteration `formal/lean4/Chio/Chio/Core/Receipt.lean` gains the role refusal if `scripts/check-mapping.sh` requires the model to follow [U].
- Unwind numbers are arithmetic, not measurements. If a harness exceeds its bound or timeout, the worker reports the number; no bound is raised without the steward.

### 3.4 Tests, docs and manifest in the crate

| Path | Change |
|---|---|
| `tests/portable_build.rs` | Nine `Ed25519Backend::new(..)` sites (615, 648, 694, 730, 829, 869, 895, 921, 962 [V]) become `ReceiptSigner::new(&RoleSigner::new(AuthorityRole::Receipt, Arc::new(kp)))`. `agent_id` from `id().to_hex()` (129, 581). The test at 728-789 is replaced (section 7). |
| `tests/passport_verify.rs` | Mechanical; comment at 115 names ML-DSA-87. |
| `tests/security_binding.rs`, `tests/signed_lineage.rs`, `tests/property_evaluate.rs`, `tests/mutation_boundaries.rs`, `tests/normalized_proptest.rs`, `tests/scope_proptest.rs`, `tests/revocation_view_concurrency.rs`, `tests/adversarial_suite.rs` | Mechanical (resolver, `id().to_hex()`); `signed_lineage.rs:23-28` `resign` keeps working through `Keypair::sign_wrapped` (now `Result`). |
| `tests/dudect/mac_eq.rs` | Deleted (section 7). |
| `Cargo.toml` | Delete the `[[test]] dudect_mac_eq` block (85-89) and the `mac_eq` sentence of the `dudect` comment (41-47, 69-75). Description line 3 unchanged. No dependency change: `chio-core-types` already carries the suite (w1a). |
| `README.md`, `ARCHITECTURE.md` | The doctest at README 15-19 calls `verify_passport(b"{}", &[], &clock)` and still compiles; lines 39-45 say "role-resolved issuer key" and "Receipt-role signer". ARCHITECTURE "Data and control flow" (a1a) names role resolution. |
| `mutants.toml` | Unchanged; it lists files, not symbols [V 16-19]. |

### 3.5 Outside the crate

| Path | Change |
|---|---|
| `ci-gates/pq-cutover-frontier.toml` | Add the row `name = "chio-kernel-core"`, `wave = "w2c"`, commands: the first four of section 8 (w0 row format [V]). |
| `.kani/harnesses.toml`, `formal/assumptions.toml`, `formal/proof-manifest.toml` | 3.3. |
| `scripts/check-self-key-verify.py` | Rows 119 (`passport_verify.rs`, `verify_parsed_passport`, `GUARDED`) and 232 (`capability_verify.rs`, `verify_capability_base`, `GUARDED`) [V]: both sites stop verifying under a carried key, so the rows are removed or reclassified `PINNED`, whichever the script's observed multiset requires. |
| `.github/workflows/dudect.yml` | Remove `mac_eq` at 60, the matrix entry 101-103 and the loop item at 273 [V]. |
| `docs/fuzzing/continuous.md` | Lines 375 and 383-388 name the deleted harness; the row goes (wave 9 owns docs; this one line follows the deletion so the docs never name a missing file). |
| `docs/formal/COVERAGE.md` | Regenerated by `cargo xtask gen proof-coverage` (it hashes these source files, 1546-1568 [V]). |

## 4. Plan corrections that apply

- Master plan 3 and 3.1: one suite, wrapper v2, `KeyId`, no `algorithm` member, `RoleSigner` and `AuthorityRole` from `chio-core-types`; "every verifier entry point takes the expected role and resolves keys per role".
- Master plan 5.1: two trust modes (pinned role keys, or cold root and key directory; this crate serves the first through `RoleKeyResolver`); two verification results, no bare success; archive verification needs both the key-log proof and the artifact's inclusion under a sealed head, "do not merge them".
- Master plan 5.2: the signer field is `signer` in receipts and checkpoints, `issuer`, `subject`, `delegator`, `delegatee` in capabilities, all `KeyId`. `KernelAuthorities` is wave 3, not here.
- Section 12, row `ws2-kernel-authorities.md`: `KernelAuthorities` at wave 3; field name `signer`; no `kind` member.
- w1a section 10: wave 2 rebuilds the kernel-core Kani fixtures with `from_bytes_with_id`, 64-byte `from_digests`, recomputed `memcmp_unwind`, re-pinned scripts; none deleted.
- `cutover-wave-items.md`, "Hedged signing breaks identity hashes": the grep for identities, digests and dedup over signature bytes, listed in section 10 with fixes. "Kani rebuild": this card takes it for `chio-kernel-core`; the steward removes the kernel-core half from the holding file.
- w1b 3.4: roles `Capability`, `Subject`, `Receipt`, `Checkpoint`; `chio.portable-agent-passport.v1` "refused by ruling, with no row".
- a8x and a8x-0: the not-before skew lives in `formal_aeneas.rs::classify_time_window`; this card does not touch it.

**Author decisions the plan does not state** (for the steward to confirm or overturn):

1. Verifiers take `&dyn RoleKeyResolver` and fix the role internally; no public verifier takes a role argument.
2. `ReceiptSigner` and `CheckpointSigner` check the role by type at construction; their `cfg(kani)` model constructor rests on a new formal assumption.
3. The three `verify_integrity_embedded_key*` checkpoint functions are deleted; an integrity-only check needs an explicit key table and returns a type that cannot stand in for a verified checkpoint. Callers in `chio-kernel` (wave 3) and `chio-store-sqlite` (wave 5; 15 call sites [V grep]) move to a resolver.
4. `VerifiedCapability` carries every token value that evaluation reads after verification.
5. `agent_id` is the subject's `KeyId` in strict hex.
6. The receipt display id is `local-log-<KeyId hex>`. The independent Receipt key-log id is derived by K7.
7. The two checkpoint digests gain domain strings (proposed names in 3.1), recorded at the body freeze.
8. `tests/dudect/mac_eq.rs` is deleted: it times equality of public signatures, which are not secrets, and calls the result a MAC compare. Kernel-core holds no secret and no MAC [V grep for hmac, ct_eq, subtle, zeroize, secret: none].
9. Kani harness names stay; accept harnesses stop comparing signature bytes.
10. **Conflict with w2a section 5** ("Receipt-log archive verification (`chio-kernel-core` wave 2 ...) consumes `KeyringVerification::require_archive_verified`"): `chio-kernel-core` is `no_std` and wasm-portable, and `chio-keyring` needs `std` and `rusqlite` (`crates/security/chio-keyring/Cargo.toml:15-18` [V]). This card supplies the receipt-log half (`SealedCheckpoint`, and inclusion under it); the type that requires both proofs lives in a `std` crate in wave 3.
11. The fuzz entry verifies under a fixed seed key; the fuzzer cannot forge, so the corpus is re-signed under that key in wave 8.

## 5. Dependencies and overlaps

- **Must be on `project/pq-cutover` first:** A1a (floors gone, entry points renamed in this crate), A2 (`CheckpointSigningContext` on a signing trait), w1a, w1b (`RoleSigner`, `RoleKeyResolver`, `ensure_schema_role`, `SealSignature`), w0 (frontier file and `scripts/check-pq-cutover-frontier.py`).
- **Body freeze:** the capability, delegation-link, receipt and checkpoint schema files with `KeyId` fields named per 5.2, and the `keys` placement for capability tokens and checkpoints. Whether the Rust structs in `chio-core-types` change to `KeyId` with the freeze or in a separate card is not stated by the plan [U]; this card's code is written so that each site reads `KeyId` from the field or from `PublicKey::id()`, whichever the struct holds when the worker starts.
- **a8x-0** owns `formal_aeneas.rs::classify_time_window` and its proofs; no overlap in lines. If both are open, a8x-0 merges first.
- **Callers outside the crate** break and are fixed by their own waves: `chio-kernel` (wave 3: `checkpoint.rs`, `receipt_store` fixtures, `tests/retention.rs`), `chio-kernel-browser` and `chio-kernel-mobile` (`subject_hex`, `issuer_hex`, `verify_passport`, `trusted_issuers`; wave [U]), `chio-cpp-kernel-ffi`, `chio-store-sqlite` (wave 5), `chio-anchor` and `chio-settle` (wave 4 and 3; they use `describe_checkpoint_equivocation`, `build_inclusion_proof`, unchanged), `chio-control-plane`, `chio-process` tests.
- **Files shared:** `.kani/harnesses.toml` (kernel-core rows only; the `chio-attest-verify` wave owns its rows), `formal/assumptions.toml` (one new entry), `scripts/check-self-key-verify.py` (two rows).
- Frontier rows are sorted by name; a conflict with another wave-2 row is resolved by keeping both.

## 6. Must not change

- Verdict semantics: issuer trust, time window (the a8x-0 predicate), subject binding, scope matching, guard order and fail-closed guard errors, sibling-sum budget admission after every deny-capable check.
- WYSIWYS: `sign_receipt` recomputes `content_hash` before any key read or signing work; `sign_receipt_with_handle` consumes its handle. `sign_receipt_relaying_trusted_body` stays a public, named trust seam (finding F9, for the lead).
- Checkpoint rules: statement validation (`evidence_verify.rs:1441-1507`), successor position, continuity, consistency anchoring, equivocation detection over body digests, inclusion proofs.
- `no_std + alloc` and the wasm32 build; `#![forbid(unsafe_code)]`; the clippy denies in `lib.rs:1-14`.
- The `revocation-view`, `fuzz`, `kani`, `std` features keep their meaning; `dudect` keeps `scope_subset`.
- Schema ids and the content of signed bodies beyond the freeze changes, including the required S-S4 `receipt_key_log` binding, signer key id and the two digest domains of 3.1.
- No old name survives: no alias for `VerifiedCheckpoint`, `KernelKeyMismatch`, `subject_hex`, `issuer_hex`, `trusted_issuers`.

## 7. Tests

Every security property has a named negative test. A counting `Signer` double (records calls) proves "before signing" claims.

**Add**

`src/capability_verify_tests.rs`
- `capability_issuer_resolved_under_another_role_is_untrusted` (issuer key registered only as `Receipt`)
- `capability_issuer_absent_from_the_resolver_is_untrusted`
- `capability_carrying_a_trusted_issuer_id_but_signed_by_another_key_fails_signature`
- `capability_with_one_body_byte_changed_fails_signature`
- `aggregate_root_signed_by_a_trusted_key_other_than_the_issuer_is_refused` (only the resolved issuer key reaches the family-root check)
- `trust_root_resolver_is_keyed_by_issuer_key_id`
- `verified_capability_carries_the_budget_admission_of_the_verified_token`
- doc test `compile_fail`: `admit_delegated_budget` does not accept `&CapabilityToken`

`tests/signed_lineage.rs`
- `negotiated_root_resigned_over_the_same_body_is_accepted` (hedged: two signatures, one body)
- `negotiated_root_with_another_body_is_refused` (kept from 295-318 as its own test)
- `delegation_prefix_with_resigned_links_over_the_same_bodies_is_accepted`
- `delegation_prefix_with_a_changed_link_body_is_refused`

`src/evaluate.rs` tests
- `agent_id_not_in_strict_key_id_hex_is_refused` (upper case, `0x`, 63 and 65 characters, `pk1.` text)
- `agent_id_of_another_key_is_refused`
- `security_bound_flag_comes_from_the_verified_capability`

`tests/portable_build.rs`
- `receipt_signer_with_a_non_receipt_role_is_refused_before_signing` (`Dispatch`, `Capability`, `Checkpoint`; the counting signer records no call)
- `receipt_body_naming_another_signer_is_refused_before_signing`
- `relay_path_refuses_a_non_receipt_role`
- `sign_receipt_returns_a_signature_that_verifies_under_the_signer`
- `receipt_signature_verifies_only_over_its_own_body` (replaces the deleted test below: each of two receipts differing only in economic authorization verifies under its own body and fails under the other's)
- `two_signatures_over_one_receipt_body_both_verify`

`src/evidence_verify/tests.rs`
- `checkpoint_signer_with_a_non_checkpoint_role_is_refused`
- `checkpoint_signed_by_a_receipt_role_key_is_untrusted`
- `checkpoint_signer_absent_from_the_resolver_is_untrusted`
- `checkpoint_log_id_is_the_signer_key_id`
- `checkpoint_body_digest_is_domain_separated` and `checkpoint_chain_leaf_is_domain_separated` (expected values recomputed in the test with `sha2`)
- `resigned_checkpoint_over_the_same_body_is_not_an_equivocation`
- `integrity_check_refuses_a_key_table_entry_whose_id_does_not_match` (through w1b `KeySet`)
- `checkpoint_seal_is_refused_until_seal_delegation_exists` (B1 and S-S4 interim; replace only when both land)
- `checkpoint_signatures_bind_the_same_receipt_key_log`: change each tuple field independently and re-sign only one of the two signatures in turn. Reject each case.
- `checkpoint_seal_refuses_cross_log_or_unproven_history`: cover f1-seal sections 8 and 10, including same seal key and same size across two logs, swapped revoke, missing log id, stale grant, same-size fork, later head alone, wrong role and receipt batch count substitution. A valid tuple with an unequal batch count passes.
- doc test `compile_fail`: an `IntegrityOnlyCheckpoint` cannot be passed where `SignatureVerifiedCheckpoint` is required

`tests/passport_verify.rs`
- `passport_naming_an_unpinned_issuer_id_is_refused`
- `passport_payload_hex_in_upper_case_is_refused`

**Rewrite in place:** the Kani harnesses of 3.3; `evidence_verify/tests.rs:1343-1356` (`to_text`, resolver).

**Delete** (PR body: `refs #2054 <path>` per file; none matches the `regression_*.rs` guard [V names])

- #2054 `crates/kernel/chio-kernel-core/src/evidence_verify/tests.rs`: `checkpoint_rejects_identity_key_forgery` (85-101), an Ed25519 identity-point forgery with no ML-DSA analogue; `checkpoint_log_id_preserves_historical_ed25519_hashing` (791-801), replaced by `checkpoint_log_id_is_the_signer_key_id`.
- #2054 `crates/kernel/chio-kernel-core/tests/portable_build.rs`: `sign_receipt_signature_changes_when_economic_authorization_changes` (727-789); its `assert_ne!` on two signatures passes for any two hedged signatures, so it tests nothing. Replaced.
- #2054 `crates/kernel/chio-kernel-core/tests/dudect/mac_eq.rs`: the file and `mac_eq_bench` (decision 8).

**Ignored:** none expected. The crate reads no committed signed fixture [V grep for `include_str`, `include_bytes`, `fixtures/`: none]. Tests held by B1 to B3 carry `#[ignore = "pq-cutover-freeze: <item>"]`.

## 8. Acceptance evidence

Run by the build lane on `pq/w2c`.

```
cargo test --locked -p chio-kernel-core
cargo test --locked -p chio-kernel-core --features fuzz
cargo clippy --locked -p chio-kernel-core --all-targets --features fuzz -- -D warnings
bash scripts/check-portable-kernel.sh
cargo build --locked -p chio-kernel-core --features dudect --tests
bash scripts/run-kani-manifest.sh --lane pr --crate chio-kernel-core
python3 scripts/check-kani-public-harnesses.py
bash scripts/check-rust-verification-gates.sh
python3 scripts/check-self-key-verify.py
bash scripts/check-mapping.sh
python3 scripts/check-pq-cutover-frontier.py validate
python3 scripts/check-pq-cutover-frontier.py markers
cargo xtask gen proof-coverage
```

The Kani command must report all 34 `chio-kernel-core` harnesses passing (w0 count [V card]). The first command prints the ignored count; it must equal `git grep -c 'pq-cutover-wave-8\|pq-cutover-freeze' HEAD -- crates/kernel/chio-kernel-core` summed over files. `cargo xtask gen proof-coverage` runs last and leaves `docs/formal/COVERAGE.md` committed (lockfile-pin rule in `cards/README.md`; this card deletes one `.rs` file).

Must print nothing:

```
git grep -nE 'Ed25519|ed25519|SigningBackend|sign_bytes|sign_with_backend|from_p256|from_p384|\.algorithm\(\)|subject_hex|issuer_hex|verify_integrity_embedded_key|trusted_issuers|trusted_kernel_keys|KernelKeyMismatch|UntrustedKernelKey' HEAD -- crates/kernel/chio-kernel-core
git grep -nE 'public_key\(\)\.to_hex|from_bytes\(&\[0; 64\]\)|from_digests\(\[0; 32\]|assert_eq!\(honest, resigned\)' HEAD -- crates/kernel/chio-kernel-core
git grep -n 'mac_eq' HEAD -- crates/kernel/chio-kernel-core .github/workflows/dudect.yml docs/fuzzing/continuous.md
git grep -n $'\xe2\x80\x94' HEAD -- crates/kernel/chio-kernel-core
```

Must print at least one line each: `git grep -n 'ensure_schema_role' HEAD -- crates/kernel/chio-kernel-core/src/capability_verify.rs crates/kernel/chio-kernel-core/src/evidence_verify.rs`; `git grep -n 'AuthorityRole::Receipt' HEAD -- crates/kernel/chio-kernel-core/src/receipts.rs`; `git grep -n 'AuthorityRole::Checkpoint' HEAD -- crates/kernel/chio-kernel-core/src/evidence_verify.rs crates/kernel/chio-kernel-core/src/evidence_verify/builders.rs`.

The frontier workflow's `frontier` and `kani` jobs are green with the `chio-kernel-core` row.

## 9. Unverified and blocked

**Blocked on the role table or registry (w1b names no id for these; none is invented here):**

- **B1. Seal-delegation statement** (same item as w2a B1). Checkpoint seals verify under a seal key the cold root delegated for this exact log with scope set `{chio.checkpoint_statement.v1, chio.key-log.checkpoint.v1}` (master plan 5.1 item 2, as ruled for w2a B3). B1 registration alone cannot clear S-S4. Until both checks land, `verify_checkpoint_seal` refuses every seal, nothing in this crate is archive-verified, and the sealed-head inclusion type has no successful constructor.
- **B2. `keys` placement for capability tokens and checkpoints** (body freeze). Once delegation links carry `delegator` as a `KeyId`, the link signature (role `Subject`) can only be verified under a key from the envelope's `keys` table, re-hashed by `KeySet`. Until the freeze places that table, link verification keeps w1a's carried-key path inside `chio-core-types` (`validate_delegation_chain`, `origin/pq/w1a:.../capability/attenuation.rs:248-284` [V]), which this crate calls unchanged.
- **B3. `chio.portable-agent-passport.v1`.** w1b refuses it with no row; no role exists to resolve its issuer. Interim in this card: pinned list, id match, verify under the pinned key, no role check. Author recommendation to the lead: delete `passport_verify.rs` and the mobile `verify_passport` binding (no production signer exists on main), or assign a role. Until ruled, the `check-self-key-verify.py` row stays as the script requires.

**Not verified:**

- Nothing was compiled. The API in 3.1 is a design.
- Read in full: `Cargo.toml`, `lib.rs`, `capability_verify.rs`, `capability_verify/lineage.rs`, `evaluate.rs`, `receipts.rs`, `passport_verify.rs`, `evidence_verify/builders.rs`, `evidence_verify/consistency.rs`, `tests/dudect/mac_eq.rs`. Read in part: `evidence_verify.rs` (1-200, 1295-1610), `fuzz.rs` (50-149), `normalized.rs` (295-380), `revocation_view.rs` (40-135), `kani_public_harnesses.rs` (1-136, 296-470, 855-1000, 1425-1490, 1826-1845), `tests/signed_lineage.rs` (18-30, 295-420), `tests/passport_verify.rs` (100-135), `evidence_verify/tests.rs` (75-110, 785-820, 1335-1360). Grep only: every other file; their lines in 3.2 and 3.4 are grep hits.
- Whether the Rust structs move to `KeyId` fields at the freeze or later (section 5).
- Whether w1b's `RoleKeyResolver` is usable as `&dyn` in `no_std` (it is a plain trait in the w1b card; not on any ref yet).
- Unwind and timeout figures for the rebuilt harnesses; whether 4,627-byte zero signatures and 2,592-byte key fixtures fit the Kani memory budget.
- Whether `scripts/check-mapping.sh` forces a change to `Receipt.lean`.
- Whether `RevocationSnapshot.root_hash` (`revocation_view.rs:87-90`) is computed over a signed root including its signature; it is produced outside this crate. Finding F10.
- Whether the browser and mobile adapters prove possession of the subject key before calling `evaluate` (F8).
- Whether `chio-adversarial-suite` and `chio-security-types` are on the frontier when this card runs (dev and normal dependencies).
- Which wave owns `chio-kernel-browser`, `chio-kernel-mobile` and `chio-cpp-kernel-ffi`.
- `verify_capability_with_trusted` has no caller outside this crate: searched under `crates/kernel` only.
- No em dash in this file (checked with the grep pattern of section 8).

## 10. Review bar

| # | Point | Where this card meets it |
|---|---|---|
| 1 | Domain separation | Every signed artifact here goes through wrapper v2 with its schema id (w1a). Hashed things owned by this crate: checkpoint body digest and chain leaf gain domain strings (3.1, decision 7; tests in section 7); the log id becomes a `KeyId`, which is domain-separated by w1a. Not owned here: `content_hash` (F7). |
| 2 | Identity over bodies | Lineage compares bodies (3.2); equivocation and dedup already use body digests [V `evidence_verify.rs:146-150, 748`]; the vacuous `assert_ne!` and the Kani determinism arm go. Tests: `negotiated_root_resigned_over_the_same_body_is_accepted`, `resigned_checkpoint_over_the_same_body_is_not_an_equivocation`. |
| 3 | Hedged signing | No test or harness asserts equal signatures after this card (section 8 grep); `two_signatures_over_one_receipt_body_both_verify`. |
| 4 | Constant time, zeroize, Debug | The crate holds no secret, key seed or MAC; seeds live in `chio-core-types` (w1a zeroizes). The only "constant-time" test timed public signatures and is deleted (decision 8). No `Debug` prints a secret [V: the types here hold public keys, ids, scopes]. |
| 5 | Fail closed | Resolver miss, role mismatch, malformed `agent_id`, any unexpected verify error, every seal: refusal (3.1). `passport` hex upper case refused. |
| 6 | Negative test per property | Section 7, grouped by property. |
| 7 | Illegal states unrepresentable | `KeyId` replaces hex strings; `ReceiptSigner` and `CheckpointSigner` carry their role; three distinct checkpoint result types; role fixed inside each verifier. |
| 8 | No TOCTOU | Verify under the resolved key, not the carried one; post-verify reads come from `VerifiedCapability`; the receipt signer key is checked before and after signing (core). |
| 9 | Replay, downgrade, confused deputy | Downgrade: one suite, no algorithm member, v1 wrappers refused (w1a), unknown schema refused. Cross-role reuse (confused deputy between kernel keys): role resolution in every verifier and role-bound signers, with the tests of section 7. Capability replay is bounded by time and by subject binding; possession is proven outside this crate (F8). Checkpoint rollback: consistency anchoring and continuity, unchanged. Passport replay and audience: F11. |

**Findings: works today, not correct by construction**

- **F1.** `verify_capability_base` checks that the carried issuer is in the trusted list, then verifies under the carried key (`capability_verify.rs:211, 226`; a1a 196, 211). Sound only because key equality implies byte equality. Fixed: verify under the resolved key.
- **F2.** `verify_parsed_passport` does the same (`passport_verify.rs:203-212`). Fixed the same way (interim, B3).
- **F3.** The three `verify_integrity_embedded_key*` functions return the same `VerifiedCheckpoint` type that trusted verification returns (`evidence_verify.rs:1401-1439`), so a self-signed checkpoint and a trusted one are indistinguishable to a consumer. Fixed: deleted; `IntegrityOnlyCheckpoint`.
- **F4.** `finish_verified_evaluation` and `evaluate_full_with_evidence` read `input.capability` after verification (`evaluate.rs:394, 403, 424, 504`). Safe only because the borrow is immutable. Fixed: values carried in `VerifiedCapability`.
- **F5.** Subject binding compares two hex strings (`evaluate.rs:447`), correct only while both sides use the same spelling. Fixed: typed `KeyId`.
- **F6.** Lineage compares whole signed values (`lineage.rs:30-31, 64-71`); under hedged signing a re-signed copy of the same body is refused. Fail-closed, but identity over signature bytes. Fixed: body comparison.
- **F7.** `content_hash` is SHA-256 of the content with no domain string (`receipts.rs:81`, defined in `chio-core-types` and `chio-kernel`). Not this crate's format: for the body freeze.
- **F8.** Portable `evaluate` binds the subject by a caller-supplied `agent_id`; proof of possession (DPoP, a8i-2) happens in other crates. Whether every adapter that calls `evaluate` proves possession first is [U]. For the lead.
- **F9.** `sign_receipt_relaying_trusted_body` lets any holder of a `ReceiptSigner` obtain a Receipt-key signature over a body whose `content_hash` it chose. It is a named seam; the card keeps it. For the lead: restrict the adapters that may hold a Receipt-role signer, or remove the seam.
- **F10.** `RevocationSnapshot` has public fields and `Deserialize`, and `RevocationView` installs it without a verified-type gate; the crate states it never verifies `root_hash` (`revocation_view.rs:82-98`). Owner: the revocation-oracle wave, which should hand the view a type only its `Revocation`-role verifier can build.
- **F11.** The portable passport binds no audience; any relying party accepts it inside its window. Decided with B3.
- **F12.** `Result<bool>` verdicts (`verify_checkpoint_continuity`, `verify_checkpoint_consistency_proof_with_anchor`, the core `verify_signature`) rely on callers matching `Ok(true)`. Every caller in this crate does [V]; the core API is w1a's. Listed, not changed.
- **F13.** The fuzz replay pushes every decoded receipt into a vector named `verified` whether or not it verified (`fuzz.rs:98-99`). Fixed.
- **F14.** The dudect `mac_eq` harness reports a constant-time property for a value that is not secret. Deleted.

## Steward read (2026-12-12)

The design is accepted. F1 to F14, the hedging findings and the author decisions are confirmed, including moving the two-proof archive type to wave 3 (kernel-core is `no_std`, and `chio-keyring` is not). The card is released to a worker when its frontier row opens; seals stay held on B1 and S-S4.

**Rulings on the blocks:**
- **B1.** Per the lead (2026-12-12), the seal-delegation statement is a seal-schema registration made by the cold root, not an `AuthorityRole`. Its id comes with the body freeze. Both B1 and S-S4 are required before enabling `verify_checkpoint_seal`.
- **B2.** A body-freeze item, unchanged. Until the freeze places the `keys` table, link verification refuses, as written.
- **B3.** `chio.portable-agent-passport.v1` falls under the lead's D1 and D2 rulings on the role table (no production signer, so delete the id and its verifier). `cards/role-table-ruled.md` carries the row. If that table classes it DELETE, this card deletes `passport_verify.rs` and the mobile `verify_passport` binding, in place of the interim. F11 then needs no fix.

**Required changes:**
1. **F8, subject possession.** `evaluate` compares `agent_id` with the subject, but nothing in kernel-core proves the caller holds the subject key.
   - If card a8i-1a's verified-caller type can be reached from `no_std` kernel-core, `EvaluateInput` takes that type in place of a raw `agent_id`.
   - If it cannot, the crate docs and the `EvaluateInput` field doc state that the caller must have proven possession. Each adapter (browser, mobile, C++ FFI) gets a cutover-wave item and a negative test, `evaluate_without_subject_proof_is_refused`, in its own wave.
   - The worker reports which case holds.
2. **F10, revocation root.** If `RevocationSnapshot.root_hash` is computed over a signed root that includes its signature, it breaks the hedged-signing rule. The producer's wave (wave 3, kernel) fixes it; this card only records the finding in `cutover-wave-items.md`.
3. **The Kani model assumption.** `ASSUME-ROLE-SIGNER-REFUSAL` in `formal/assumptions.toml` is accepted, provided the entry names the two w1b tests by path and the formal CI job that checks assumption entries passes.
4. **Order with a8x.** a8x changes `classify_time_window` and the skew constant in this crate first, on main. This card rebases on it and keeps the 30 s not-before allowance on every path that `verify_capability` takes.

## Tests added for the security-properties page (steward, 2026-12-12)

Row numbers are those of `security-properties-tests.md` in this folder.

- `issuer_key_carried_only_in_a_side_table_is_untrusted` (`src/capability_verify_tests.rs`): a capability whose issuer key appears in the envelope's `keys` side table but not in the `RoleKeyResolver` for `Capability` is refused before signature work. The federation case is w2d's `key_side_table_with_an_extra_or_missing_key_is_refused` (property row 6).
- `pinned_role_key_verification_never_reports_archive_verified` (`src/evidence_verify/tests.rs`): in trust mode A (pinned role keys, no key log) every public verifier of this crate returns a signature-verified result; a compile-fail doctest shows no archive-verified value can be built from a `RoleKeyResolver` alone (property row 21).
- `live_capability_and_unsealed_receipt_verification_never_report_archive_verified` (`src/capability_verify_tests.rs`): `verify_capability` and receipt verification without a sealed inclusion return signature-verified only, so the stated limit that live authorisation rests on ML-DSA-87 alone is pinned (property row 49).
