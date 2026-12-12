# W2-trust: the nine wave 2 `crates/trust` crates on ML-DSA-87; Sigstore out of `chio-attest-verify`; the revocation-oracle `Revocation` signer

Wave 2 owner card for the crates that `../crate-migration-order.md` assigns to `w2-trust`. The map sizes it M with 245 hits. With the Sigstore deletion, the TEE report-data rebinding, the model-card verifier and the passkey deletion it is over L, so it is split into four ordered cards, w2-trust-1 to w2-trust-4 (section 2). Each one compiles and tests on its own. Owner: the trust author, one worker per split card.

Evidence tags: **[V]** read by the card author (or a read-only inventory pass run for this card) with `git show` or `git grep` on arc `origin/main` at `2949907fc5`, one crate folder at a time; **[R]** taken from a card or ruling in this folder, which is named; **[U]** not verified (section 9). Line numbers are `origin/main` numbers; a1a (on its way to main) already deletes the `pq` features, `tests/migration.rs`, `tests/v318_migration.rs` and their fixtures in `chio-attest-verify`, and the `pq` feature and `mod hybrid` in `chio-custody-hw` (`git diff --stat origin/main origin/pq/a1a`, 15 files [V]); this card assumes a1a is on the base. No chio-docs skeleton exists for this card (`cards/skel-w2-trust.md` is absent [V]).

Abbreviations: `T` = `crates/trust`. `AV` = `T/chio-attest-verify`, `DL` = `T/chio-disclosure-lineage`, `PH` = `T/chio-pheromone`, `RP` = `T/chio-reputation`, `RO` = `T/chio-revocation-oracle`, `TF` = `T/chio-tee-frame`, `CH` = `T/chio-custody-hw`, `GV` = `T/chio-governance`, `WT` = `T/chio-weights`. `CP` = `crates/platform/chio-control-plane/src`.

## 1. Goal

At the end of w2-trust-4 the nine crates build and pass their tests on `project/pq-cutover` with the w1a and w1b API, except `chio-pheromone`, which by steward ruling is not migrated: its signing code and its signed ids are deleted, and it keeps only plain types until w6-cli deletes it (section 3.6). No crate in this card verifies an artifact under a key the artifact carries, names an algorithm, parses a hex key, hashes signature bytes into an id, digest or dedup key, or depends on `sigstore` or `tough`. Every verifier fixes its role inside the verifier, calls `ensure_schema_role`, and resolves the signer's `KeyId` through a `RoleKeyResolver` before it verifies; every signer is a `RoleSigner` of the role the table assigns. `chio-revocation-oracle` signs its epoch root with a dedicated `Revocation` key and hands out a `VerifiedEpochRoot` that only its verifier can build. `chio-attest-verify` is a TEE quote verifier with no Sigstore code, and `chio-weights` verifies model cards as ML-DSA-87 `OperatorConfig` artifacts under pinned keys. Every DELETE id this card owns is gone from its crates, with the Step 1 result recorded (section 4.3).

## 2. Branch, split and order

Each split card branches from `project/pq-cutover` and merges back into it. Branches `pq/w2-trust-1` to `pq/w2-trust-4`. Map rule 2 (a crate migrates only after its workspace dependencies) and the wave-order correction "w2e-1, w2-trust, w2e-2, w2e-3, w2d, w2b, w2e-4" (`cutover-wave-items.md`, "Wave-order corrections from the skeletons" [R]) fix the order:

| Order | Card | Crates | Waits for (owner) | Unblocks | Size |
|---|---|---|---|---|---|
| 1 | **w2-trust-1** | `chio-revocation-oracle`, `chio-custody-hw`, `chio-tee-frame`, `chio-reputation`, `chio-disclosure-lineage`; `chio-pheromone` stripped, not migrated | w1a, w1b (`chio-core-types`); w1-sweep (`chio-file-custody`, `chio-sqlite-file-identity`, `chio-test-support`) | w2e-2 (`chio-finding` needs `chio-revocation-oracle`); w3c (`chio-kernel-mobile` needs `chio-custody-hw`); w3d (`chio-credentials` needs `chio-reputation`, `chio-revocation-oracle`); w3-sweep (`chio-selective-disclosure` needs `chio-disclosure-lineage`) | L |
| 2 | **w2-trust-2** | `chio-governance` | w2e-1 (`chio-listing`); w2e B1 (the `SignedExportEnvelope` change, section 5) | w2e-3 (`chio-open-market`), w3d (`chio-core`) | S |
| 3 | **w2-trust-3** | `chio-attest-verify` (Sigstore deleted) | w1a, w1b; w1-sweep (`chio-adversarial-suite`, dev only) | w2-sweep (`chio-guard-registry`); w2-trust-4 | L |
| 4 | **w2-trust-4** | `chio-weights` | w2-trust-3; w2-sweep (`chio-lineage`); body freeze (`chio.weights.model-card.v1` registration and row); w2e B1 | w3a-0 (`chio-kernel` needs `chio-weights`, `chio-custody-hw`); w4-guards, w4-kernel | M |

w2-trust-1 and w2-trust-3 can start as soon as w1b merges and run in parallel. The critical path to `chio-kernel` (w3a-0) runs through w2-trust-1 (`chio-custody-hw`) and w2-trust-4 (`chio-weights`).

**w2-sweep ordering consequence (for the steward).** `chio-guard-registry` (w2-sweep) needs `chio-attest-verify` (w2-trust-3), and `chio-weights` (w2-trust-4) needs `chio-lineage` (w2-sweep). So w2-sweep must land `chio-lineage` before w2-trust-4 starts and `chio-guard-registry` after w2-trust-3 merges, as two commits or two split cards (section 9, B4).

Ordered commits inside each split card. Each commit compiles the crates it touches, and their tests pass on the lane (`cargo test --locked -p <crate>` per commit).

- **w2-trust-1:** (1a) `chio-revocation-oracle`: `RootSignature` and `SignedEpochRoot` on `KeyId` and `Signature`; `EpochRootAuthority` and `verify_epoch_root` replace the Ed25519 pair; `VerifiedEpochRoot`. (1b) `chio-revocation-oracle`: partner mirror takes `VerifiedEpochRoot`, conflict key over the body, signer column, trusted at query; `epoch_root()` fallible. (1c) `chio-revocation-oracle`: leaf and node prefixes in the append-only tree. (1d) `chio-custody-hw`: delete `chio.passkey-capability.v1` and the passkey issuance surface; the crate drops `chio-revocation-oracle`, `webauthn-rs` and `webauthn-rs-proto`. (1e) `chio-tee-frame`: `sig1.` tenant signature, `CaptureFrame` role check, unverified and verified frame types. (1f) `chio-reputation`: receipt gate by role and `KeyId`; imported-signal allow lists fail closed. (1g) `chio-disclosure-lineage`: delete the two signers and the two signature verifiers (D2), the signature members and the `crypto_verified` claim. (1h) `chio-pheromone`: delete the signing code and the three signed ids in the crate (steward ruling).
- **w2-trust-2:** (2a) `chio-governance`: verifiers take a `RoleKeyResolver` (`GovernanceAuthority` for the receipt, charter and case; `Capability` for the lease). (2b) `verify_step_governance_boundary` deleted; `verify_capability_lease` requires the scope digest.
- **w2-trust-3:** (3a) TEE side: `expect_report_data` binds a `KeyId` under a domain string; fixtures regenerated by the crate's three examples; Kani harness rebuilt. (3b) Sigstore deletion in `chio-attest-verify` and its verification assets (section 3.4). (3c) Keep the w1-sweep deletion and the AnchorGrafted cases; fuzz target `attest_verify` retargeted to the TEE quote parsers; mutants globs moved to the TEE files.
- **w2-trust-4:** (4a) `verify_signed_model_card` under `OperatorConfig` with `TrustedModelCardKeys`; `chio-attest-verify` dependency dropped. (4b) Lineage anchor projection without Sigstore fields, with the signer `KeyId`. (4c) Fuzz target `model_card_verify` and mutants glob for the ML-DSA model-card verifier.

## 3. Files and crates

### 3.0 Findings on main: works, but not correct by construction

Each row is fixed by this card with a named negative test in section 7, unless the last column says otherwise.

| # | Where [V] | What merely works | Here |
|---|---|---|---|
| R1 | `RO/src/sqlite/partner_mirror.rs:220-221`, `partner_mirror.sql:12` | The conflict log's `UNIQUE offered_root_sha256` is SHA-256 of the canonical signed root, signature included. Under hedged signing one equivocating root re-signed N times gives N rows and fills the 256-entry log (`:13`). | 1b |
| R2 | `RO/src/api.rs:104-109`, `RO/src/sqlite/partner_mirror.rs:41`, `RO/src/signer.rs:47, 212` | `signature_bytes: Vec<u8>` serialises as a JSON number array: a 4,627-byte signature is about 16 to 17 KB of text, over `MAX_STORED_ROOT_BYTES` (16 KiB), so `decode_root` fails and the mirror reads as corrupt. The fixed 64-byte check refuses every ML-DSA signature. A break, not only a weakness. | 1a, 1b |
| R3 | `RO/src/sqlite/partner_mirror.rs:139-146` | `apply` takes a plain `&SignedEpochRoot`; "the caller has verified the signature" is a doc comment. | 1b |
| R4 | `RO/src/signer.rs:209`; `CP/passport_revocation_feed.rs:121-123` | `signer_id` is a free-form string compared by equality; production sets it to the public key's hex. | 1a (control-plane half: w5-control-plane) |
| R5 | `RO/src/sparse_merkle.rs:96, 134` | The append-only tree hashes leaves and interior nodes with no prefix. Not exploitable (the verifier rebuilds the leaf from the key, and a 64-byte leaf preimage needs a length prefix equal to the first 8 bytes of a child hash), but correct only by that accident. | 1c |
| R6 | `RO/src/sqlite.rs:320-327` | `epoch_root()` is infallible and returns the cached or empty root when the store fails. | 1b |
| R7 | `RO/src/signer.rs:120-128` | `"generate"` mints a fresh revocation key (F9 class). | 1a, test `generate_keyword_is_refused` [R] |
| R8 | `RO/tests/swarm_revocation_e2e.rs:288-300` | The e2e test installs frames without verifying their root signature. | 1a (test rewritten) |
| R9 | `crates/kernel/chio-kernel-core/src/revocation_view.rs:82-98` | `RevocationSnapshot` has public fields and `Deserialize`; nothing ties it to a verified root (w2c F10). Its only producers are tests (`crates/kernel/chio-kernel/src/kernel/delegation.rs:192`, chio-federation tests). | Not closable here: B5 |
| C1 | `CH/src/issuer.rs:363, 396, 407-410`; `CH/src/verifier.rs:59-64` | The issuer takes `challenge_nonce` from the request, never from the verified assertion; `VerifiedAssertion` has public fields. | 1d (deleted) |
| C2 | `CH/src/issuer.rs:104-121, 170-178` | An issuer built `with_signer` skips the revocation and nonce gates. | 1d (deleted) |
| C3 | `CH/src/attestation/google_root.rs:71-87, 96`; `play_integrity.rs:225-231`; `CH/Cargo.toml:100` | The pinned Play Integrity key is a placeholder whose private half is committed. A run-time guard refuses it unless `dev-fixtures` is on, which the crate's self dev-dependency turns on for tests. Fails closed in a release build; a third-party boundary, not this migration. | Flagged only (section 9) |
| A1 | `AV/src/tdx.rs:302-322`, `AV/src/nitro.rs:515-535` (helper also used by `sev_snp.rs:223`) | The collateral chain is checked by byte equality of its last element with the configured root; no link is verified to sign the next, and the attestation key is taken from the caller-supplied leaf (`tdx.rs:166-170`). Collateral `[attacker leaf, vendor root]` passes. | Out of scope by MASTER-PLAN section 4 ("Real TEE chain validation"); reported to the lead (section 9) |
| A2 | `AV/src/tdx.rs:59-64, 139-154`; `crates/products/chio-cli/src/cli/dispatch/attest.rs:438-446` | TCB status and validity window are caller-asserted fields of unsigned collateral. | Same as A1 |
| A3 | `AV/src/tdx.rs:172-181, 198` | TDX pins no measurement (SEV pins the launch digest, `sev_snp.rs:260`; Nitro pins PCR0, `nitro.rs:246`); `signed_at` is the verifier's clock. | Same as A1 |
| A4 | `AV/src/quote.rs:162-171` | `report_data` hashes `PublicKey::with_hex_bytes` (an algorithm-prefixed display form w1a deletes) with no domain string. | 3a |
| A5 | `AV/src/sigstore/bundle_verify.rs:64-66` | Rekor inclusion is hard-coded unverified, so the strict guard path can admit nothing. | 3b (deleted) |
| A6 | `AV/src/lib.rs:137, 231-252` | `VerifiedAttestation` has public fields; `StaticTenantPolicyMap::from_verified` takes any `Vec<TenantPolicy>`. | 3b (deleted) |
| A7 | `AV/src/kani_public_harnesses.rs:31-44, 57-70` | Three of four harnesses prove local models, not the shipped verifiers; the fourth's unwind bound is tied to the 135-byte `p256:` text. | 3a rebuilds the fourth; the model-only scope stays and is stated |
| W1 | `WT/src/bundle.rs:83`; `crates/guards/chio-policy/src/weights.rs` (`impl Default`) | The card's self-declared `issuer` is compared with whichever SAN matched a caller regex; with public Fulcio any OIDC account passes `Required`; the policy default is `Disabled`. | 4a (policy half: w4-guards) |
| W2 | `WT/src/bundle.rs:48-55`; `crates/kernel/chio-kernel/src/weights_binding.rs:76`; `crates/kernel/chio-runtime-core/src/ops.rs:318` | `VerifiedModelCard` has public fields; the kernel and runtime take a bare `&ModelCard`. | 4a (callers: w3a-0, w4-kernel) |
| W3 | `WT/src/lineage.rs:108-110, 130-138` | The anchor projection digests Sigstore fields and omits `graph_schema`, `canonical_source` and `signing`. | 4b |
| G1 | `GV/src/authorization.rs:70, 115`; `GV/src/lease.rs:66`; `GV/src/evaluation.rs:17, 29, 49, 69, 90`; `GV/src/generic.rs:332, 339, 347` | Every verifier checks `x.verify_signature(&x.signer_key)`: the envelope's own key. Pinning is left to callers. | 2a |
| G2 | `GV/src/authorization.rs:97-126`; caller `T/chio-attest-buyer-core/src/report.rs:1101` | `verify_step_governance_boundary` checks signature and time only; no lease, workflow or step binding. Confused deputy unless the caller binds elsewhere. | 2b |
| G3 | `GV/src/lease.rs:62, 81` | `expected_scope_digest: Option<String>`; `None` skips the scope check. | 2b |
| G4 | `GV/src/authorization.rs:20`, `GV/src/lease.rs:22` | `authorizing_kernel` and `issuer` are strings never bound to the signer. | Body freeze item (section 9, B2) |
| P1 | `RP/src/lib.rs:57, 67`; `RP/src/model.rs:141` | Trusted kernel keys are a set of hex strings; the receipt is then verified under its embedded key (sound only because membership was checked first). | 1f |
| P2 | `RP/src/compare.rs:290, 302`; `RP/src/model.rs:326-327` | `allowed_issuers` and `allowed_signer_public_keys` default to empty, and empty means "any". | 1f |
| P3 | `RP/src/model.rs:270, 294` | Imported provenance carries `signer_public_key: String`. | 1f |
| T1 | `TF/src/schema.rs:96-102, 372-404` | `tenant_sig` is `"ed25519:<base64>"` decoded to `[u8; 64]`; the verifier takes a raw `&[u8; 32]`. | 1e |
| T2 | `crates/core/chio-arena/src/promote.rs:241`; `T/chio-replay-corpus/src/fixture_writer.rs:501` | Frames with a placeholder `tenant_sig` are the same type as verified frames. | 1e (type split; callers: w6-sweep, w5-sweep) |
| D1 | `DL/src/verifier.rs:22, 459-467, 500-507, 528-533` | Signatures are `"sig-ed25519:<pk hex>:<sig hex>"`: the key travels in the signature and trust is a hex comparison. | 1g (deleted) |
| D2 | `DL/src/verifier.rs:232, 243` | The verifier report's `crypto_verified: true` comes from report-supplied `verified_claims`. | 1g |
| H1 | `PH/src/validation.rs:770-771`; `PH/src/lib.rs:240, 261, 729-753` | A digest over signature bytes inside the cost statement and leaf; passport identity from `ed25519_bytes` with a hex fallback. | 1h (deleted) |

### 3.1 Public API after this card

`chio_revocation_oracle` (w2-trust-1):

```rust
pub const PASSPORT_REVOCATION_ROOT_SCHEMA: &str = "chio.trust.passport-revocation-root.v1";   // role Revocation (w1b 3.4)
const ROOT_BODY_REF_DOMAIN: &[u8] = b"chio.trust.passport-revocation-root.body-digest.v1\0";  // f2-control-plane-registry 3.14 (d)

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]      // no Hash, Ord, PartialOrd (assert_not_impl_any!)
#[serde(deny_unknown_fields)]
pub struct RootSignature { pub signer: KeyId, pub signature: Signature }   // 64-hex and "sig1." text

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]      // no Hash, Ord, PartialOrd
pub struct SignedEpochRoot { pub root: EpochRoot, pub signature: RootSignature }

/// Holds a RoleSigner whose role() is Revocation; refuses any other role before reading a key.
pub struct EpochRootAuthority { /* RoleSigner, KeyId read once */ }
impl EpochRootAuthority {
    pub fn new(signer: RoleSigner) -> Result<Self>;                 // RoleMismatch unless Revocation
    pub fn from_seed_text(text: &str) -> Result<Self>;              // 64 lowercase hex; "generate" refused, message names `chio key generate`
    pub fn key_id(&self) -> KeyId;
    pub fn sign(&self, root: &EpochRoot) -> Result<SignedEpochRoot>;
}

/// Constructible only by verify_epoch_root. Private fields, no Deserialize, no Clone.
pub struct VerifiedEpochRoot { /* SignedEpochRoot, KeyId */ }
impl VerifiedEpochRoot {
    pub fn root(&self) -> &EpochRoot;
    pub fn signer(&self) -> KeyId;
    pub fn signed(&self) -> &SignedEpochRoot;      // for storage and forwarding only
    pub fn body_ref(&self) -> [u8; 32];            // SHA-256(ROOT_BODY_REF_DOMAIN || canonical EpochRoot)
}
/// ensure_schema_role(PASSPORT_REVOCATION_ROOT_SCHEMA, Revocation); keys.resolve(Revocation, signer) or UnresolvedSigner { role: Revocation };
/// verify_wrapped under the resolved key. Nothing in the artifact selects the role or the key.
pub fn verify_epoch_root(signed: &SignedEpochRoot, keys: &dyn RoleKeyResolver) -> Result<VerifiedEpochRoot>;

/// A pin of exactly one feed's Revocation key; resolves nothing else and no other role.
pub struct RevocationFeedPin { /* PublicKey */ }
impl RevocationFeedPin { pub fn new(key: PublicKey) -> Self; }
impl RoleKeyResolver for RevocationFeedPin { .. }

pub trait RevocationOracle { /* as today, except */ fn epoch_root(&self) -> Result<EpochRoot>; }
```

Deleted: `EpochRootSigner`, `EpochRootVerifier` (traits), `Ed25519RootSigner`, `Ed25519RootVerifier`, `from_signing_key`, `from_public_key_hex`, `ED25519_SIGNATURE_LEN`, `RootSignature::{signer_id, signature_bytes}`, `SignedEpochRoot::{sign, verify}` (replaced by the two functions above). Author decision 1: the traits go because a trait lets a non-role signer or a non-pinned verifier exist; `RoleSigner` already carries remote signers. `epoch.rs` `tick_and_broadcast` and `sparse_merkle.rs` `signed_epoch_root` take `&EpochRootAuthority`.

`SqlitePartnerMirror::apply(&mut self, offered: &VerifiedEpochRoot, leaves: ..)` and `read_accepted(&self, pins: &dyn RoleKeyResolver) -> Result<Option<VerifiedEpochRoot>>`: the stored root is re-verified under the current pin on every read and refused with `SignerNoLongerTrusted` once its signer is unpinned (trusted at query, a8ac pattern [R]).

`chio_tee_frame` (w2-trust-1):

```rust
pub const TEE_CAPTURE_FRAME_SCHEMA: &str = "chio.tee-capture-frame.v1";   // role CaptureFrame
pub struct UnverifiedFrame { /* Frame fields, tenant_sig: Signature */ }   // parse output, Deserialize
pub struct VerifiedFrame { /* private */ }                                 // only from verify_tenant_sig; no Deserialize
pub fn verify_tenant_sig(frame: UnverifiedFrame, tenant: KeyId, keys: &dyn RoleKeyResolver) -> Result<VerifiedFrame, SchemaError>;
pub struct UnsignedFrame { /* validated canonical fields, no tenant_sig */ }
pub fn sign_frame_body(frame: UnsignedFrame, signer: &RoleSigner) -> Result<UnverifiedFrame, SchemaError>; // RoleMismatch unless CaptureFrame
```

`tenant` is a call-site argument until the body freeze adds a signer member to the frame (B2); then it is read from the frame and the argument goes.

`chio_governance` (w2-trust-2), each taking `keys: &dyn RoleKeyResolver` and resolving the envelope's `signer: KeyId` (w2e B1 shape):

```rust
pub fn verify_destructive_authorization(receipt: &SignedGovernanceReceipt, keys: &dyn RoleKeyResolver,
    expected_lease_id: &str, expected_workflow_id: &str, expected_step_sha256: &str, now_unix_ms: u64) -> Result<(), _>; // GovernanceAuthority
pub fn verify_capability_lease(lease: &SignedCapabilityLease, keys: &dyn RoleKeyResolver,
    expected_scope_digest: &str, now_unix_ms: u64) -> Result<(), _>;                                                  // Capability
pub fn verify_signed_charter(..), verify_signed_case(..)                                                              // GovernanceAuthority (D4 [R])
```

`verify_step_governance_boundary` is deleted (G2); its one caller moves to `verify_destructive_authorization` in w3-sweep (`chio-attest-buyer-core`).

`chio_attest_verify` (w2-trust-3):

```rust
const REPORT_DATA_DOMAIN: &[u8] = b"chio.tee.report-data.v1\0";
/// bytes 0..32 = SHA-256(REPORT_DATA_DOMAIN || kernel KeyId (32) || receipt_root (32)); bytes 32..64 zero.
pub fn expect_report_data(kernel_key: &KeyId, receipt_root: &[u8; 32]) -> [u8; 64];
pub struct QuoteVerificationContext<'a> { pub kernel_key: &'a KeyId, pub receipt_root: &'a [u8; 32] }
```

Kept unchanged otherwise: `QuoteVerifier`, `TeeKind`, `QuoteTcbStatus`, `VerifiedQuote`, the three backends and their collateral types, `AttestError` minus `IdentityMismatch`, `IssuerMismatch`, `RekorInclusion`, `Input`. Author decision 2: the binding takes the `KeyId`, not the 2,592 key bytes; the id is SHA-256 of the key under its own domain (w1a), so it binds the key as strongly and keeps the Kani unwind small. The kernel key it names is the kernel's `Receipt` key [U which key `chio attest` binds on main beyond `PublicKey::from_hex`, `dispatch/attest.rs:133`; w6-cli confirms].

`chio_weights` (w2-trust-4), per `cutover-wave-items.md`, "Sigstore leaves Chio", item (a) [R]:

```rust
pub const MODEL_CARD_SCHEMA: &str = "chio.weights.model-card.v1";        // role OperatorConfig (w1b section 11)
pub struct TrustedModelCardKeys { /* non-empty BTreeMap<KeyId, PublicKey> */ }
impl TrustedModelCardKeys { pub fn new(keys: impl IntoIterator<Item = PublicKey>) -> Result<Self>; } // empty: model_card_trusted_signers_unconfigured
pub struct VerifiedModelCard { /* private: ModelCard, signer KeyId */ }  // no Deserialize, no struct literal outside the crate
impl VerifiedModelCard { pub fn card(&self) -> &ModelCard; pub fn signer(&self) -> KeyId; }
pub fn verify_signed_model_card(envelope_bytes: &[u8], trusted: &TrustedModelCardKeys) -> Result<VerifiedModelCard, WeightsError>;
```

Order inside `verify_signed_model_card`: the trusted set is already non-empty by type; decode `SignedExportEnvelope<ModelCard>` with unknown members refused; `ensure_schema_role(MODEL_CARD_SCHEMA, OperatorConfig)`; signer `KeyId` in the set or `model_card_signer_untrusted`; `verify_wrapped`; then `require_live`. The card's `issuer` field stays as signed text and authenticates nothing (the comparison at `bundle.rs:83` is deleted, not replaced).

### 3.2 w2-trust-1 files

**`chio-revocation-oracle`** (`RO`)

| Path | Change |
|---|---|
| `Cargo.toml` | No new dependency. `delegation` stays dev-only. |
| `src/signer.rs` | Whole file per 3.1. Codemod `plan/tools/codemods/backend_to_signer.py` runs first on this crate (it rewrites the `SigningBackend` form a2 leaves at `:97-100`); the rest is by hand. |
| `src/api.rs` | `RootSignature` per 3.1 (`:104-109`); `EpochRoot.leaf_count` `usize` to `u64` (f2 3.14 [R]); `assert_not_impl_any!(RootSignature: Hash, Ord, PartialOrd)` and the same for `SignedEpochRoot`. `RevocationOracle::epoch_root` returns `Result`. |
| `src/epoch.rs` | `:21-34` and `:117-130` take `&EpochRootAuthority` and return `SignedEpochRoot`; the broadcaster carries `SignedEpochRoot` unchanged. |
| `src/sparse_merkle.rs` | A local `rs_merkle::Hasher` impl: leaf `SHA-256(0x00 || "chio.revocation-oracle.leaf.v1\0" || len_be8 || subject || nonce_be8)`, node `SHA-256(0x01 || left || right)` (the B2 pattern of w2d [R]); `:115` takes `&EpochRootAuthority`. `verify_non_inclusion` (`:77-79`) keeps its local-state meaning and its doc says so (section 9). |
| `src/sqlite.rs` | `epoch_root()` returns the store error (`:320-327`); `contains` keeps failing closed to `true` (`:316-318`). |
| `src/partner_mirror.rs` | `check_history` unchanged; conflict types carry `body_ref: [u8; 32]` and `signer: KeyId`. |
| `src/sqlite/partner_mirror.rs`, `partner_mirror.sql` | `apply` takes `&VerifiedEpochRoot`; conflict key `offered_root_body_ref` (`VerifiedEpochRoot::body_ref`) plus `signer_key_id`, `UNIQUE (offered_root_body_ref, signer_key_id)`; accepted-root row gains `signer_key_id BLOB NOT NULL`. CREATE TABLE only, no backfill: an old database fails the catalog check and refuses to open. `MAX_STORED_ROOT_BYTES` stays 16 KiB (a `sig1.` root is about 6.5 KB). `read_accepted` per 3.1. |
| `src/passport_bridge.rs` | Doc at `:56-63` corrected: the credential digest is over the unsigned credential (`chio-credentials/src/challenge.rs:285` [V]). |
| `src/lib.rs`, `README.md`, `ARCHITECTURE.md` | Re-exports; one paragraph on the `Revocation` key, `VerifiedEpochRoot` and trusted-at-query. |
| `tests/property_oracle.rs`, `tests/common/mod.rs` | Seed signers become `EpochRootAuthority` over a `Revocation` `RoleSigner`; `:94` (append a byte) becomes a `sig1.` length refusal. |
| `tests/swarm_revocation_e2e.rs`, `tests/receipt_chain_proof.rs` | Frames installed through `verify_epoch_root` (R8). These two targets need `chio-federation` (w2d) and `chio-kernel-core` (w2c) as dev-dependencies; they run in w2d's acceptance by the rule-4 pattern (section 5). |
| `benches/oracle_throughput.rs` | Proofs only; builds. |

Outside the crate, not this card's to change: `CP/passport_revocation_feed.rs:28, 120-129, 191-225`, `CP/passport_revocation_mirror.rs:291, 404-412`, `CP/trust_control/passport_handlers/revocation_feed.rs:79-89` (w5-control-plane: dedicated `Revocation` key, `RevocationFeedPin`, the `KeyId` signer); `T/chio-federation/src/revocation_gossip.rs:35` (types only, w2d); `T/chio-federation-transport-iroh` (deleted whole by w4i [R]).

**`chio-custody-hw`** (`CH`): delete `chio.passkey-capability.v1` (role table DELETE (D1) [R]) and everything that exists only to mint it.

| Path | Change |
|---|---|
| `src/mint.rs`, `src/capability.rs`, `src/issuer.rs`, `src/verifier.rs`, `src/nonce_store.rs`, `src/rate_limit.rs`, `src/revocation.rs` | Deleted. Step 1 (section 4.3): no symbol of these modules is named by any other crate in the map except `crates/kernel/chio-kernel/src/custody.rs` (the ruled verifier, constructed only in its own tests). |
| `src/error.rs` | Variants used only by the deleted modules go. |
| `src/lib.rs` | Re-exports at `:35-43, 51-56, 66-82` go; `attestation` and `mobile_challenge` stay. Module doc reworded. |
| `Cargo.toml` | Delete feature `passkey`; `sqlite-store` loses `chio-revocation-oracle/sqlite`; delete dependencies `chio-revocation-oracle`, `webauthn-rs`, `webauthn-rs-proto`, and each other dependency left with no `use` in `src/` (the worker lists them; `rand_core`, `url` [U]). `default = ["sqlite-store"]`. Description reworded (mobile attestation only). |
| `fixtures/passkey/` (9 files), `tests/audience_confusion.rs`, `capability_canonical_json.rs`, `end_to_end.rs`, `fixture_corpus.rs`, `issuer_roundtrip.rs`, `mint_signed.rs`, `replay_resistance.rs`, `revocation_cascade.rs` | Deleted with the code they test (#2054). |
| `src/attestation/*`, `src/mobile_challenge*`, `tests/attestation_*.rs` | Unchanged. Third-party ECDSA and RSA under Apple and Google roots is the classical boundary (section 4.2). |
| `README.md`, `ARCHITECTURE.md` | Rewritten for what remains. |

The map edge `chio-custody-hw` to `chio-revocation-oracle` disappears (B8). `chio-kernel-mobile` uses only `parse_mobile_receipt_envelopes`, `verify_app_attest`, `verify_play_integrity` and their input and error types (`crates/kernel/chio-kernel-mobile/src/lib.rs:95-98` [V]); all stay. `crates/kernel/chio-kernel/src/custody.rs` and its re-export (`chio-kernel/src/lib.rs:483` [V]) are deleted by w3a-0. `webauthn-rs` has no other user in the map's crates [V], so it and `webauthn-rs-proto` leave the workspace dependencies, `deny.toml` and `supply-chain` with this commit; card a8e-2 (OpenSSL plumbing) is told.

**`chio-tee-frame`** (`TF`)

| Path | Change |
|---|---|
| `src/schema.rs` | `validate_signed` and `verify_tenant_sig` per 3.1 (`:96-102, 131-145`); `decode_tenant_sig` and the `"ed25519:"` form deleted (`:372-404`); `tenant_sig` is `Signature` (`sig1.` text). `signing_body` unchanged (it removes `tenant_sig`, so no identity covers the signature). |
| `src/frame.rs` | `Frame` becomes `UnverifiedFrame`; doc at `:56-57`. `MAX_FRAME_BYTES` recomputed for a 6,175-character signature. |
| `src/lib.rs`, `README.md`, `ARCHITECTURE.md`, `tests/property_roundtrip.rs` | Re-exports; tests sign with a `CaptureFrame` `RoleSigner`. |

Callers changed by their owners: `T/chio-tee/src/capture.rs:172-190` (the signer; w5-sweep), `crates/core/chio-arena/src/promote.rs:241-250` (w6-sweep), `T/chio-replay-corpus/src/fixture_writer.rs:191, 295, 470, 501` (w5-sweep), `crates/products/chio-cli/src/cli/replay/validate.rs:148` (w6-cli).

**`chio-reputation`** (`RP`)

| Path | Change |
|---|---|
| `src/lib.rs` | `receipt_integrity_valid` (`:50-74`): `trusted_kernel_keys` becomes a `RoleKeyResolver` for `Receipt` held in `ReputationConfig`; the receipt's signer `KeyId` is resolved under `Receipt` and the receipt is verified under the resolved key (no `to_hex`, no `verify_integrity_embedded_key`). Empty trust still refuses (kept). Evaluated at scoring time, so a key removed from the trust set stops counting at the next score (a8ab [R]). |
| `src/model.rs` | `:141` trust set type; `:149-155` doc; `:270, 294` `signer_public_key: String` becomes `signer: KeyId`; `:326-327` the two allow lists become non-empty set types, required when imported signals are enabled. |
| `src/compare.rs` | `:290, 302`: an imported signal is accepted only if its issuer and signer `KeyId` are in the non-empty allow lists. |
| `src/tests.rs`, `tests/local_reputation.rs`, `tests/feed_monotonicity.rs` | Keys from seeds under `RoleSigner` for `Receipt`; `to_hex` gone (`tests.rs:72-167`). |

The exact receipt verification call depends on how w1a and the freeze expose receipt signature checks in `chio-core-types` [U]; the rule is fixed: resolve by role and `KeyId`, then verify under the resolved key.

**`chio-disclosure-lineage`** (`DL`): D2 deletions of the signer and signature verifier (role table rows `chio.lineage.signed-subgraph.v1` and `chio.disclosure.crypto-context-report.v1`, column 5 [R]).

| Path | Change |
|---|---|
| `src/verifier.rs` | Delete the signers (`:140-160`, `:162-178`), the signature verifiers (`:459-482`, `:500-533`) and the `sig-ed25519:` format (`:22`). Structural validation stays. `verify_disclosure_lineage_bundle_with_trust` collapses into the structural `verify_disclosure_lineage_bundle`; no trust list remains because nothing is verified cryptographically. The report never sets a crypto claim (`:232, 243`). |
| `src/types.rs` | `signature` members of `SignedLineageSubgraph` and `DisclosureCryptoContextReport` deleted; `crypto_verified` deleted from the verifier report. The six schema constants and the types stay as unsigned bodies under B7 (section 4.3). |
| `src/lib.rs`, `README.md`, `ARCHITECTURE.md`, `tests/disclosure_lineage.rs` | Re-exports; sign and verify tests deleted (#2054); structural tests stay. |

Public surface removed (Step 1, D2 rule: listed in the PR body and added to the OWNER-QUESTIONS 19 cuts table by the steward): `sign_lineage_subgraph`, `sign_crypto_context_report`, `verify_crypto_context_report_signature_with_trust`, `verify_disclosure_lineage_bundle_with_trust`, `DisclosureLineageVerifierTrust`, re-exported by `T/chio-selective-disclosure/src/lib.rs:31-41` (w3-sweep removes the re-exports).

**`chio-pheromone`** (`PH`), steward ruling "Pheromone crate deletion order" [R]: not migrated, stripped.

| Path | Change |
|---|---|
| `src/lib.rs` | Delete `PHEROMONE_DEPOSIT_SCHEMA`, `PHEROMONE_OBSERVATION_COST_STATEMENT_SCHEMA`, `PHEROMONE_OBSERVATION_COST_VERIFIER_ROOT_SCHEMA` (`:30-38`), `sign_deposit` (`:490-500`), `PheromoneDeposit` and every type that carries a `PublicKey`, a `Signature` or a signature digest (`:208, 240, 261, 280, 295, 368, 459, 474, 479`), `PassportAdmission`, `agent_passport_key_hash`, `agent_passport_jwk_thumbprint` (`:729-753`, the `to_hex` and `ed25519_bytes` sites of the w1a holding item [R]). The `chio_core_types::crypto` import goes. |
| `src/validation.rs` | Delete the signature checks (`:119-173, 640-715`), `deposit_signature_sha256` (`:770-771`), and every function whose input is a deleted type. |
| `src/substrate.rs` | Deleted (it stores deposits). |
| Kept | The plain types later dependents still name [V agent read of `chio-open-market`, `chio-federation`, `examples/chio-3vendor`]: `Severity`, `SubjectClassPolicy`, `CostCommitmentPolicy`, `ObservationCostVerificationMode`, `PheromoneScarcityPolicy`, `PheromoneScarcityAdmission`, `PheromoneRuntimeTrustFloorEntry` and `State`, `PheromoneObservationCostAmount`, `PheromoneWorkflowContext`, `PheromoneConcentration`, `DepositQuery`, `OBSERVATION_COST_UNIT`, `CHIO_RUNTIME_TRUST_FLOOR_STATE_SCHEMA`, and the unsigned tag constants that only name hash domains. None holds a key or a signature. |
| `tests/pheromone_substrate.rs` | Deleted (#2054). `tests/public_surface.rs` stays. |

No frontier row: the crate is not migrated, and w6-cli deletes it. Its acceptance is that it builds, its remaining test passes, and the zero-hit gate holds (section 8).

### 3.3 w2-trust-2 files (`chio-governance`)

| Path | Change |
|---|---|
| `src/authorization.rs`, `src/lease.rs`, `src/generic.rs`, `src/evaluation.rs` | Every verifier per 3.1: `ensure_schema_role` with the fixed role, resolve the envelope's `signer` through the resolver, verify; no `signer_key` read (G1). `verify_step_governance_boundary` deleted (G2). `expected_scope_digest: &str` (G3). |
| `src/lib.rs` | Re-exports; `pub use chio_core_types::{crypto, receipt}` (`:11`) narrowed to what callers need [U]. |
| `src/tests.rs`, `tests/integration_smoke.rs` | Signers are `RoleSigner`s of `GovernanceAuthority` and `Capability`. |

No signer exists in this crate; the signers are `T/chio-federation-authority/src/lib.rs:588, 646, 702` (w4-trust) and the trust service (`CP/trust_control/service_runtime/issuance.rs:108, 204, 229`, w5-control-plane; the D4 key split [R]).

### 3.4 w2-trust-3 files (`chio-attest-verify`)

**3a, TEE binding.**

| Path | Change |
|---|---|
| `src/quote.rs` | `expect_report_data` and `QuoteVerificationContext` per 3.1 (`:22, 149-171`). |
| `src/tdx.rs`, `src/sev_snp.rs`, `src/nitro.rs` | Take the new context. No other change (A1 to A3 are out of scope). |
| `examples/generate_{tdx,sev_snp,nitro}_fixtures.rs` | `KeyId` from `Keypair::from_seed([9; 32]).public_key().id()`. |
| `fixtures/quotes/**/*.bin`, `MANIFEST.toml` | Regenerated by the three examples **on this card** (this card says otherwise to the wave-8 rule): they are synthetic vendor quotes signed by test P-256 and P-384 keys, not Chio-signed artifacts, and the crate's own tests read them. |
| `tests/expect_report_data.rs`, `report_data_allocations.rs`, `report_data_symbolic_domain.rs`, `tdx_*.rs`, `sev_snp_*.rs`, `nitro_*.rs`, `cross_backend_conformance.rs` | `KeyId` in place of `to_hex` and `from_p256_sec1`. |
| `src/kani_public_harnesses.rs`, `src/kani_crypto_research.rs` | The P-256 fixture (`:89, 104`) goes; the harness binds `KeyId::from_bytes([seed; 32])` (no `PublicKey` needed). Names unchanged (keys of `.kani/harnesses.toml`, `xtask/src/proof_coverage/refinement.rs:50`, `tests/open_residual.rs:13`). |
| `.kani/harnesses.toml` (the four `chio-attest-verify` rows only) | `default_unwind` recomputed for a 24 + 32 + 32-byte input [U value]; `p256_encoder_bounds` removed if w1a left it. Re-run `scripts/check-kani-public-harnesses.py`, `scripts/check-kani-function-bound.py` (re-pin lines that moved), `scripts/check-rust-verification-gates.sh`. |

**3b, Sigstore deleted** (`cutover-wave-items.md`, "Adversarial suite: the Sigstore attack class" and "Sigstore leaves Chio", item (e) [R]). Before deleting `sigstore-root/`, the worker repeats on the branch `git grep -n 'sigstore-root\|trusted_root' -- scripts .github deploy xtask` and confirms it lists only the files below.

| Path | Change |
|---|---|
| `src/sigstore/` (9 files), `src/policy.rs`, `src/policy_loader.rs`, `src/bin/tuf-rebake.rs`, `build.rs`, `sigstore-root/root.json`, `sigstore-root/trusted_root.json`, `schema/tenant-policy.schema.json` | Deleted (`policy.rs`, `policy_loader.rs` already gone if a8s merged). |
| `src/lib.rs` | Delete `ExpectedIdentity` (`:63-93`), `TenantPolicyResolver` (`:108-115`), `StaticTenantPolicyMap` and its tests (`:124-227`), `VerifiedAttestation` (`:231-252`), `AttestVerifier` (`:285-303`), the four Sigstore error variants, the Sigstore module doc (`:1-24`); `pub use crate::sigstore::SigstoreVerifier`. |
| `Cargo.toml` | Delete `sigstore`, `sigstore_protobuf_specs`, `tough`, `url`, `futures-util`, `tokio`, `regex`, `toml`, `rustls-pki-types`, `rustls-webpki`, `const-oid`, `pem`, dev `rcgen`, each only where no TEE file uses it (`x509-cert`, `p256`, `p384`, `coset`, `sha2` stay; `sev` has no `sev::` use [V] and goes if the TEE build passes without it). Description: TEE quote verification. |
| `tests/integration.rs`, `sigstore_negative.rs`, `policy_loader.rs`, `policy_schema.rs`, `tenant_policy_resolver.rs`, `fixtures/oidc_mismatch.rs`, `fixtures/cert_time.rs`, `fixtures/malformed_chain.rs`, `fixtures/policies/bootstrap.toml` | Deleted (#2054). |
| `README.md`, `ARCHITECTURE.md`, `mutants.toml` (crate-local) | Rewritten; mutants globs per 3c. |
| `docs/security/expected-identity-migration.md` | Deleted (if a8s has not). |
| `.github/workflows/tuf-rebake.yml`, `scripts/tuf-rebake.sh`, `scripts/tests/tuf-rebake-workflow.test.sh`, its `run_gate` line in `.github/workflows/ci.yml` (`:319`) | Deleted. |
| `scripts/security-clock-inventory.json` (`:1295-1304`) | The ten Sigstore rows deleted. |
| `xtask/src/signed_fixtures.rs` (`:1032-1037`) | The `CLOSED_SETS` entry for `sigstore-root/**` deleted. |
| `deny.toml`, `supply-chain/` | `sigstore` and `tough` entries pruned once `cargo tree -i` shows neither. Per a5 ("sigstore and tough ban" [R]) the ban switches to enforce in the PR that removes the last user; if `cargo tree -i sigstore` and `-i tough` both report no package after 3b, this PR switches `ci-gates/pq-bans.toml` and `deny.toml` for those two crates to enforce (B9). |
| `third_party/sigstore-{crypto,merkle,trust-root,verify}-chio` | **Not deleted here**: `third_party/nono-upstream-chio/Cargo.toml:92-95, 170-177` depends on them and reaches `chio-cage` (B3). |

Other users of the deleted symbols, changed by their owners: `crates/guards/chio-guard-registry` (w2-sweep, by the steward's override that the guard Sigstore removal is w2-sweep's [R]), `crates/protocol/chio-bedrock-converse-adapter` (a8s on main), `crates/products/chio-cli/src/cli/dispatch/attest.rs:83-139, 251-446`, `src/commands/bind.rs:56, 112-119`, `src/doctor/cosign.rs` (w6-cli, items (a) and (d)).

**3c, adversarial suite, fuzz and mutants.**

| Path | Change |
|---|---|
| `crates/core/chio-adversarial-suite/` | w1-sweep owns deletion of the Sigstore class and manifest regeneration. Verify removal on the selected base. No class rename or second manifest edit here. |
| `AV/tests/adversarial_suite.rs` | Keep the five `AnchorGrafted` deny cases with reason, threat id and non-empty artifact. The local w1-sweep tip `f3f10e7bd7` already removed the Sigstore class from this test. |
| `scripts/check-corpus-metadata.sh` (`:95`), `scripts/promote_fuzz_seed.sh` (`:74, 160`), `docs/security/threat-coverage.md` (`:47-50, 61`) | Remove references to the deleted class where still present. |
| `fuzz/fuzz_targets/attest_verify.rs`, `fuzz/target-map.toml` (`:129-137`), `fuzz/owners.toml` (`:16`) | Retargeted to the TEE quote parsers (`tdx`, `sev_snp`, `nitro` parse and `verify_quote` with fixed test collateral); `notes` reworded; the three Sigstore seeds in `fuzz/corpus/attest_verify/` deleted, new seeds by wave 8. Author decision 3: the crate remains a trust boundary, so its fuzz target stays and changes subject. |
| `.cargo/mutants.toml` (`:62, 85, 146-148`) | The `src/sigstore/*.rs` glob and comment replaced by `src/quote.rs`, `src/tdx.rs`, `src/sev_snp.rs`, `src/nitro.rs`, `src/tee_signature.rs`. |

### 3.5 w2-trust-4 files (`chio-weights`)

| Path | Change |
|---|---|
| `src/bundle.rs` | `verify_model_card_bundle` (`:71-91`) replaced by `verify_signed_model_card` (3.1); `VerifiedModelCard` private (W2). |
| `src/lineage.rs` | `anchor_model_card` and `verify_model_card_anchor` (`:162-319`) take `&VerifiedModelCard`; the projection (`:120-141`) drops certificate identity, OIDC issuer and Rekor fields and adds the signer `KeyId`, `graph_schema`, `canonical_source` and `signing` (W3). The anchor stays unsigned (`:108-110`); `chio.weights.lineage-anchor/v1` is a tag, not a signed id. |
| `src/card.rs` | `issuer` doc (`:171`): signed text, authenticates nothing. |
| `Cargo.toml` | Drop `chio-attest-verify`. Description reworded. |
| `src/kani_public_harnesses.rs` | No signature in any harness [V]; unchanged, run on the lane. |
| `tests/bundle_verify.rs`, `tests/lineage_anchor.rs`, `src/bundle.rs` unit tests | Rewritten on `verify_signed_model_card` with an `OperatorConfig` `RoleSigner`. |
| `examples/dump_minimal_card.rs`, `tests/canonical_json.rs`, `tests/hash_binding.rs`, `tests/golden/model_card_minimal_v1.json` | Unchanged. |
| `fuzz/fuzz_targets/model_card_verify.rs` (new), `fuzz/Cargo.toml`, `fuzz/target-map.toml`, `fuzz/owners.toml` | The replacement fuzz target for the ML-DSA manifest verifier (cutover item [R]): arbitrary bytes into `verify_signed_model_card` with a one-key trusted set; seeds by wave 8. |
| `.cargo/mutants.toml` | Add `crates/trust/chio-weights/src/bundle.rs`. |

Callers changed by their owners: `crates/guards/chio-policy/src/weights.rs` (`issuer_san_regex` `:89`, `RequiredWithPin`, `trusted_model_card_keys`; w4-guards), `crates/kernel/chio-kernel/src/weights_binding.rs:76, 118` (takes `VerifiedModelCard`, w3a item 8 [R]), `crates/guards/chio-guards/src/predicate_dag/load.rs:42` (already takes `VerifiedModelCard`; w4-guards), `crates/kernel/chio-runtime-core/src/ops.rs:318, 333, 442` (w4-kernel), `crates/kernel/chio-runtime/src/lib.rs:529, 545` (w5-sweep), `crates/products/chio-cli/src/commands/bind.rs:57-58, 95-126` and the new `chio runtime model-card sign` (w6-cli).

### 3.6 Shared files

- `ci-gates/pq-cutover-frontier.toml`: one row per migrated crate, `wave = "w2-trust-<n>"`, rows sorted. No row for `chio-pheromone`.
- `Cargo.lock`, `deny.toml`, `supply-chain/*`: lock-changing in w2-trust-1 (webauthn graph out) and w2-trust-3 (Sigstore graph out). Per w0 and w9 the cutover branch does not re-pin; w9 does it once [R].
- `.kani/harnesses.toml`: only this card's rows (w2c owns the kernel-core rows [R]).

## 4. Plan corrections and rulings that apply

### 4.1 Plan

- MASTER-PLAN 3 and 3.1: ML-DSA-87, wrapper v2, `KeyId` in bodies, roles enforced where trust is decided (`ensure_schema_role` before every verify), signing through `RoleSigner`.
- MASTER-PLAN 5.1: a key's status is decided by the key log (w2a); this card's verifiers take resolvers and never decide status themselves.
- MASTER-PLAN 5.6 and section 8: Sigstore, cosign and Rekor are deleted; `sigstore` and `tough` are banned crates (a5, security-properties row 44 [R]). The release workflows' cosign tool is boundary rows 8 and 9 and is not touched.
- MASTER-PLAN section 4: real TEE chain validation and mobile hardware keys are out of scope (A1 to A3, C3 flagged only).
- w1b 3.4 and section 11 [R]: `Revocation` signs `chio.trust.passport-revocation-root.v1`; `CaptureFrame` signs `chio.tee-capture-frame.v1`; `GovernanceAuthority` signs `chio.governance-receipt.v1`, the charter and the case (role-table-ruled D4 [R]); `Capability` signs `chio.capability-lease.v1`; `OperatorConfig` signs `chio.weights.model-card.v1`.
- freeze-README, "Steward rulings on tranche 1", the digest rule [R]: identity and dedup over bodies only. Each digest here and its kind: the mirror conflict key is identity (body ref, R1 fixed); the anchor projection is identity (body plus signer `KeyId`); `subgraph_sha256` (`DL/verifier.rs:131-138`) already excludes the signature; the TEE `report_data` covers no signature.
- a8ab and a8ac [R]: trusted at query. The partner mirror re-verifies its stored root under the current pin on read; reputation scores only receipts whose signer the current resolver returns.
- `cutover-wave-items.md` [R]: "Adversarial suite: the Sigstore attack class" and "Sigstore leaves Chio" (a) and (e) move into this card; "Callers of the removed `PublicKey` hex and Ed25519 API" (the `chio-pheromone` half); "Kani rebuild" (the `chio-attest-verify` half); "Passport revocation leaves" (the `chio-revocation-oracle` half and its two tests); "Pheromone crate deletion order" (step 2); "Wave-order corrections" (`signer.rs:121`, `generate_keyword_is_refused`). The steward removes these halves from the holding file.

### 4.2 Third-party boundary in these crates

TEE quotes (Intel PCK and QE P-256 or P-384, AMD VCEK and VLEK P-384, AWS Nitro ES384) in `chio-attest-verify`, and App Attest and Play Integrity (ECDSA and RSA chains, ES256) in `chio-custody-hw`, are vendor-mandated classical signatures: they verify third-party evidence, never a Chio artifact. They stay, through `p256`, `p384`, `x509-cert`, `coset`, `x509-parser` and `jsonwebtoken`. Whether the boundary register has rows for them is [U]; the steward adds them if not.

### 4.3 Deleted ids: Step 1 results

Step 1 per `cards/README.md`, "Deletion Step 1" [R], using `../deleted-id-reachability.md` and a `git grep` of each id's string, constant and public types run one crate folder at a time over all 189 map paths (excluding `tests/` and `benches/`).

| Id | Ruling | Sites outside the owning crate [V] | Result |
|---|---|---|---|
| `chio.passkey-capability.v1` | DELETE (D1) | `crates/kernel/chio-kernel/src/custody.rs` (the ruled verifier, built only in its tests); registry row; generated SDK lists | No production signer, no live verifier: **proceeds** (1d). `custody.rs` goes with w3a-0. |
| `chio.pheromone-deposit.v1` | DELETE (Q-A, D2) | `chio-open-market/src/finding_pheromone.rs:319` (no caller in any crate [V]); `chio-federation/src/pheromone_gossip.rs`; iroh lanes (deleted whole); `examples/chio-3vendor/src/commands.rs:405`; `xtask/src/fixtures_facets.rs`; CLI pheromone dispatch | No production signer: **proceeds** (1h), in this crate only. |
| `chio.pheromone-observation-cost-statement.v1` | DELETE (Q-A) | `examples/chio-3vendor/src/commands.rs:877, 911` | **Proceeds** (1h). |
| `chio.pheromone-observation-cost-verifier-root.v1` | DELETE (Q-A) | `examples/chio-3vendor/src/commands.rs:790, 817, 832` | **Proceeds** (1h). |
| `chio.lineage.signed-subgraph.v1` | Unsigned body (B7) | Verifiers: `chio-cli/src/cli/dispatch/proof.rs:1240, 2289`; `chio-proof-room/src/source_verifier.rs:528`; evidence kinds `chio-transaction-passport/src/evidence_graph.rs:96, 171`, `chio-agent-web-interop/src/evidence.rs:48, 99`. Signers: fixtures only (`proof/fixture.rs:5410`) | No production signer; D2 verifiers do not stop: signer and signature check **proceed** (1g). Keep the id string (B7). |
| `chio.disclosure.crypto-context-report.v1` | Unsigned body (B7) | Verifier `chio-proof-room/src/crypto_context.rs:38-46`; built unsigned by `chio-selective-disclosure/src/crypto_context.rs:51-52` (production API `verify_selective_disclosure_with_context`, called by proof-room `:175` and `proof.rs:2523`); `proof/doctor.rs:1302`; evidence kinds as above. Signers: fixtures only (`proof/fixture.rs:1239, 3535`) | As above: signature parts **proceed**; keep the id string (B7). |
| `chio.disclosure.capsule.v1`, `.leakage-ledger.v1`, `.lineage-verifier-report.v1`, `.verifier-privacy-profile.v1` | Unsigned bodies (B7) | Loaded by `proof.rs:2289` with the schema tag; privacy profile consumed by `chio-selective-disclosure/src/crypto_context/policy.rs` and `proof.rs:2297, 2453-2523`; evidence kinds as above | Nothing signed to delete. The tags are live in production flows and retained (B7). |
| `chio.pheromone-transit-policy.v1`, `chio.pheromone.peer-directory-bundle.v1`, the three `chio.pheromone.relay-*` ids, `chio.runtime.pheromone-policy.v1`, `chio.pheromone.query-report.v1` | DELETE, owner `wave2:chio-pheromone` [R] | No site in the nine crates [V]. Code in `chio-federation` (`pheromone_gossip.rs:17`), the relay and runtime crates (w1x), `chio-runtime-core/src/schema.rs:16, 20`, `serde_io.rs:185` (w4-kernel), `chio-runtime-harness/src/kernel.rs:240`, CLI, xtask fixtures, `examples/chio-3vendor` | Nothing for this card to delete. The `IDS_DELETED_PENDING_REMOVAL` owner label should name the card holding each id's last site (steward item, B7). |
| `chio.signer-readiness-probe.v1` | DELETE (lead) | No site in the nine crates [V] | Not this card's. |

No D2 verifier in these crates feeds an authorization or money decision on main with caller-supplied keys [V for the disclosure and pheromone verifiers: proof-room and CLI reports, and an open-market admission function with no caller]. The pheromone deposit's verifier-root check (`PH/src/validation.rs:658-674`) took issuer keys from the caller, but it has no caller.

**Author decisions** (for the steward to confirm or overturn):

1. `EpochRootSigner` and `EpochRootVerifier` traits deleted; concrete `EpochRootAuthority` and `verify_epoch_root` only (3.1). This overrides `ws2-kernel-authorities.md` ("traits stay").
2. TEE `report_data` binds the kernel `KeyId` under `chio.tee.report-data.v1\0` (3.1). The freeze records the domain; it may rename it.
3. The `attest_verify` fuzz target is retargeted to the TEE parsers; the replacement for the ML-DSA manifest verifier is `model_card_verify` (the model card is the only Sigstore-replacement verifier in these crates; the Bedrock file is a8s's and guard modules are w2-sweep's).
4. The whole passkey issuance surface of `chio-custody-hw` goes with its id: nothing else calls it (4.3), and its two known defects (C1, C2) go with it. The TypeScript `sdks/typescript/packages/passkey` client has no server left; the SDK wave deletes it.
5. The append-only revocation tree gets RFC 6962 leaf and node prefixes plus a leaf domain (R5). The root hash changes; nothing is kept for old roots.
6. `RevocationOracle::epoch_root` becomes fallible (R6).
7. Reputation allow lists for imported signals are required non-empty sets when imports are enabled (P2).
8. `verify_step_governance_boundary` is deleted, not fixed (G2); its caller has the binding function already.
9. `chio-pheromone` keeps exactly the plain types listed in 3.2; it is built and tested on the lane but gets no frontier row.

## 5. Dependencies and overlaps

Workspace dependencies of each crate, with the owner card from the map:

| Crate | Workspace dependencies (owner) | Dev-dependencies (owner) |
|---|---|---|
| `chio-revocation-oracle` | `chio-core-types` (w1a, w1b) | `chio-test-support` (w1-sweep); `chio-federation` (w2d); `chio-kernel-core` (w2c) |
| `chio-custody-hw` | `chio-core-types` (w1a, w1b); `chio-file-custody`, `chio-sqlite-file-identity` (w1-sweep); `chio-revocation-oracle` (this card; edge removed by 1d) | itself (`dev-fixtures`) |
| `chio-tee-frame` | `chio-core-types` (w1a, w1b) | none |
| `chio-reputation` | `chio-core-types` (w1a, w1b) | none |
| `chio-disclosure-lineage` | `chio-core-types` (w1a, w1b) | none |
| `chio-pheromone` | `chio-core-types` (w1a, w1b); none after 1h [U] | none |
| `chio-governance` | `chio-core-types` (w1a, w1b); `chio-listing` (w2e-1) | `chio-test-support` (w1-sweep) |
| `chio-attest-verify` | `chio-core-types` (w1a, w1b) | `chio-adversarial-suite` (w1-sweep) |
| `chio-weights` | `chio-core-types` (w1a, w1b); `chio-attest-verify` (w2-trust-3, edge removed by 4a); `chio-lineage` (w2-sweep) | `chio-provider-conformance` (w4-protocol; map back edge) |

- **Back edges (map rule 4).** `chio-weights` `tests/equivalence.rs` needs `chio-provider-conformance`: w2-trust-4 runs the lib, bins and every other test target; w4-protocol re-runs `cargo test -p chio-weights --test equivalence`. `chio-revocation-oracle`'s `swarm_revocation_e2e` and `receipt_chain_proof` (feature `delegation`) need `chio-federation` and `chio-kernel-core`, both later wave 2 cards; the map's rule-4 list has only cross-wave edges, so by the same rule w2-trust-1 skips those two targets and w2d re-runs them (B6). No `cfg` gate is added.
- **w2e B1, the `SignedExportEnvelope` change** (`{body, signer: KeyId, signature}`, `VerifiedExport`) must be on the stack before w2-trust-2 and w2-trust-4, which use the envelope for the lease, receipt, charter, case and model card.
- **Body freeze** must deliver: `chio.weights.model-card.v1` registration and `OperatorConfig` row (w2-trust-4 waits); the revocation root body of `f2-control-plane-registry.md` 3.14 (`signer: KeyId`, `sig1.`, `leaf_count` `u64`); a signer member in the capture frame (B2); the `chio.tee.report-data.v1\0` and `chio.revocation-oracle.leaf.v1\0` domains recorded. Where the frozen schema and 3.1 differ, the schema wins and the worker tells the steward.
- **a1a** on the base (features and migration tests already deleted). **a2** on the base (the `SigningBackend` form of `Ed25519RootSigner`). **a8s**: if merged, the tenant policy files are already gone and the Bedrock adapter no longer uses `chio-attest-verify`; if not, 3b deletes the tenant policy files and the Bedrock adapter is w4-protocol's.
- **Shared with other cards:** `crates/core/chio-adversarial-suite` (w1-sweep owns the crate; this card checks the resulting class list, 3c); `fuzz/*` (skel-w7-fuzz family; this card owns the two target entries); `.cargo/mutants.toml` (this card's globs only); `deny.toml`, `ci-gates/pq-bans.toml` (a5's rows for `sigstore` and `tough`).

## 6. Must not change

- `chio-revocation-oracle`: `check_history` rules (rollback, equivocation, attestation rollback; `partner_mirror.rs:58-80`); leaf order and the page form (`chio.trust.passport-revocation-leaves.v1` stays an unsigned page tag [R]); the `finding_status_sparse.rs` map, its domains and nonce; `contains` failing closed.
- `chio-custody-hw`: `attestation/*` and `mobile_challenge*` behaviour, their URNs and stores; the `dev-fixtures` gate.
- `chio-attest-verify`: the three backends' verification order (TCB, algorithm, report data), the 64-byte slot with zero padding compared whole, the backends' pins (SEV launch digest, Nitro PCR0). The model-only Kani scope notes stay true and stay stated.
- `chio-weights`: `weights_hash_of`, `ModelCard` fields and canonical form, `require_live`, the URN codes (Kani harnesses pin them).
- `chio-governance`: body fields of the four artifacts (freeze-owned), `evaluate_generic_governance_case` outcomes.
- `chio-reputation`: scoring math, tiers, feeds.
- No feature flag, compatibility reader, alias or migration for Ed25519 roots, passkey capabilities, Sigstore bundles or old mirror databases.

## 7. Tests

Every security property below has a named negative test. File paths are in the crate named.

**w2-trust-1, `chio-revocation-oracle`** (`src/signer.rs` tests unless named):
- `capability_key_cannot_sign_the_passport_revocation_root` (property row 10 [R]): `EpochRootAuthority::new` over a `Capability` `RoleSigner` is refused before any key read; a `Capability` `RoleSigner` asked to sign the wrapper refuses.
- `revocation_page_whose_leaves_do_not_rebuild_the_signed_root_is_refused` (property row 10 [R]; `src/sqlite/partner_mirror_tests.rs`).
- `generate_keyword_is_refused` [R]: the error text names `chio key generate`.
- `root_signed_by_an_unpinned_key_is_refused`; `root_naming_the_pinned_key_id_but_signed_by_another_key_is_refused`.
- `root_key_resolvable_only_under_another_role_is_refused` (resolver returns the key for `Capability` only).
- `root_signature_under_another_schema_id_is_refused` (same key and body under `chio.trust.revocation-snapshot.v1`).
- `each_root_field_change_is_refused` (`epoch`, `root_hash`, `leaf_count`, `issued_at_unix_ms`).
- `wrong_length_sig1_text_is_refused`; `ed25519_length_signature_is_refused`.
- `two_signings_of_one_root_both_verify` (replaces `signatures_are_deterministic_for_a_fixed_seed`, #2054; asserts nothing about equality).
- `verified_epoch_root_has_no_public_constructor` and `mirror_apply_takes_only_a_verified_root` (compile-fail doctests).
- `conflict_log_keys_by_root_body_not_signature` (one equivocating root re-signed three times records one row).
- `accepted_root_is_refused_after_its_signer_is_unpinned` (trusted at query).
- `mirror_database_without_the_signer_column_refuses_to_open`.
- `largest_valid_signed_root_fits_the_stored_root_cap`.
- `interior_node_presented_as_a_leaf_fails_inclusion`; `leaf_hash_uses_its_domain_and_prefix` (`src/sparse_merkle.rs` tests).
- `epoch_root_reports_a_store_failure_instead_of_a_cached_root` (`tests/sqlite.rs`).
- `older_or_equivocating_root_is_refused` (existing history tests, kept and run on verified roots).

**w2-trust-1, `chio-custody-hw`:** the existing `attestation_app_attest.rs`, `attestation_play_integrity.rs` (including `:547`, an Ed25519 OKP JWK refused) and `mobile_challenge` tests stay and pass. Deleted (#2054): the eight test files and the unit tests of the seven deleted modules (3.2). The property "no passkey capability can be minted or accepted" is enforced by deletion and the zero-hit gate in section 8.

**w2-trust-1, `chio-tee-frame`** (`src/schema.rs` tests and `tests/property_roundtrip.rs`):
- `frame_signed_by_a_capture_frame_key_verifies`.
- `frame_signed_by_an_unpinned_key_is_refused`; `frame_key_resolvable_only_under_another_role_is_refused`.
- `receipt_role_signer_cannot_sign_a_capture_frame`.
- `frame_signature_under_another_schema_is_refused`.
- `each_frame_field_change_is_refused` (proptest over fields).
- Sign an unsigned body without a placeholder. Require independent expected tenant and CaptureFrame pins before promotion. Refuse a self-declared tenant, a signature under a different tenant and a changed body.
- `ed25519_form_tenant_sig_is_refused_at_parse`; `wrong_length_tenant_sig_is_refused`.
- `unverified_frame_cannot_be_used_where_a_verified_frame_is_required` (compile-fail doctest).
- `re_signing_a_frame_leaves_its_signing_body_unchanged` (identity over body).

**w2-trust-1, `chio-reputation`** (`src/tests.rs`, `tests/local_reputation.rs`):
- `receipt_signed_by_an_unenrolled_kernel_key_is_not_scored`.
- `receipt_naming_an_enrolled_key_id_but_signed_by_another_key_is_not_scored`.
- `capability_key_cannot_stand_in_for_a_receipt_key`.
- `kernel_key_removed_from_the_trust_set_stops_counting_at_the_next_score`.
- `empty_trusted_kernel_set_scores_nothing` (existing behaviour, renamed if needed).
- `imported_signal_with_an_empty_issuer_allow_list_is_refused`; `imported_signal_with_an_empty_signer_allow_list_is_refused`; `imported_signal_signer_outside_the_allow_list_is_refused`.

**w2-trust-1, `chio-disclosure-lineage`** (`tests/disclosure_lineage.rs`):
- `lineage_verifier_report_never_claims_crypto_verification`.
- `bundle_carrying_a_signature_member_is_refused` (unknown member after 1g).
- Deleted (#2054): every test that signs or verifies a subgraph or a crypto-context report.

**w2-trust-1, `chio-pheromone`:** `tests/pheromone_substrate.rs` deleted (#2054); `tests/public_surface.rs` passes. Property "no pheromone artifact is signed or verified": zero-hit gate (section 8).

**w2-trust-2, `chio-governance`** (`src/tests.rs`):
- `governance_receipt_signed_by_a_capability_key_is_refused` (CR-1 [R]).
- `capability_lease_signed_by_a_governance_key_is_refused`.
- `governance_receipt_signed_by_an_unpinned_key_is_refused`; `envelope_naming_a_pinned_key_id_but_signed_by_another_key_is_refused`.
- `charter_or_case_signed_by_a_capability_key_is_refused` (D4 [R]).
- `lease_with_another_scope_digest_is_refused`.
- `destructive_authorization_for_another_lease_workflow_or_step_is_refused` (kept, on the new signature).
- `two_signings_of_one_governance_receipt_both_verify`.
- Deleted (#2054): tests of `verify_step_governance_boundary`.

**w2-trust-3, `chio-attest-verify`:**
- `report_data_binds_the_kernel_key_id_and_receipt_root` and `report_data_for_another_key_id_is_refused` (each backend; `tests/expect_report_data.rs`, the per-backend unit tests).
- `report_data_without_the_domain_string_does_not_match` (`tests/report_data_symbolic_domain.rs`).
- `upper_half_of_report_data_must_be_zero` (kept).
- `attest_verify_adversarial_suite_answer_key_denies_attestation_classes` (`tests/adversarial_suite.rs`) exercises five AnchorGrafted cases after the w1-sweep class deletion.
- Kani: the four harnesses run on the lane.
- Property row 44 (graph) is checked by acceptance, not a unit test: `cargo tree -i sigstore` and `-i tough` report no package.
- Deleted (#2054): `tests/integration.rs`, `sigstore_negative.rs`, `policy_loader.rs`, `policy_schema.rs`, `tenant_policy_resolver.rs`, `src/sigstore/tests.rs`, the `StaticTenantPolicyMap` tests in `src/lib.rs`.

**w2-trust-4, `chio-weights`** (`tests/bundle_verify.rs`; the eight of property row 11 [R], two of them by other owners):
- `model_card_signed_by_a_trusted_key_is_accepted_and_binds`.
- `model_card_with_no_trusted_key_refuses_before_the_file_is_read` (at the type: `TrustedModelCardKeys::new([])` errs `model_card_trusted_signers_unconfigured`; the file-read half is the CLI's, w6-cli).
- `model_card_signed_outside_the_trusted_set_is_refused`.
- `model_card_with_one_changed_body_byte_is_refused`.
- `model_card_signed_under_another_role_is_refused` (a `Receipt` `RoleSigner` cannot sign it; a `Receipt`-signed envelope is refused).
- `model_card_whose_weights_hash_differs_from_the_presented_weights_is_refused` (kernel binding half: w3a-0; this crate's half on `weights_hash_of`).
- `leftover_cosign_bundle_never_makes_an_unsigned_model_card_acceptable`.
- `weights_policy_required_with_an_empty_key_list_fails_to_load`: in `chio-policy`, owned by w4-guards (moves with item (a)).
- Added: `verified_model_card_has_no_public_constructor` (compile-fail doctest); `anchor_projection_is_unchanged_when_the_card_is_re_signed`; `anchor_projection_changes_when_the_signer_changes` (`tests/lineage_anchor.rs`).

## 8. Acceptance evidence

Run by the ws2 build lane on each branch. Every `cargo test` prints its ignored count; `git grep -c 'pq-cutover-wave-8\|pq-cutover-freeze' HEAD -- <crate dirs>` must equal it.

**w2-trust-1:**

```
cargo test --locked -p chio-revocation-oracle --features sqlite --lib --test freshness --test property_oracle --test sqlite
cargo test --locked -p chio-custody-hw
cargo test --locked -p chio-custody-hw --no-default-features
cargo test --locked -p chio-tee-frame
cargo test --locked -p chio-reputation
cargo test --locked -p chio-disclosure-lineage
cargo test --locked -p chio-pheromone
cargo clippy --locked -p chio-revocation-oracle -p chio-custody-hw -p chio-tee-frame -p chio-reputation -p chio-disclosure-lineage -p chio-pheromone --all-targets -- -D warnings
cargo bench --locked -p chio-revocation-oracle --no-run
cargo tree --locked -p chio-custody-hw -e normal -i webauthn-rs     # must fail: package not found
cargo deny --locked check bans
cargo vet --locked
python3 scripts/check-pq-cutover-frontier.py validate
python3 scripts/check-pq-cutover-frontier.py markers
```

`swarm_revocation_e2e` and `receipt_chain_proof` run in w2d's acceptance (section 5).

Must print nothing:

```
git grep -nE 'ed25519|Ed25519|to_hex\(\)|from_hex\(|ed25519_bytes|SigningBackend|SigningAlgorithm|verify_integrity_embedded_key|"generate"' HEAD -- crates/trust/chio-revocation-oracle crates/trust/chio-custody-hw/src crates/trust/chio-tee-frame crates/trust/chio-reputation crates/trust/chio-disclosure-lineage crates/trust/chio-pheromone ':!crates/trust/chio-custody-hw/tests/attestation_play_integrity.rs'
git grep -nE 'Ed25519Root|EpochRootSigner|EpochRootVerifier|signature_bytes|signer_id|from_signing_key|offered_root_sha256' HEAD -- crates/trust/chio-revocation-oracle
git grep -nE 'passkey-capability|PASSKEY_CAPABILITY|PasskeyCapability|IssuerService|MintRequest|PasskeyVerifier|VerifiedAssertion|CredentialRevocationOracle|webauthn' HEAD -- crates/trust/chio-custody-hw Cargo.toml
git grep -nE 'pheromone-deposit\.v1|pheromone-observation-cost-statement\.v1|pheromone-observation-cost-verifier-root\.v1|PheromoneDeposit|sign_deposit|PublicKey|Signature|Keypair|chio_core_types::crypto' HEAD -- crates/trust/chio-pheromone
git grep -nE 'sig-ed25519|sign_lineage_subgraph|sign_crypto_context_report|_with_trust|crypto_verified' HEAD -- crates/trust/chio-disclosure-lineage
git grep -n $'\xe2\x80\x94' HEAD -- crates/trust/chio-revocation-oracle crates/trust/chio-custody-hw crates/trust/chio-tee-frame crates/trust/chio-reputation crates/trust/chio-disclosure-lineage crates/trust/chio-pheromone
```

Must print at least one line each: `git grep -n 'AuthorityRole::Revocation' HEAD -- crates/trust/chio-revocation-oracle/src`, `git grep -n 'ensure_schema_role' HEAD -- crates/trust/chio-revocation-oracle/src crates/trust/chio-tee-frame/src`, `git grep -n 'AuthorityRole::CaptureFrame' HEAD -- crates/trust/chio-tee-frame/src`, `git grep -n 'AuthorityRole::Receipt' HEAD -- crates/trust/chio-reputation/src`.

**w2-trust-2:**

```
cargo test --locked -p chio-governance
cargo clippy --locked -p chio-governance --all-targets -- -D warnings
python3 scripts/check-pq-cutover-frontier.py validate
```

Must print nothing: `git grep -nE 'signer_key|verify_step_governance_boundary|Option<String>' HEAD -- crates/trust/chio-governance/src`. Must print at least one line each: `git grep -n 'AuthorityRole::GovernanceAuthority' HEAD -- crates/trust/chio-governance/src`, `git grep -n 'AuthorityRole::Capability' HEAD -- crates/trust/chio-governance/src`.

**w2-trust-3:**

```
cargo test --locked -p chio-attest-verify
cargo test --locked -p chio-attest-verify --features tee-quotes
cargo test --locked -p chio-adversarial-suite
cargo clippy --locked -p chio-attest-verify --all-targets --features tee-quotes -- -D warnings
cargo run --locked -p chio-attest-verify --features tee-quotes --example generate_tdx_fixtures      # then sev_snp and nitro; git diff shows only fixtures/quotes
bash scripts/run-kani-manifest.sh --lane pr --crate chio-attest-verify
python3 scripts/check-kani-public-harnesses.py
python3 scripts/check-kani-function-bound.py
bash scripts/check-rust-verification-gates.sh
bash scripts/check-corpus-metadata.sh
cargo xtask gen signed-fixtures --check
cargo tree --locked --workspace -i sigstore      # must fail: package not found
cargo tree --locked --workspace -i tough         # must fail: package not found
cargo deny --locked check bans
cargo vet --locked
python3 scripts/check-pq-cutover-frontier.py validate
```

Must print nothing:

```
git grep -n -i -E 'sigstore|cosign|rekor|fulcio|tuf-rebake|trusted_root|ExpectedIdentity|AttestVerifier|VerifiedAttestation' HEAD -- crates/trust/chio-attest-verify crates/core/chio-adversarial-suite fuzz/target-map.toml fuzz/fuzz_targets/attest_verify.rs .cargo/mutants.toml scripts/check-corpus-metadata.sh scripts/promote_fuzz_seed.sh scripts/security-clock-inventory.json xtask/src/signed_fixtures.rs .github/workflows/ci.yml
git grep -nE 'with_hex_bytes|from_p256_sec1|to_hex\(\)|PublicKey' HEAD -- crates/trust/chio-attest-verify/src crates/trust/chio-attest-verify/tests crates/trust/chio-attest-verify/examples
git grep -n $'\xe2\x80\x94' HEAD -- crates/trust/chio-attest-verify
```

`git ls-files .github/workflows/tuf-rebake.yml scripts/tuf-rebake.sh crates/trust/chio-attest-verify/sigstore-root crates/trust/chio-attest-verify/build.rs` prints nothing.

**w2-trust-4:**

```
cargo test --locked -p chio-weights --lib --bins --test bundle_verify --test canonical_json --test hash_binding --test lineage_anchor
cargo clippy --locked -p chio-weights --lib --bins -- -D warnings
bash scripts/run-kani-manifest.sh --lane pr --crate chio-weights
cargo build --locked --manifest-path fuzz/Cargo.toml --bin model_card_verify
cargo tree --locked -p chio-weights -e normal -i chio-attest-verify    # must fail: not in the tree
python3 scripts/check-pq-cutover-frontier.py validate
```

Must print nothing: `git grep -n -i -E 'sigstore|cosign|rekor|fulcio|oidc|certificate_identity|AttestVerifier|VerifiedAttestation|ExpectedIdentity' HEAD -- crates/trust/chio-weights`. Must print at least one line: `git grep -n 'AuthorityRole::OperatorConfig' HEAD -- crates/trust/chio-weights/src`.

The frontier workflow's `frontier` job is green with each split card's rows.

## Review bar

| # | Point | Where met |
|---|---|---|
| 1 | Domain separation | Each signed id has one role (w1b 3.4, section 11): root `Revocation`, frame `CaptureFrame`, governance receipt, charter and case `GovernanceAuthority`, lease `Capability`, model card `OperatorConfig`; all over wrapper v2. Hash domains, versioned and `\0`-terminated: `chio.trust.passport-revocation-root.body-digest.v1`, `chio.revocation-oracle.leaf.v1` with `0x00`/`0x01` prefixes, `chio.tee.report-data.v1`. Cross-schema refusal tests for the root and the frame. |
| 2 | Identity over bodies | R1 and H1 fixed; mirror conflict key is the body ref plus signer; anchor projection over the card body and signer; `subgraph_sha256` and the frame `signing_body` exclude signatures. `RootSignature`, `SignedEpochRoot` carry `assert_not_impl_any!(Hash, Ord, PartialOrd)`. Tests `conflict_log_keys_by_root_body_not_signature`, `anchor_projection_is_unchanged_when_the_card_is_re_signed`, `re_signing_a_frame_leaves_its_signing_body_unchanged`. |
| 3 | Hedged signing | `signatures_are_deterministic_for_a_fixed_seed` deleted; `two_signings_of_one_*_both_verify` assert only that both verify. The TEE fixtures are vendor ECDSA, not ML-DSA. |
| 4 | Constant time, zeroize, `Debug` | No secret is compared here. Seeds enter only through `from_seed_text` into `Keypair` (zeroized by w1a); `EpochRootAuthority` has no `Debug` that prints the signer. Not applicable beyond that. |
| 5 | Fail closed | Unknown signer, wrong role, unregistered schema, store error (`epoch_root`), unpinned stored root, empty trust set (reputation, model card, allow lists), old mirror database: each refuses. `contains` still fails to `true`. |
| 6 | Negative test per property | Section 7. Properties enforced by deletion (passkey, pheromone, Sigstore, disclosure signatures) are held by the zero-hit gates of section 8. |
| 7 | Illegal states unrepresentable | `VerifiedEpochRoot`, `VerifiedFrame`, `VerifiedModelCard` with private fields and compile-fail doctests; `UnverifiedFrame` split; `TrustedModelCardKeys` and the reputation allow lists non-empty by type; `EpochRootAuthority` role-checked at construction; `RevocationFeedPin` resolves one role. Still a run-time check, flagged: the governance strings `authorizing_kernel` and `issuer` (G4, freeze). |
| 8 | No TOCTOU | The mirror stores and forwards the verified value it was given; `read_accepted` re-verifies under the current pin and returns a fresh `VerifiedEpochRoot`. The frame and model card are consumed as the verified type. |
| 9 | Replay, downgrade, confused deputy | Root replay: `check_history` (forward only) on verified roots. Downgrade: no algorithm field anywhere; Ed25519-length signatures and `ed25519:` frames refused. Confused deputy: `Capability` cannot sign the revocation root (row 10), the governance receipt or the charter and case; the lease cannot be signed by `GovernanceAuthority`; G2 deleted; the root's audience is absent by the f2 ruling (each partner pins its feed's key). |

## 9. Unverified and blocked

**Blocked (a ruling or another card; nothing invented here):**

- **B1. `SignedExportEnvelope` (w2e B1, ruled: the change goes to w1a).** Not a block once w1a carries it; w2-trust-2 and w2-trust-4 need the `{body, signer: KeyId, signature}` envelope and its verified type on the stack.
- **B2. Body freeze contents.** `chio.weights.model-card.v1` registration and row (w2-trust-4 cannot merge before it); a signer member in the capture frame; `authorizing_kernel` and `issuer` in the governance bodies bound to the signer or removed (G4); the three hash domains of section 4.1 recorded.
- **B3. Sigstore is not fully out after this card.** `third_party/sigstore-{crypto,merkle,trust-root,verify}-chio` are workspace members (`Cargo.toml:248-262` [V]) and `third_party/nono-upstream-chio/Cargo.toml:92-95, 170-177` depends on them, reaching `chio-cage` (w3-sweep). Cutover item (e) lists the forks for deletion; they cannot go until nono stops using them. The bans in a5 name the crates `sigstore` and `tough`, which these forks are not [U package names]. Needs an owner (w3-sweep or a nono card) and a decision whether the ban list grows.
- **B4. w2-sweep order** (section 2): `chio-lineage` before w2-trust-4; `chio-guard-registry` after w2-trust-3.
- **B5. w2c F10 (R9).** `RevocationSnapshot` lives in `chio-kernel-core`, which cannot depend on `chio-revocation-oracle` (portable, lower level), so this card cannot make the view accept only `VerifiedEpochRoot`. Options for the steward: the snapshot's producer (`chio-kernel` at w3a-0, or `chio-federation` at w2d) builds it only from a `VerifiedEpochRoot`, with a constructor in kernel-core that is not public outside a sealed builder; or kernel-core gains a verified-root input type. No production producer exists on main [V].
- **B6. Same-wave dev edges.** `chio-revocation-oracle` needs `chio-federation` (w2d) and `chio-kernel-core` (w2c) in two test targets; rule 4 lists cross-wave edges only. This card applies rule 4 by analogy; w2d's acceptance must run `cargo test -p chio-revocation-oracle --features sqlite,delegation --test swarm_revocation_e2e --test receipt_chain_proof`.
- **B7. Disclosure ids and pheromone pending entries.** (a) Keep all six disclosure ids as unsigned bodies and refuse every signing path. They are live under the w9 rule. (b) The seven pheromone, relay and runtime ids owned `wave2:chio-pheromone` have no site in these crates; their `IDS_DELETED_PENDING_REMOVAL` owner labels should name the cards holding the last sites (w1x, w2d, w4-kernel, w6-cli, w3x for xtask fixtures, w4-sweep for chio-3vendor).
- **B8. Map edge.** After 1d, `chio-custody-hw` no longer depends on `chio-revocation-oracle`; the map (steward's file) regenerates.
- **B9. Ban switch placement.** a5 says the `sigstore` and `tough` bans switch to enforce in the PR that removes the last user. If that is 3b on the cutover branch, 3b switches them; if the steward prefers w9a, 3b leaves them report-only and says so.
- **B10. w2d text.** w2d section 6 lists `pheromone_gossip.rs` logic as must-not-change; the steward ruling of this session makes w2d remove its use of `chio-pheromone`. The steward amends w2d.

**For the lead (found, not this card's to fix):**

- **A1 to A3 (TEE).** The TDX and Nitro collateral chains (and SEV through the shared helper) are accepted by byte equality of the last certificate with the root, without verifying any link, and the attestation key comes from the caller's leaf. Anyone who can supply collateral can present a forged quote whose `report_data` binds their own kernel key. MASTER-PLAN section 4 puts real TEE chain validation out of scope; the lead should know whether any production path accepts caller-supplied collateral (`chio attest` in chio-cli reads it from user files [V `dispatch/attest.rs:438-446`]).
- **C3.** The pinned Play Integrity key is a placeholder whose private half is in the repo; refused at run time in a release build.

**Not verified:**

- Nothing was compiled. The APIs in 3.1 are designs.
- Read in full on main: `AV/src/lib.rs` 1-120, `AV/src/quote.rs` 140-171, `AV/Cargo.toml`, `RO/src/signer.rs` 40-130, `RO/Cargo.toml`, `CH/Cargo.toml`, `GV/src/authorization.rs`, `GV/src/lease.rs`, `TF/src/schema.rs` 90-145, `RP/src/lib.rs` 40-80, `crates/kernel/chio-kernel-core/src/revocation_view.rs` 60-140. Everything else by an inventory pass reading named files and by `git grep` in one crate folder at a time; line numbers from that pass are [V] but were not each re-opened by the author.
- The exact core-types call that verifies a `ChioReceipt` under a resolved key after w1a and the freeze (reputation, 3.2).
- `default_unwind` for the rebuilt attest-verify harness; whether w1a already removed `p256_encoder_bounds`.
- Which dependencies `chio-custody-hw` and `chio-pheromone` keep after the deletions; whether `chio-pheromone` still needs `chio-core-types`.
- Whether the kept pheromone types are all still named by a dependent at the moment w2-trust-1 merges (the agent read is of main; dependents are red on the stack until their own cards).
- The package names of the four `third_party/sigstore-*-chio` forks.
- Which kernel key `chio attest` binds into `report_data` in production.
- Whether boundary register rows exist for TEE quotes and mobile attestation.
- No em dash in this file (checked with the section 8 pattern on this file).

## Steward review (2026-12-12)
**Accepted:**
- the four-card split and its order;
- the pheromone strip (3 ids; the "8 sites" in the ruling counted sites, not ids);
- every author decision. Decision 1 (a concrete `EpochRootAuthority` replacing the traits) supersedes ws2's "traits stay", because illegal states become unrepresentable;
- the RFC 6962 prefixes, the fallible `epoch_root()`, non-empty reputation allow lists, and the deletion of `verify_step_governance_boundary`.

**Live-bug check on the main findings (steward read):**
- **Revocation mirror:** NOT live. The control-plane `apply` verifies the partner signature and freshness before the store `apply` (`passport_revocation_mirror.rs:240-242, 283-292`). At the cutover the store takes a `VerifiedEpochRoot` that only the verifier constructs.
- **`epoch_root()` on a store error** returns an EMPTY in-memory root (`sqlite.rs:320-327`). It is not caller-reachable (a store error), and partners refuse a root that does not move forward. It is fixed by construction (fallible), and reported to chio-lead.
- **Governance lease:** NOT live. The only production caller, `chio-attest-buyer-core` `report.rs:1029-1044` and `:1155-1172`, pins the signer against the trust bundle's lease authority, checks the action class, and passes a required scope digest. The cutover makes the scope digest non-optional and the pin structural (role-pinned verify).
- **Reputation empty allow lists** are an operator setting, not caller-reachable. Fixed at the cutover (decision 7).

**Blocks:**
- **B2:** goes to the body freeze tranche that owns those bodies. The steward adds the four items to freeze-README.
- **B3:** the `third_party/sigstore-*-chio` forks used through `nono-upstream-chio` by `chio-cage` are owned by chio-cage's map owner card. It removes the Sigstore path from the nono fork, or turns it off by default with no feature that re-enables it. The ban names are extended to the fork names.
- **B4:** w2-sweep splits, with `chio-lineage` before w2-trust-4 and guard-registry after w2-trust-3. The w2-sweep author is told.
- **B5:** w2c F10 (`RevocationSnapshot`) goes to w3a, the first card whose crate (`chio-kernel`) depends on both `chio-kernel-core` and the revocation oracle.
- **B6:** an entry in the deferred test targets ledger, re-run by w2d.
- **B7:** the six live disclosure ids are `unsigned-body` at `4a714068aa`. Preserve their tags and enforce signing refusal.
- **B8:** the map edge from custody-hw to revocation-oracle is removed when w2-trust-1 lands.
- **B9:** the `sigstore` and `tough` bans switch to enforce at w9a, after B3 lands.
- **B10:** w2d's must-not-change list is amended to drop `pheromone_gossip.rs` (pheromone deletion order).

**Passkey surface.** w2-trust-1 deletes the Rust issuer and its tests. The SDK wave owns the corresponding package, demo and release/CI references (OQ 23).
- **chio-lead rulings (2026-12-12):** the passkey deletion is APPROVED, as the card wrote it. B7 is APPROVED: the six disclosure ids become registry kind `unsigned-body`, which the registry enforces (w1b test `signing_an_unsigned_body_id_is_refused`). w2-trust is released in 4 parts.
