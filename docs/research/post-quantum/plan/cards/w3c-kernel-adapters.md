# W3c: the kernel adapters (`chio-kernel-browser`, `chio-kernel-mobile`, `chio-cpp-kernel-ffi`) on the w2c API, with proof of subject possession

Master plan section 6, wave 3. The three crates had no wave (w2c section 9, w3a line 13: "proposed as `w3c` for the steward to assign"); this card proposes wave 3, after w2c, and takes the cutover item "Subject possession in the adapters" (`cutover-wave-items.md`, "From w2c"). Size L (about seven working days: two new `no_std` modules in `chio-kernel-core`, three adapters rewritten at their binding layer, one UDL, one C header, about 60 tests). Owner WS2, one worker.

Evidence tags: **[V]** read by the card author with `git show` on arc `origin/main` at `2949907fc5`, on `origin/pq/w1a` at `a8dbaf718b` or on `origin/pq/a1a` at `0ce57e0a90` where the ref is named; **[D]** library documentation, not compiled; **[U]** not verified (section 9). The crates live at `crates/kernel/chio-kernel-browser` (17 files), `crates/kernel/chio-kernel-mobile` (21 files) and `crates/sdk/chio-cpp-kernel-ffi` (8 files) [V `ls-tree`]. Line numbers are `origin/main` numbers. A1a has already renamed the evaluators and deleted the floor argument in all three crates (`a1a-delete-floors-features.md` lines 112-123 [V]); this card uses the A1a names (`evaluate_full_with_root`, `verify_capability_full_with_root`).

## 1. Goal

On this branch the three adapters use only the w2c `chio-kernel-core` API and the w1a and w1b types: trusted keys are `pk1.` text resolved by role, identities are `KeyId`, receipt signing goes through a `Receipt`-role `ReceiptSigner`, and the passport binding is gone. No adapter evaluates a capability for a caller who has not proven, on that call, that it holds the capability subject's key: every `evaluate` takes a `chio.dpop_proof.v1` proof (role `Subject`) bound to the capability, the tool call and the adapter instance, checked once inside a replay window. Secrets that cross a binding are bytes that are wiped on every path, and a panic never crosses the C or UniFFI boundary.

## 2. Branch

`pq/w3c`, from `project/pq-cutover` after w2c has merged into it (and therefore after w1a, w1b, A1a and the body freeze rows named in section 5). Merges back into `project/pq-cutover`. It does not need w3a: no adapter depends on `chio-kernel` [V: the three `Cargo.toml` files].

## 3. Files and crates

### 3.0 Which case of w2c required change 1 holds

The w2c steward read asks: can card a8i-1a's verified-caller type be used from `no_std` kernel-core? **No.** `VerifiedCallerSource`, `ProvenSubjectKey` and `HttpAuthority::authenticate_caller` live in `crates/platform/chio-http-core` (a8i-1a, "Interface for consumers"), which depends on `chio-tls` and rustls and requires `std`; kernel-core is `no_std + alloc` and builds for `wasm32-unknown-unknown` (`chio-kernel-core/Cargo.toml:16-19, 50-54` [V]), and the browser adapter takes kernel-core with `default-features = false` (`chio-kernel-browser/Cargo.toml:39-40` [V]). The a8i-2 proof verifier also needs `chio-kernel`'s `DpopNonceStore` (tokio, rusqlite and lru in its dependency list, `chio-kernel/Cargo.toml:94, 102, 105` [V]).

So the second case holds: `EvaluateInput` keeps `request.agent_id`, and each adapter proves possession before it calls `evaluate`. To keep one implementation, the proof verifier is a new `no_std` module in kernel-core that the three adapters call (3.1); it reuses the frozen DPoP body and the already-proved freshness predicate `formal_aeneas::dpop_freshness_valid` (`chio-kernel-core/src/formal_aeneas.rs:332` [V]). The adapters no longer accept `agent_id` from the caller at all: they set it from the proven key (3.2).

### 3.1 `crates/kernel/chio-kernel-core` (two new files, owned by this card)

```rust
// src/role_keys.rs (new, no_std + alloc)
/// Pinned keys per role, built from untrusted `pk1.` text. Implements w1b `RoleKeyResolver`.
pub struct PinnedRoleKeys { /* BTreeMap<AuthorityRole, KeySet> */ }
impl PinnedRoleKeys {
    /// Each role listed must have at least one key. A key listed under two roles is refused.
    pub fn from_texts(entries: &[(AuthorityRole, &[String])]) -> Result<Self, PinnedRoleKeysError>;
    pub fn holds(&self, role: AuthorityRole) -> bool;
}
impl RoleKeyResolver for PinnedRoleKeys { /* Some only when the id is listed under exactly that role */ }
pub enum PinnedRoleKeysError { InvalidKey { role: AuthorityRole, index: usize }, EmptyRole(AuthorityRole), KeyUnderTwoRoles(KeyId), DuplicateKey(KeyId) }

// src/subject_proof.rs (new, no_std + alloc)
pub const MAX_CALLER_PROOF_BYTES: usize = 16 * 1024;                       // decoded; same bound as a8i-2
pub const MAX_CALLER_PROOF_TEXT_BYTES: usize = MAX_CALLER_PROOF_BYTES * 4 / 3 + 4;
pub const MAX_PORTABLE_PROOF_TTL_SECS: u64 = 300;                          // chio-kernel DpopConfig default
pub const MAX_PORTABLE_PROOF_SKEW_SECS: u64 = 30;                          // a8x skew
pub const DEFAULT_PORTABLE_NONCE_CAPACITY: usize = 4_096;
pub const MAX_PORTABLE_NONCE_CAPACITY: usize = 65_536;

/// The JSON object form of the verifier's replay authority (same five members as
/// `chio_kernel::dpop::authority::DpopReplayAuthority`). Compared for equality only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct ProofReplayAuthority { pub destination_store_uuid: String, pub dpop_authority_id: String,
    pub expectation_id: String, pub proof_ttl_secs: u64, pub max_clock_skew_secs: u64 }

/// `chio.dpop_proof.v1` signed body as frozen (agent_key_id per master plan 5.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct DpopProofBody { pub schema: String, pub replay_authority: ProofReplayAuthority,
    pub capability_id: String, pub tool_server: String, pub tool_name: String,
    pub action_hash: String, pub nonce: String, pub issued_at: u64, pub agent_key_id: KeyId }
#[derive(Clone, Debug, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct DpopProof { pub body: DpopProofBody, pub signature: Signature }

/// What the proof must be bound to. Built by the adapter from the request it received.
pub struct ProofRequest<'a> { pub server_id: &'a str, pub tool_name: &'a str, pub arguments: &'a serde_json::Value }

/// The instance's fixed proof policy. `new` refuses a ttl above 300, a skew above 30, an empty
/// id member, and a role table that does not map `chio.dpop_proof.v1` to `Subject`
/// (`ensure_schema_role`, called once here). It reads `started_at` from the clock.
pub struct SubjectProofPolicy { authority: ProofReplayAuthority, started_at: u64 }
impl SubjectProofPolicy { pub fn new(authority: ProofReplayAuthority, clock: &dyn Clock) -> Result<Self, SubjectProofError>;
                          pub fn authority(&self) -> &ProofReplayAuthority; }

/// Bounded, in memory, never evicts a live entry. Keyed by (agent_key_id, nonce).
pub struct PortableNonceStore { /* BTreeMap<(KeyId, String), u64 /* expires_at */>, capacity */ }
impl PortableNonceStore { pub fn new(capacity: usize) -> Result<Self, SubjectProofError>; pub fn len(&self) -> usize; }

/// Proof that the caller held the subject key of one verified capability on this call.
/// Private fields, no Deserialize, no Default, no public constructor.
pub struct ProvenSubject { subject: KeyId, capability_id: String }
impl ProvenSubject { pub fn subject(&self) -> KeyId; pub fn capability_id(&self) -> &str; }

#[non_exhaustive]
pub enum SubjectProofError { Malformed, Binding, SignerNotSubject, Stale, Signature, Replayed, StoreFull, Clock, Policy }

/// Takes `&VerifiedCapability`: a proof is only ever checked for a capability that a trusted
/// issuer signed and that is inside its window. `clock` is the platform clock, never a caller pin.
pub fn verify_subject_proof(caller_proof: &str, subject_key: &PublicKey, capability: &VerifiedCapability,
    request: &ProofRequest<'_>, policy: &SubjectProofPolicy, clock: &dyn Clock,
    nonces: &mut PortableNonceStore) -> Result<ProvenSubject, SubjectProofError>;
```

`verify_subject_proof`, in this order; the first failure returns and nothing is stored:

1. `caller_proof` longer than `MAX_CALLER_PROOF_TEXT_BYTES`, not base64url without padding (`base64ct::Base64UrlUnpadded`, which refuses padding and non-canonical trailing bits [D]), decoded over `MAX_CALLER_PROOF_BYTES`, or not decodable through `UntrustedJsonText::from_wire(..).decode_signed::<DpopProof>()` (canonical numbers, no repeated member, unknown members refused): `Malformed`. A `nonce` outside 16 to 128 ASCII graphic characters, or an `action_hash` that is not 64 lowercase hex: `Malformed`.
2. `schema != CHIO_DPOP_PROOF_SCHEMA`, `replay_authority != policy.authority`, `tool_server != request.server_id`, `tool_name != request.tool_name`, `capability_id != capability.id()`, or `action_hash != sha256_hex(canonical_json_bytes(request.arguments))` (the kernel's own DPoP action hash, `chio-kernel/src/kernel/tests/dpop_required_authority.rs:27` [V]): `Binding`.
3. `body.agent_key_id != capability.subject()` or `subject_key.id() != capability.subject()`: `SignerNotSubject`. Both checks come before any signature work.
4. Read the clock (`Clock` error: `Clock`). `issued_at <= policy.started_at`, or `!dpop_freshness_valid(now, issued_at, ttl, skew)` (with `issued_at + ttl` checked for overflow first, as `chio-kernel/src/dpop.rs:490-494` [V] does): `Stale`.
5. `verify_wrapped(subject_key, CHIO_DPOP_PROOF_SCHEMA, &proof.body, &proof.signature)` (`origin/pq/w1a:crates/core/chio-core-types/src/crypto.rs:539` [V]) fails: `Signature`.
6. Drop entries with `expires_at <= now`; then `(agent_key_id, nonce)` already present: `Replayed`; store at capacity: `StoreFull`; else insert with `expires_at = issued_at + ttl`. The insert is last, so a forged or unbound proof burns no nonce and takes no slot.

**What binds a proof, stated in full.** The request: capability id, tool server, tool name, SHA-256 of the canonical arguments. The verifier: the instance's `ProofReplayAuthority`, which the host configures and which must differ from any hosted kernel's, so a proof made for a hosted kernel is refused here and the reverse. Time: `issued_at` inside `[now - ttl, now + skew]` on the platform clock, and strictly after the instance started. Once: `(agent_key_id, nonce)` is accepted at most once per instance inside the window; a re-signed proof over the same body has the same nonce and is refused (hedged signing does not open a replay). One instance per replay store per process (3.2, rule 4), so two instances in one process cannot each accept the same proof.

`src/lib.rs`: `pub mod role_keys; pub mod subject_proof;` and re-export `PinnedRoleKeys`, `ProvenSubject`, `SubjectProofPolicy`, `PortableNonceStore`, `verify_subject_proof`, `SubjectProofError`. `Cargo.toml`: add `base64ct = { workspace = true, features = ["alloc"] }` (workspace pin `=1.8.3`, root `Cargo.toml:433` [V]; `no_std` by default [D]). No other kernel-core file changes; w2c owns the rest of the crate.

### 3.2 Shared rules for the three adapters

1. **An instance holds the trust decisions.** Each adapter exports a `PortableKernel` built once from a config JSON. The config is `#[serde(deny_unknown_fields)]`:
   ```json
   {
     "capability_issuers": ["pk1...."],
     "receipt_signers": ["pk1...."],
     "proof_replay_authority": {"destination_store_uuid": "..", "dpop_authority_id": "..", "expectation_id": "..", "proof_ttl_secs": 300, "max_clock_skew_secs": 30},
     "proof_nonce_capacity": 4096
   }
   ```
   `capability_issuers` is required and non-empty (role `Capability`). `receipt_signers` is optional; when present it is non-empty (role `Receipt`; read only by the browser's `verify_receipt`). `proof_replay_authority` is required. `proof_nonce_capacity` is optional, 1 to 65,536, default 4,096. Keys go through `PinnedRoleKeys::from_texts`, so a malformed `pk1.`, an empty set, a duplicate, or one key under both roles refuses construction. A stale config member (`trusted_issuers`, `trusted_issuers_hex`) is an unknown member and refuses construction.
2. **Evaluate requests.** The request body (`request`) is `#[serde(deny_unknown_fields)]` and has no `agent_id`: a request that names one is refused (`request_naming_agent_id_is_refused`). Two members are new and required: `subject_key` (`pk1.` text) and `caller_proof` (base64url of the canonical JSON of a `DpopProof`, the a8i-2 text form and member name). `trusted_issuers` and `trusted_issuers_hex` leave the per-call JSON. `capability_trust_roots` is keyed by issuer `KeyId` hex (w2c `TrustRootResolver` takes `&KeyId`). The per-call clock pins (`now_secs`, `clock_override_unix_secs`) stay and set the capability time window only; they never reach the proof check (decision 5).
3. **Evaluate sequence** (identical in the three adapters):
   1. Decode as today (`decode_evaluate_request`, which checks the signed members; `caller_proof` is a string and is checked inside `verify_subject_proof`). The unsupported-extension refusal stays first.
   2. `caller_proof` or `subject_key` missing: refuse with `subject_proof_required` before any other work.
   3. `PublicKey::from_text(subject_key)`: error is `invalid_key`.
   4. `verify_capability(&token, &kernel.keys, capability_clock)` (w2c base verifier). On error, answer the same deny the adapter answers today for that capability error, with no proof work and no nonce used.
   5. `verify_subject_proof(.., &verified, &ProofRequest { server_id, tool_name, arguments }, &kernel.policy, &platform_clock, &mut nonces)`. `StoreFull` is `proof_store_unavailable`; every other error is `subject_proof_refused` with the variant named in the message (the host is the only reader; there is no remote oracle).
   6. Build `PortableToolCallRequest { agent_id: proven.subject().to_hex(), .. }` and call `evaluate_full_with_root` with `keys: &kernel.keys` (the w2c `EvaluateInput`).
   7. If the verdict carries a `VerifiedCapability` whose `id()` or `subject()` differs from `proven`, the answer is deny (defensive; the token value is the same).
   8. The adapter's verdict mapping then runs as today (browser downgrade, mobile mediated-authorization deny, and now the same deny in C++, finding F2).
4. **One live instance per replay store per process.** Construction records `proof_replay_authority.destination_store_uuid` in a process-wide set (`static Mutex<BTreeSet<String>>` in mobile and C++, a `thread_local!` set in the browser, where a module instance is one thread) and refuses `replay_store_in_use` if it is there; `Drop` removes it.
5. **Platform clock for proofs.** The instance holds the adapter clock (`BrowserClock`, `MobileClock`, `SystemClock`) as `Arc<dyn Clock>`. A `pub(crate)` constructor that takes a clock exists for unit tests; integration tests sign proofs at the real time.
6. **Receipt signing.** `RoleSigner::new(AuthorityRole::Receipt, Arc::new(Keypair::from_seed(&seed)))`, then `ReceiptSigner::new(&role_signer)` (w2c 3.1). The seed is a 32-byte argument, zeroized on every path (rule 7). An all-zero seed is refused in all three (C++ does not refuse it today, finding F4). `ReceiptSigningError::SignerKeyMismatch` maps to the adapter's signer-mismatch error; `RoleMismatch` cannot occur (the adapter builds the role) and maps to internal. The relay seam (`sign_receipt_relaying_trusted_body`) is kept: in an adapter the caller holds the seed and can sign any body with it, so the seam gives no power the caller lacks (w2c F9 does not apply here; decision 16).
7. **Secrets across the boundary.** The seed crosses as bytes, never as text. Rust copies live in `zeroize::Zeroizing`; the caller's buffer is wiped where the binding allows it (browser and C) and is the host's to wipe where it does not (Swift `Data`, Kotlin `ByteArray`), which the binding docs state. No error message contains seed bytes.
8. **Outputs.** Every key or identity in an output is a `KeyId` in 64 lowercase hex (`subject_key_id`, `issuer_key_id`, `signer_key_id`). No output carries a `pk1.` key or a signature outside a signed artifact's own JSON.

### 3.3 `crates/kernel/chio-kernel-browser`

| Path | Change |
|---|---|
| `Cargo.toml` | Lines 19-37 comment: drop "`passport_verify::verify_passport`" (the crate never exported it [V `wasm.rs`]) and "Ed25519". Add `zeroize = { workspace = true, default-features = false }` [U: workspace entry `zeroize = "1.8"`, root `Cargo.toml:470` [V], declares default features; if the member cannot turn them off, use a direct `zeroize = { version = "1.8", default-features = false }`]. Under the wasm32 target: `js-sys` stays; `web-sys` gains nothing. |
| `src/lib.rs` | Re-exports 77-87: drop `decode_seed_hex`, `parse_authority_input`, `hex_encode_lower`; add `PortableKernelCore`, `KernelConfigJson`. Docs 44-50: name the subject proof. New `mod kernel;`. |
| `src/kernel.rs` (new) | `PortableKernelCore { keys: PinnedRoleKeys, policy: SubjectProofPolicy, nonces: RefCell<PortableNonceStore>, clock: Arc<dyn Clock>, store_id: String }` with `new(config: KernelConfigJson)`, `pub(crate) fn with_clock`, `evaluate`, `verify_capability`, `verify_receipt`; `Drop` releases the store id (3.2 rule 4). `RefCell` is taken with `try_borrow_mut`; a failure is `kernel_unavailable`, never a panic. |
| `src/pure.rs` | Whole file. `decode_trusted_issuers` (24-32), `decode_seed_hex` (439-468), `from_hex_nibble` (470-477), `hex_encode_lower` (485-495), `parse_authority_input` and `normalize_authority_array` (499-539): deleted. `evaluate_pure` (63-126) becomes `PortableKernelCore::evaluate` per 3.2 rule 3; the two duplicated `EvaluateInput` blocks (90-123) become one call with the selected clock. `sign_receipt_pure` and `sign_receipt_relaying_trusted_body_pure` (147-208) take `signing_seed: &mut [u8]`: length 32 or `invalid_seed_length`, all zero is `weak_entropy`, copied into `Zeroizing<[u8; 32]>`, and the slice is zeroized before return on every path (a guard type whose `Drop` zeroizes it). Lines 171-172 and 203-204 set the body's signer field from `keypair.public_key().id()` (field name per the freeze), as today. `verify_capability_pure` (218-273) becomes `PortableKernelCore::verify_capability` (instance keys). `verify_receipt_pure` (288-362) becomes `PortableKernelCore::verify_receipt`: refuse `receipt_signers_unconfigured` when the instance holds no `Receipt` keys; `ensure_schema_role(CHIO_RECEIPT_SCHEMA, Receipt)`; resolve the receipt signer `KeyId` under `Receipt` (`None` is `receipt_signer_untrusted`); `receipt.verify_signature(&resolved)` (`origin/pq/w1a:.../receipt/body.rs:445` [V]) must be `Ok(true)`, else `receipt_signature_invalid`. The call to `verify_integrity_embedded_key` (325) goes. `capability_error_message` (371-406) and `format_signing` (408-434) follow the w2c enums (`KernelKeyMismatch` becomes `SignerKeyMismatch`). |
| `src/wire.rs` | `ToolCallRequestJson` (16-36): delete `agent_id`, add `#[serde(deny_unknown_fields)]`; the `From` impl (48-58) is replaced by a function that takes the proven `KeyId`. `EvaluateRequestJson` (61-94): delete `trusted_issuers_hex` (67-69); add `subject_key: String`, `caller_proof: String` (required, but decoded as `Option` so their absence is `subject_proof_required` and not a JSON error); `capability_trust_roots` keyed by `KeyId` hex. `EvaluationVerdictJson` (122-152, 175-183): `subject_hex`, `issuer_hex` become `subject_key_id`, `issuer_key_id` from `verified.subject().to_hex()`, `verified.issuer().to_hex()`. `VerifyCapabilityRequestJson` (225-251): delete `trusted_issuers_hex`. `CapabilityVerificationJson` (255-277): same renames. `VerifyReceiptResultJson` (286-322): delete `ok`, `signature_valid`, `signer_trusted`; `signer_key_hex` becomes `signer_key_id`; add `verification: "signature_verified"` (master plan 5.1: no bare success; this verifier never reports archive-verified); failures are errors, not a `false` flag. New `KernelConfigJson` per 3.2 rule 1. |
| `src/wasm.rs` | Exports per 3.6. `parse_trusted_issuers_jsvalue` (218-233) deleted. `mint_signing_seed_hex` (238-254) becomes `mint_signing_seed() -> Result<js_sys::Uint8Array, JsValue>`: a 32-byte `Uint8Array` filled by `crypto.getRandomValues` in JS memory, so the seed never enters wasm memory or a JS string. `encode_signed_receipt` (65-87) unchanged. |
| `src/evaluate_input.rs` | Unchanged (it checks `capability` and `direct_root_capability` [V 5-11]). |
| `src/clock.rs`, `src/rng.rs` | Unchanged. `rng.rs` keeps the stub text that `scripts/check-stub-surfaces.py:366, 730` pins [V]. |
| `examples/demo.js`, `examples/demo.html` | Build a `PortableKernel` from a config, sign a subject proof in the demo with a demo key the page holds, call `kernel.evaluate`; `mint_signing_seed` and the `Uint8Array` seed (demo.js 12-13, 142, 161-163 [V]). |
| `README.md`, `ARCHITECTURE.md` | The instance, the subject proof and what binds it, the seed rule, the wasm panic limit (decision 12). |

### 3.4 `crates/kernel/chio-kernel-mobile`

| Path | Change |
|---|---|
| `Cargo.toml` | Add `zeroize = { workspace = true }`. `hex` stays (canonical content). |
| `src/chio_kernel_mobile.udl` | Per 3.6. Header comment 27-43 and the record doc 158-185 rewritten; `verify_passport` (97-110) and `PortablePassportMetadata` (173-185) deleted. |
| `src/lib.rs` | Imports 88-106: `Ed25519Backend`, `passport_verify`, `PublicKey::from_hex` users go; add `zeroize::Zeroizing`, `PinnedRoleKeys`, `verify_subject_proof`, `RoleSigner`, `ReceiptSigner`. `PortablePassportMetadata` (129-142) and `verify_passport` (741-808) deleted. `CapabilityVerificationRecord` (118-127): `subject_key_id`, `issuer_key_id`. `EvaluateRequest` (152-180): delete `trusted_issuers`; add `subject_key`, `caller_proof`; trust roots keyed by `KeyId` hex. `VerifyCapabilityRequest` (183-206): delete `trusted_issuers`. `EvaluateRequestBody` (223-241): delete `agent_id`, add `#[serde(deny_unknown_fields)]`. `decode_trusted_issuers` (337-346) deleted. New `pub struct PortableKernel` (UniFFI object, `Send + Sync`): `PinnedRoleKeys`, `SubjectProofPolicy`, `Mutex<PortableNonceStore>`, `Arc<dyn Clock>`; a poisoned mutex is `Internal` and refuses every later call on that instance. `evaluate` (373-483) becomes `PortableKernel::evaluate` per 3.2 rule 3; `requires_mediated_authorization` (357-364) and its use (455-459) stay as they are (decision 13). `verify_capability` (608-633) and `verify_capability_with_context` (640-664) become methods using the instance keys. `backend_from_seed_hex` (487-506) becomes `role_signer_from_seed(seed: Vec<u8>) -> Result<RoleSigner, ChioMobileError>`: wraps the vector in `Zeroizing` at entry, length 32 or `InvalidSeed`, all zero `WeakEntropy`, then `Keypair::from_seed`. `sign_receipt` (547-568) and `sign_receipt_relaying_trusted_body` (583-601) take `signing_seed: Vec<u8>`. `map_signing_error` (509-527) follows w2c. `decode_hex_argument` (267-277) stays for canonical content and attestation inputs only. Lines 810-963 (App Attest, Play Integrity, receipt inspection) unchanged. |
| `src/errors.rs` | `InvalidPassport` (29-30) deleted. `KernelKeyMismatch` (36-40) renamed `SignerKeyMismatch`. New: `InvalidKey { message }` (malformed `pk1.` or `KeyId`), `InvalidSeed { message }`, `InvalidConfig { message }`, `SubjectProofRefused { message }`, `ProofStoreUnavailable { message }`. `message()` and `Display` (51-87) follow. |
| `uniffi.toml` | Rename list 6-17: drop `InvalidPassport`, `KernelKeyMismatch`; add the six new and renamed variants. |
| `build.rs`, `src/clock.rs`, `src/rng.rs`, `src/evaluate_input.rs` | Unchanged. |
| `examples/bindgen.rs` | Unchanged unless it names a deleted symbol [U: not read]. |
| `README.md`, `ARCHITECTURE.md`, `bindings/README.md`, `bindings/swift/ChioKernel.md`, `bindings/kotlin/ChioKernel.md` | The object API, the proof, `Data`/`ByteArray` seeds and who wipes the host copy, panic handling through UniFFI, passport gone. |

### 3.5 `crates/sdk/chio-cpp-kernel-ffi`

| Path | Change |
|---|---|
| `Cargo.toml` | Add `zeroize = { workspace = true }`. |
| `src/lib.rs` | Line 7: add the deny block that browser and mobile carry (`lib.rs:1-14` in both [V]: `indexing_slicing`, `panic`, `unreachable`, `as_conversions` and the rest); `fixed_clock_from_secs` (375-381, `as u64`) uses `u64::try_from`. ABI version (33) becomes 2. Error constants (40-47) per 3.6. `EvaluateRequestEnvelope` (133-155) and `VerifyCapabilityRequestEnvelope` (157-172): delete `trusted_issuers`, add `subject_key`, `caller_proof`; trust roots keyed by `KeyId` hex; `validate_capability_trust_roots` (314-322) parses `KeyId::from_hex`. `EvaluateRequestBody` (188-206): delete `agent_id`, `#[serde(deny_unknown_fields)]`. `VerifiedCapabilityResponse` (227-236): key ids. `PortablePassportResponse` (238-246) and `verify_passport_json_str` (675-729) deleted. `public_key_from_hex` and `decode_trusted_issuers` (302-312) deleted. New opaque `pub struct ChioKernel` (same fields as mobile's object, `Mutex` for the nonce store). `evaluate_json_str` (388-474) becomes `ChioKernel::evaluate` per 3.2 rule 3, and gains mobile's `requires_mediated_authorization` deny (F2). `sign_receipt_json_str` (506-527) and the relay (538-554) take `&mut [u8]` seed (wiped by a guard on every path), refuse all zero (F4). `run_ffi` (264-277) also wraps argument reading: every exported function body is `run_ffi(|| { read args; work })`, with `read_c_str` returning a `KernelFfiError` (279-296 today return a finished result outside `catch_unwind`). Exports per 3.6. |
| `cbindgen.toml` | `[export] include` (22-46): remove `CHIO_KERNEL_FFI_ERROR_INVALID_PASSPORT`, `CHIO_KERNEL_FFI_ERROR_KEY_MISMATCH`, `chio_kernel_verify_passport_json`; add the new constants, `ChioKernel`, `chio_kernel_new`, `chio_kernel_free`, and `chio_kernel_verify_capability_with_context_json` (exported today at `lib.rs:843-852` but missing from the list and the header, finding F3). |
| `include/chio/chio_kernel_ffi.h` | Regenerated with cbindgen from the new `lib.rs`; committed. |
| `src/tests.rs` | Section 7. |
| `README.md`, `ARCHITECTURE.md` | Handle lifetime, seed buffer wiped in place, panic status, ABI 2. |

### 3.6 Exported signatures, before and after

**Browser (`#[wasm_bindgen]`, `src/wasm.rs`).** Before [V lines 98, 126, 141-144, 159, 184, 210, 239]:

```rust
pub fn evaluate(request_json: &str) -> Result<JsValue, JsValue>
pub fn sign_receipt(body_json: &str, signing_seed_hex: &str) -> Result<JsValue, JsValue>
pub fn sign_receipt_relaying_trusted_body(body_json: &str, signing_seed_hex: &str) -> Result<JsValue, JsValue>
pub fn verify_capability(token_json: &str, authority_pub_hex: &str) -> Result<JsValue, JsValue>
pub fn verify_capability_with_context(request_json: &str) -> Result<JsValue, JsValue>
pub fn verify_receipt(receipt_json: &str, trusted_issuers: &JsValue) -> Result<JsValue, JsValue>
pub fn mint_signing_seed_hex() -> Result<String, JsValue>
```

After:

```rust
#[wasm_bindgen] pub struct PortableKernel { /* PortableKernelCore */ }
#[wasm_bindgen] impl PortableKernel {
    #[wasm_bindgen(constructor)] pub fn new(config_json: &str) -> Result<PortableKernel, JsValue>;
    pub fn evaluate(&self, request_json: &str) -> Result<JsValue, JsValue>;
    pub fn verify_capability(&self, token_json: &str) -> Result<JsValue, JsValue>;
    pub fn verify_capability_with_context(&self, request_json: &str) -> Result<JsValue, JsValue>;
    pub fn verify_receipt(&self, receipt_json: &str) -> Result<JsValue, JsValue>;
}   // wasm-bindgen adds free()
pub fn sign_receipt(body_json: &str, signing_seed: &mut [u8]) -> Result<JsValue, JsValue>;            // JS: Uint8Array, zeroed on return
pub fn sign_receipt_relaying_trusted_body(body_json: &str, signing_seed: &mut [u8]) -> Result<JsValue, JsValue>;
pub fn mint_signing_seed() -> Result<js_sys::Uint8Array, JsValue>;
```

A `&mut [u8]` argument is copied into wasm memory and copied back into the caller's `Uint8Array` after the call [D: wasm-bindgen mutable-slice semantics], so zeroizing it in Rust wipes both copies. Error codes added: `subject_proof_required`, `subject_proof_refused`, `proof_store_unavailable`, `invalid_key`, `invalid_config`, `replay_store_in_use`, `invalid_seed_length`, `receipt_signers_unconfigured`, `receipt_signer_untrusted`, `receipt_signature_invalid`, `kernel_unavailable`. Deleted codes: `invalid_issuer_hex`, `invalid_seed_hex`, `invalid_authority_input`, `invalid_trusted_issuers`.

**Mobile (UniFFI, `src/chio_kernel_mobile.udl`).** Before [V lines 45, 69, 79, 87, 95, 106-110, 117, 125-131, 138, 142-148, 155]:

```
string evaluate(string request_json);
string sign_receipt(string body_json, string canonical_content_hex, string signing_seed_hex);
string sign_receipt_relaying_trusted_body(string body_json, string signing_seed_hex);
CapabilityVerificationRecord verify_capability(string token_json, string authority_pub_hex);
CapabilityVerificationRecord verify_capability_with_context(string request_json);
PortablePassportMetadata verify_passport(string envelope_json, string issuer_pub_hex, i64 now_secs);
string attest_app_attest(string key_id, string challenge_hex);
string verify_app_attest_evidence(string key_id, string challenge_hex, string app_id, string attestation_cbor_hex, i64 previous_counter);
string attest_play_integrity(string nonce_hex);
string verify_play_integrity_evidence(string token, string expected_nonce, string expected_package_name, string expected_audience, string jwks_json);
string inspect_mobile_receipt_envelopes(string receipt_json, string evidence_json);
dictionary CapabilityVerificationRecord { string id; string subject_hex; string issuer_hex; string scope_json; u64 issued_at; u64 expires_at; u64 evaluated_at; };
dictionary PortablePassportMetadata { .. };
```

After (all `[Throws=ChioMobileError]`):

```
namespace chio_kernel_mobile {
    string sign_receipt(string body_json, string canonical_content_hex, bytes signing_seed);
    string sign_receipt_relaying_trusted_body(string body_json, bytes signing_seed);
    string attest_app_attest(string key_id, string challenge_hex);                       // unchanged
    string verify_app_attest_evidence(string key_id, string challenge_hex, string app_id, string attestation_cbor_hex, i64 previous_counter);   // unchanged
    string attest_play_integrity(string nonce_hex);                                       // unchanged
    string verify_play_integrity_evidence(string token, string expected_nonce, string expected_package_name, string expected_audience, string jwks_json);   // unchanged
    string inspect_mobile_receipt_envelopes(string receipt_json, string evidence_json);   // unchanged
};
interface PortableKernel {
    [Throws=ChioMobileError] constructor(string config_json);
    [Throws=ChioMobileError] string evaluate(string request_json);
    [Throws=ChioMobileError] CapabilityVerificationRecord verify_capability(string token_json);
    [Throws=ChioMobileError] CapabilityVerificationRecord verify_capability_with_context(string request_json);
};
dictionary CapabilityVerificationRecord { string id; string subject_key_id; string issuer_key_id; string scope_json; u64 issued_at; u64 expires_at; u64 evaluated_at; };
[Error] interface ChioMobileError { InvalidJson; InvalidHex; InvalidKey; InvalidSeed; InvalidConfig; WeakEntropy; InvalidCapability;
    SubjectProofRefused; ProofStoreUnavailable; AttestationUnavailable; AttestationRejected; SignerKeyMismatch; SigningFailed; EvaluationDenied; Internal; };   // each (string message)
```

The App Attest and Play Integrity functions are boundary register row 7 (third-party classical signatures) and keep their shapes; `key_id` there is the Apple App Attest key id, not a Chio `KeyId`.

**C ABI (`include/chio/chio_kernel_ffi.h`).** Before [V header lines 25-102; `lib.rs:731-869`]:

```c
#define CHIO_CPP_KERNEL_FFI_ABI_VERSION 1
// status 0 OK, 1 ERROR, 2 PANIC, 3 NULL_ARGUMENT
// error 0 NONE, 1 INVALID_JSON, 2 INVALID_HEX, 3 INVALID_CAPABILITY, 4 INVALID_PASSPORT, 5 KEY_MISMATCH, 6 SIGNING_FAILED, 255 INTERNAL
uint32_t chio_kernel_ffi_abi_version(void);
struct ChioKernelFfiResult chio_kernel_build_info(void);
void chio_kernel_buffer_free(struct ChioKernelFfiBuffer buffer);
struct ChioKernelFfiResult chio_kernel_evaluate_json(const char *request_json);
struct ChioKernelFfiResult chio_kernel_sign_receipt_json(const char *body_json, const char *canonical_content_hex, const char *signing_seed_hex);
struct ChioKernelFfiResult chio_kernel_sign_receipt_relaying_trusted_body_json(const char *body_json, const char *signing_seed_hex);
struct ChioKernelFfiResult chio_kernel_verify_capability_json(const char *token_json, const char *authority_pub_hex, int64_t now_secs);
/* exported by lib.rs:844 but absent from the header: */
struct ChioKernelFfiResult chio_kernel_verify_capability_with_context_json(const char *request_json);
struct ChioKernelFfiResult chio_kernel_verify_passport_json(const char *envelope_json, const char *issuer_pub_hex, int64_t now_secs);
```

After:

```c
#define CHIO_CPP_KERNEL_FFI_ABI_VERSION 2
// status unchanged: 0 OK, 1 ERROR, 2 PANIC, 3 NULL_ARGUMENT
// error: 0 NONE, 1 INVALID_JSON, 2 INVALID_HEX, 3 INVALID_CAPABILITY, 5 SIGNER_KEY_MISMATCH, 6 SIGNING_FAILED,
//        7 INVALID_KEY, 8 SUBJECT_PROOF_REFUSED, 9 PROOF_STORE_UNAVAILABLE, 10 INVALID_CONFIG, 11 WEAK_ENTROPY,
//        12 INVALID_SEED, 255 INTERNAL.   4 is retired and never reused.
typedef struct ChioKernel ChioKernel;   /* opaque */
uint32_t chio_kernel_ffi_abi_version(void);                                    // unchanged
struct ChioKernelFfiResult chio_kernel_build_info(void);                       // unchanged
void chio_kernel_buffer_free(struct ChioKernelFfiBuffer buffer);               // unchanged
struct ChioKernelFfiResult chio_kernel_new(const char *config_json, ChioKernel **out_kernel);   // *out_kernel set only on OK
void chio_kernel_free(ChioKernel *kernel);                                     // NULL is a no-op
struct ChioKernelFfiResult chio_kernel_evaluate_json(const ChioKernel *kernel, const char *request_json);
struct ChioKernelFfiResult chio_kernel_verify_capability_json(const ChioKernel *kernel, const char *token_json, int64_t now_secs);
struct ChioKernelFfiResult chio_kernel_verify_capability_with_context_json(const ChioKernel *kernel, const char *request_json);
struct ChioKernelFfiResult chio_kernel_sign_receipt_json(const char *body_json, const char *canonical_content_hex, uint8_t *signing_seed, size_t signing_seed_len);
struct ChioKernelFfiResult chio_kernel_sign_receipt_relaying_trusted_body_json(const char *body_json, uint8_t *signing_seed, size_t signing_seed_len);
```

The two signing functions overwrite `signing_seed[0..signing_seed_len]` with zeros before they return, on every path including a null body or a wrong length (a null seed pointer is `NULL_ARGUMENT` and touches nothing). The header comment on each says so. A null `kernel` is `NULL_ARGUMENT`. A kernel whose mutex a panic poisoned answers `ERROR`/`INTERNAL` to every later call; the caller frees it and builds another. `now_secs < 0` keeps its meaning today (platform clock) for the capability window.

### 3.7 Outside the three crates

| Path | Change |
|---|---|
| `ci-gates/pq-cutover-frontier.toml` | Three rows, `wave = "w3c"`, sorted: `chio-cpp-kernel-ffi` (`cargo test -p chio-cpp-kernel-ffi`, `cargo clippy -p chio-cpp-kernel-ffi --all-targets -- -D warnings`), `chio-kernel-browser` (`cargo test -p chio-kernel-browser`, `cargo check -p chio-kernel-browser --target wasm32-unknown-unknown`), `chio-kernel-mobile` (`cargo test -p chio-kernel-mobile`). The kernel-core row (w2c) gains `cargo test -p chio-kernel-core subject_proof` only if the frontier rule allows a row to be edited; otherwise the default `cargo test -p chio-kernel-core` already runs it. |
| `scripts/check-trust-boundaries.py` | `RETIRED_DIRECT_FILES` lines 59-70 [V] name `parse_json`, `sign_receipt`, `verify_capability`, `verify_capability_with_context`, `sign_receipt_json_str` and others by function name. The functions that become methods keep their names inside the `impl`; edit an entry only if the script's matcher reads free functions only [U: matcher not read]. Add `PortableKernel::new` (mobile, browser) and `ChioKernel::new` config decoding if the script requires every `decode_signed` site to be listed. |
| `scripts/check-self-key-verify.py` | Row 231 (`chio-kernel-browser/src/pure.rs`, `verify_receipt_pure`, `GUARDED`) [V]: the site moves to `src/kernel.rs` and verifies under a resolved key, so the row is replaced by a `PINNED` row for the new path, as the script's observed multiset requires. |
| `scripts/check-protocol-peer-negotiation.sh` | Lines 31-33 [V] name three tests that this card keeps under the same names (they are rewritten to carry a proof). No change. |
| `docs/formal/COVERAGE.md` | Regenerated by `cargo xtask gen proof-coverage` (two new `.rs` files in kernel-core, one in the browser). |

**Not changed here, owned elsewhere.** The SDK wrappers and committed generated bindings (`sdks/cpp/chio-cpp-kernel/src/kernel.cpp`, `sdks/swift/Sources/chio_kernel_mobile/chio_kernel_mobile.swift`, `sdks/swift/Sources/Chio/Chio.swift`, the two `ChioKernel.xcframework/*/Headers/chio_kernel_mobileFFI.h`, `sdks/jvm/chio-kernel-mobile/src/main/kotlin/dev/chio/kernel/Chio.kt`, `sdks/typescript/packages/{browser,deno,edge,workers}/src/index.ts`, `tests/bindings/kotlin-mobile/src/main/kotlin/Qualification.kt` [V names by grep]) move to the section 3.6 signatures in wave 7. `docs/demo/main.ts` and the docs under `docs/` that name these functions are wave 9. The WS5 additions (`signing_input`, `attach_signature`, `key_id`, `verify_sealed_checkpoint`, `receipt_signing_input`, `device_key_binding_challenge`; `ws5-sdks-spec-vectors.md:126-127`) are new features and not in this card.

## 4. Plan corrections that apply

- Master plan 3 and 3.1: one suite, `pk1.`/`sig1.` text, `KeyId`, `RoleSigner`, verifiers resolve keys per role.
- Master plan 5.1: two verification results, never a bare success (browser `verify_receipt` returns `signature_verified` or an error).
- Master plan 5.2: DPoP carries `agent_key_id: KeyId`; DPoP proofs travel in a body (here, a JSON member).
- Section 12, row `ws5-sdks-spec-vectors.md`: `trustedIssuers` required (here, a non-empty `capability_issuers` at construction); two verification results; mobile hardware keys out.
- w2c steward read, required change 1 (F8): case 2 holds (3.0); each adapter adds `evaluate_without_subject_proof_is_refused`. Required change 1's B3 ruling: `chio.portable-agent-passport.v1` is DELETE in `role-table-ruled.md` (row 155 [V]), so the mobile and C++ passport bindings are deleted here; w2c deletes `passport_verify.rs`.
- w1b 3.4: `chio.dpop_proof.v1` is `Subject`; `chio.receipt.v1` is `Receipt`; one schema id, one role.
- a8i-2: the proof text form (base64url of canonical JSON) and member name `caller_proof`; nonce length 16 to 128; the capability gate before signature work; nonce insert last; the start fence (`issued_at <= started_at` refused).
- a8aa (by analogy, steward rule for trust families): an empty trusted key set refuses at construction, not at first use.
- a8x: skew is 30 seconds; this card caps the proof skew at 30.
- `cutover-wave-items.md` "Subject possession in the adapters": moved into this card; the steward deletes it from the holding file.

**Author decisions the plan does not state** (for the steward to confirm or overturn):

1. The shared proof verifier and `PinnedRoleKeys` live in kernel-core as two new `no_std` modules (3.1); w2c's files are not edited.
2. The proof is `chio.dpop_proof.v1`, not a new schema id; the adapter instance is its replay authority.
3. Each adapter becomes an instance (`PortableKernel` in browser and mobile, `ChioKernel*` in C) that fixes the trusted keys, the replay authority and the nonce store at construction. Signing stays free functions.
4. `agent_id` leaves the evaluate request wire; the adapter sets it from the proven subject.
5. The proof check uses the platform clock only; the per-call clock pins keep setting the capability window and nothing else (finding F9).
6. At most one live instance per `destination_store_uuid` per process.
7. Bounds: ttl at most 300 s, skew at most 30 s, nonce store 4,096 entries by default (at most 65,536), no eviction of live entries, fail closed when full.
8. `verify_subject_proof` takes `&VerifiedCapability`, so a proof is checked only for a capability a trusted issuer signed (base `verify_capability` runs first; `evaluate` then verifies again, one extra ML-DSA-87 verification per call).
9. Seeds cross as bytes (`Uint8Array`, `bytes`, `uint8_t*` plus length), wiped in place where the binding allows.
10. `mint_signing_seed` returns a `Uint8Array` that WebCrypto fills in JS memory; the hex-string form is deleted.
11. C ABI version 2, opaque handle, error code 4 retired, new codes 7 to 12.
12. Browser panics: wasm32 builds abort on panic and have no `catch_unwind`, so the property is met by the crate's panic lints (`lib.rs:1-14` [V]), `try_borrow_mut`, and the no-panic tests of section 7; a trap ends that module instance, and the JS wrapper (wave 7) must build a new one. Mobile relies on UniFFI's `rust_call`, which catches a panic and returns an unexpected-error status [D]; the release profile is `panic = "unwind"` (root `Cargo.toml:346-350` [V]).
13. C++ adopts mobile's mediated-authorization deny: a grant with `dpop_required`, invocation or cost limits needs the durable replay custody and accounting the hosted kernel has; the adapter's in-memory store is not that.
14. `PinnedRoleKeys` refuses one key under two roles and an empty role set.
15. Browser `verify_receipt` refuses without configured receipt signers; there is no signature-only path (after the freeze the receipt carries a signer `KeyId`, not a key, so there is nothing to check a signature under).
16. The receipt relay seam stays in the adapters (3.2 rule 6).

## 5. Dependencies and overlaps

- **On `project/pq-cutover` first:** w1a, w1b (`PinnedRoleKeys` implements `RoleKeyResolver`; `ensure_schema_role`; `RoleSigner`), A1a (on main), w2c (`VerifiedCapability::subject()`, `EvaluateInput.keys`, `ReceiptSigner`, `SignerKeyMismatch`, `TrustRootResolver` by `KeyId`, `passport_verify.rs` deleted), and `w2-trust`, which owns `chio-custody-hw`, a normal dependency of `chio-kernel-mobile` (`crate-migration-order.md` rows 122 and 133; rule 2 of that file). The browser and C++ crates depend only on `chio-core-types` and `chio-kernel-core` and could start after w2c alone; the card keeps the three together because `tests/cross_ffi_parity.rs` in the mobile crate compiles the C++ `src/lib.rs` through `#[path]` [V line 5].
- **Ownership (crate-migration-order rule 1):** this card is the owner card of the three crates and delivers both the mechanical migration and the semantic changes. No codemod under `plan/tools/` applies (only `crate-map` exists there).
- **Body freeze:** `chio.dpop_proof.v1` with `agent_key_id` (master plan 5.2) and the receipt `signer` field. If the freeze names a member differently, the kernel-core struct follows the freeze.
- **w2c overlap:** `chio-kernel-core/src/lib.rs` (this card adds two `pub mod` lines and re-exports; w2c owns the rest) and `Cargo.toml` (one dependency). w2c merges first.
- **w2c B3 overlap:** the steward read says w2c deletes "`passport_verify.rs` and the mobile `verify_passport` binding". This card owns every edit inside the three adapter crates; if w2c's worker already removed the mobile binding, those rows here are done.
- **chio-kernel DPoP:** `chio-kernel/src/dpop.rs` keeps its own `DpopProofBody` (`:86-105` [V]). Two Rust types now serialize one schema. No card read moves that type to `agent_key_id` (w3a lists DPoP as "not held", line 128). Recommendation to the steward: the card that changes the kernel's DPoP body uses `chio_kernel_core::subject_proof::DpopProofBody` and adds `kernel_and_portable_dpop_bodies_are_one_type`; until then the w3c test `portable_dpop_body_matches_the_frozen_schema` (section 7) pins the shape against the schema file.
- **Files shared:** `ci-gates/pq-cutover-frontier.toml` (rows sorted; keep both on conflict), `scripts/check-self-key-verify.py` (one row), `scripts/check-trust-boundaries.py` (entries for these files only).
- **Not needed:** a8i-1a, a8i-1b, a8i-2 (their types are not used here), w3a.

## 6. Must not change

- Verdict semantics after the proof: issuer trust, time window (a8x predicate), scope, guards, budget admission.
- The browser downgrade of every capability-only allow to `pending_approval` (`wire.rs:154-197` [V]); the mobile deny of grants that need mediated authorization (`lib.rs:351-364, 455-459` [V]).
- WYSIWYS: the public signer recomputes `content_hash` and refuses without a preimage; the relay seam stays named.
- The browser fills the receipt signer field from the seed's key (`pure.rs:171-172, 203-204` [V]); mobile and C++ refuse a mismatch.
- Input bounds (1 MiB per JSON argument), signed-member canonical checks (`decode_evaluate_request`), the unsupported-extension refusal and its test names pinned by `scripts/check-protocol-peer-negotiation.sh:31-33`.
- App Attest, Play Integrity and mobile receipt inspection.
- The C status codes 0 to 3, `ChioKernelFfiBuffer`, `ChioKernelFfiResult`, `chio_kernel_buffer_free`, `chio_kernel_build_info`.
- No old name survives: no alias for `trusted_issuers`, `subject_hex`, `issuer_hex`, `KernelKeyMismatch`, `KEY_MISMATCH`, `signing_seed_hex`, `mint_signing_seed_hex`, `verify_passport`.

## 7. Tests

Every security property has a named negative test. Each adapter's tests build real proofs with a helper `sign_subject_proof(keypair, authority, capability_id, server, tool, arguments, nonce, issued_at) -> String` (test-only, one copy per crate's test support). Variant checks match the error, never a bare `is_err()`.

**Add: `crates/kernel/chio-kernel-core/src/subject_proof.rs` tests**

- `valid_proof_yields_the_capability_subject`
- `proof_signed_under_another_key_is_refused` (body names subject A, signature by B, `subject_key` A: `Signature`; the same nonce in a valid proof by A is then accepted, so the forgery burned nothing)
- `subject_key_of_another_key_is_refused_before_signature_work` (`subject_key` B with a valid proof by B: `SignerNotSubject`; a counting verifier records no call)
- `proof_naming_another_agent_key_id_is_refused`
- `replayed_proof_is_refused` (same string twice: `Replayed`)
- `resigned_proof_with_the_same_nonce_is_refused` (two hedged signatures over one body: second `Replayed`)
- `same_nonce_under_another_subject_is_accepted`
- `proof_for_another_tool_server_tool_arguments_or_capability_is_refused` (four cases, each `Binding`)
- `argument_key_order_does_not_change_the_action_hash`
- `proof_for_another_replay_authority_is_refused` (each of the five members changed: `Binding`)
- `expired_and_future_proofs_are_refused` (`issued_at = now - ttl - 1` and `now + skew + 1`: `Stale`; `issued_at + ttl` overflowing: `Stale`)
- `proof_issued_at_or_before_policy_start_is_refused`
- `malformed_caller_proof_is_refused_without_panicking` (padding, standard alphabet, trailing bits, over length, not JSON, repeated member, unknown member, non-canonical number, 15- and 129-character nonce, upper-case `action_hash`: each `Malformed`; plus a proptest over arbitrary strings asserting an error and no panic)
- `full_nonce_store_fails_closed_without_evicting` (capacity 2: third is `StoreFull`; both earlier entries still refuse their replay)
- `expired_nonces_make_room`
- `forged_or_unbound_proofs_take_no_nonce_slot`
- `policy_refuses_ttl_over_300_skew_over_30_and_empty_ids`
- `portable_dpop_body_matches_the_frozen_schema` (the body's JSON member set equals the `required` list of the frozen `chio.dpop_proof.v1` schema file, read with `include_str!`)
- doc test `compile_fail`: `ProvenSubject` cannot be built or deserialized outside the module

**Add: `crates/kernel/chio-kernel-core/src/role_keys.rs` tests**

- `key_resolves_only_under_its_listed_role`
- `one_key_under_two_roles_is_refused`
- `empty_role_set_is_refused`
- `duplicate_key_is_refused`
- `malformed_pk1_is_refused_without_panicking` (w1a's cases: wrong length, wrong label, upper-case label, hex form, whitespace, padding, multi-byte UTF-8 at exact length, NUL)

**Add: each adapter.** Browser in `src/tests.rs` (native, through `PortableKernelCore`) and the starred ones also in `tests/wasm_bindings.rs` (through the exports); mobile in `tests/ffi_roundtrip.rs` and a new `tests/subject_proof.rs`; C++ in `src/tests.rs` (through the `extern "C"` functions).

- `evaluate_without_subject_proof_is_refused`* (no `caller_proof`: `subject_proof_required`; no `subject_key`: same; nothing evaluated)
- `subject_proof_under_another_key_is_refused`*
- `replayed_subject_proof_is_refused`* (same request twice: second refused, binding is the instance nonce store)
- `subject_proof_for_another_request_is_refused` (tool, server, arguments)
- `subject_proof_for_another_replay_authority_is_refused`
- `subject_proof_for_an_untrusted_capability_burns_no_nonce` (untrusted issuer: deny; then the same proof with a trusted capability is accepted)
- `full_proof_store_fails_closed` (capacity 1)
- `request_naming_agent_id_is_refused`*
- `malformed_pk1_across_the_binding_is_refused_without_panicking`* (in config `capability_issuers`, in `subject_key`, and in browser `receipt_signers`; the w1a case list; C++ also with invalid UTF-8 bytes in the C string)
- `malformed_caller_proof_across_the_binding_is_refused_without_panicking`*
- `empty_capability_issuer_set_is_refused_at_construction`
- `stale_trusted_issuers_member_is_refused` (config and request)
- `second_kernel_with_the_same_replay_store_is_refused` (and accepted again after the first is dropped or freed)
- `capability_issuer_listed_only_as_receipt_signer_is_untrusted` (browser config; mobile and C++ by a key outside the config)
- `signing_seed_is_zeroized_on_every_path` (browser: the `&mut [u8]` is all zero after success, all-zero refusal, wrong length and a JSON error; C++: the caller's buffer, same four paths; mobile: `role_signer_from_seed` leaves its input vector empty and zeroed on the same paths, checked through a test hook on the `Zeroizing` wrapper)
- `seed_errors_do_not_echo_the_seed` (error text contains no seed byte in hex or decimal)
- `all_zero_seed_is_refused` (C++ new; browser and mobile keep theirs under this name)
- `outputs_carry_key_ids_only` (records and verdicts: 64 lowercase hex ids; no `pk1.` text)

Browser only: `verify_receipt_without_receipt_signers_is_refused`; `receipt_signed_by_a_capability_issuer_key_is_untrusted`; `receipt_with_one_body_byte_changed_is_refused`; `verify_receipt_reports_signature_verified_only`; `mint_signing_seed_returns_32_bytes_from_web_crypto`* (wasm only).

Mobile only: `uniffi_rust_call_turns_a_panic_into_an_error_status` (calls `uniffi::rust_call` with a panicking closure and asserts the unexpected-error status [D: the `uniffi_core` signature for 0.32 was not read]); `poisoned_kernel_refuses_every_later_call`; `mobile_still_denies_grants_needing_mediated_authorization` (rewrite of `evaluate_denies_grant_requiring_mediated_authorization`, kept name if the gate scripts pin it).

C++ only: `panic_inside_an_entry_point_returns_the_panic_status` (a `#[cfg(test)]` closure through `run_ffi`: status 2, code 255, message text fixed, no payload text); `every_exported_entry_point_runs_inside_run_ffi` (reads `src/lib.rs` with `include_str!`: every `pub extern "C" fn` other than `chio_kernel_ffi_abi_version` and `chio_kernel_buffer_free` calls `run_ffi(` in its body); `header_lists_every_exported_symbol` (every `#[no_mangle]` name appears in `cbindgen.toml` include and in `include/chio/chio_kernel_ffi.h`, and the reverse); `null_kernel_handle_returns_null_argument_status`; `null_seed_pointer_returns_null_argument_status`; `poisoned_kernel_refuses_every_later_call`; `cpp_denies_grants_needing_mediated_authorization`; `ffi_abi_version_is_two` (renamed from `ffi_abi_version_is_one`).

**Rewrite in place (mechanical):** every test that built `agent_id` from `public_key().to_hex()` (browser `src/tests.rs` 271, 698; `tests/wasm_bindings.rs` 83, 237, 289; `tests/verdict_matrix_wasm.rs` 364; mobile `tests/ffi_roundtrip.rs` 170-425, `tests/cross_ffi_parity.rs` 211, 355, 452; C++ `src/tests.rs` 135, 248, 274, 426 [V]) builds a kernel from a config and adds a proof. `cross_ffi_parity.rs` builds the mobile and C++ kernels with two different `destination_store_uuid` values and signs one proof for each. `Ed25519Backend` and `*_seed_hex` sites use bytes. The three tests named in `scripts/check-protocol-peer-negotiation.sh` keep their names.

**Delete** (PR body: `refs #2054 <path>` per file; none is a `regression_*.rs` file [V names])

- #2054 `crates/kernel/chio-kernel-browser/src/tests.rs`: `decode_seed_hex_round_trip` (983), `decode_seed_hex_rejects_wrong_length` (995), `parse_authority_input_accepts_single_and_array` (1001), `parse_authority_input_rejects_empty_array` (1012) (functions deleted; replaced by the seed-length and config tests), `verify_receipt_pure_signature_only_without_trust_pinning` (1059) (no signature-only path, decision 15).
- #2054 `crates/kernel/chio-kernel-browser/tests/verify_receipt_wasm.rs`: `verify_receipt_vector_corpus_matches_expected_without_pinning` (60), `verify_receipt_allow_fixture_is_signature_only_without_pinning` (96) (same reason).
- #2054 `crates/kernel/chio-kernel-mobile/tests/ffi_roundtrip.rs`: `verify_passport_happy_path` (723), `verify_passport_rejects_expired_envelope` (761), `verify_passport_rejects_untrusted_issuer` (790) (passport DELETE); `evaluate_rejects_bad_trusted_hex` (362) and `sign_receipt_rejects_bad_seed_hex` (538), replaced by `malformed_pk1_across_the_binding_is_refused_without_panicking` and `signing_seed_is_zeroized_on_every_path`.
- #2054 `crates/sdk/chio-cpp-kernel-ffi/src/tests.rs`: `verify_passport_honors_epoch_zero_clock` (323) (passport DELETE); `verify_capability_honors_epoch_zero_clock` (335) and `verify_capability_uses_supplied_time_for_expiration` (446) are rewritten to the handle form, not deleted.

**Ignored until wave 8** (`#[ignore = "pq-cutover-wave-8: <fixture>"]`): browser `src/tests.rs` `verify_receipt_pure_rejects_raw_duplicate_key_receipts_at_original_bytes` (1170) and `verify_receipt_pure_matches_receipt_binding_vectors_natively` (1249) (`tests/bindings/fixtures/protocol-primitives-v1.json`, receipt binding vectors); `tests/verify_receipt_wasm.rs` 122, 138, 152 (`tests/bindings/vectors/receipt/v1.json`); mobile `tests/oracle_round_trip.rs` `ios_and_android_signed_receipts_round_trip_to_hosted_oracle` (36) (`tests/fixtures/receipts/*.json`). `tests/fixtures/parity/evaluate_cases.json` is unsigned and is not regenerated [V].

## 8. Acceptance evidence

Run by the build lane on `pq/w3c`.

```
cargo test --locked -p chio-kernel-core subject_proof
cargo test --locked -p chio-kernel-core role_keys
cargo test --locked -p chio-kernel-core
bash scripts/check-portable-kernel.sh
cargo test --locked -p chio-kernel-browser
cargo check --locked -p chio-kernel-browser --target wasm32-unknown-unknown
cargo clippy --locked -p chio-kernel-browser --target wasm32-unknown-unknown -- -D warnings
bash scripts/qualify-portable-browser.sh
cargo test --locked -p chio-kernel-mobile
cargo clippy --locked -p chio-kernel-mobile --all-targets -- -D warnings
cargo test --locked -p chio-cpp-kernel-ffi
cargo clippy --locked -p chio-cpp-kernel-ffi --all-targets -- -D warnings
cbindgen --config crates/sdk/chio-cpp-kernel-ffi/cbindgen.toml --crate chio-cpp-kernel-ffi --output "$TMPDIR/chio_kernel_ffi.h" && diff -u crates/sdk/chio-cpp-kernel-ffi/include/chio/chio_kernel_ffi.h "$TMPDIR/chio_kernel_ffi.h"
bash scripts/check-protocol-peer-negotiation.sh
python3 scripts/check-trust-boundaries.py
python3 scripts/check-self-key-verify.py
python3 scripts/check-stub-surfaces.py
python3 scripts/check-pq-cutover-frontier.py validate
python3 scripts/check-pq-cutover-frontier.py markers
cargo xtask gen proof-coverage
```

Each `cargo test` ends with `test result: ok` and `0 failed`; the ignored count equals the wave-8 markers of section 7. `qualify-portable-browser.sh` runs `wasm-pack test` in headless Chrome (line 201 [V]) and must pass the starred tests. The `diff` prints nothing. `cargo xtask gen proof-coverage` runs last.

Must print nothing:

```
git grep -nE 'Ed25519|ed25519|SigningBackend|subject_hex|issuer_hex|trusted_issuers|verify_passport|PortablePassport|InvalidPassport|INVALID_PASSPORT|KernelKeyMismatch|_KEY_MISMATCH|decode_seed_hex|signing_seed_hex|mint_signing_seed_hex|parse_authority_input|verify_integrity_embedded_key|PublicKey::from_hex|public_key\(\)\.to_hex' HEAD -- crates/kernel/chio-kernel-browser crates/kernel/chio-kernel-mobile crates/sdk/chio-cpp-kernel-ffi
git grep -nE '"agent_id"|pub agent_id|agent_id: String' HEAD -- crates/kernel/chio-kernel-browser/src crates/kernel/chio-kernel-mobile/src crates/sdk/chio-cpp-kernel-ffi/src
git grep -n $'\xe2\x80\x94' HEAD -- crates/kernel/chio-kernel-browser crates/kernel/chio-kernel-mobile crates/sdk/chio-cpp-kernel-ffi crates/kernel/chio-kernel-core/src/subject_proof.rs crates/kernel/chio-kernel-core/src/role_keys.rs
```

Must print at least one line each: `git grep -n 'verify_subject_proof' HEAD -- crates/kernel/chio-kernel-browser/src crates/kernel/chio-kernel-mobile/src crates/sdk/chio-cpp-kernel-ffi/src` (one per crate); `git grep -n 'Zeroizing\|zeroize' HEAD -- <each of the three src folders>`; `git grep -n 'catch_unwind' HEAD -- crates/sdk/chio-cpp-kernel-ffi/src/lib.rs`; `git grep -n 'CHIO_CPP_KERNEL_FFI_ABI_VERSION 2' HEAD -- crates/sdk/chio-cpp-kernel-ffi/include`.

The frontier workflow's `frontier` job is green with the three new rows.

## 9. Unverified and blocked

**Blocked (no id or shape is invented here):**

- **B1. Frozen DPoP body.** The member `agent_key_id` and the rest of `chio.dpop_proof.v1` come from the body freeze (master plan 5.2). The kernel-core struct is written to that list; if the freeze differs, the struct follows the freeze and `portable_dpop_body_matches_the_frozen_schema` catches a drift.
- **B2. Subject key placement (w2c B2).** If the freeze puts the subject's key in the capability envelope's `keys` table, the adapters read it through `KeySet` and the `subject_key` request member is deleted. Until then the member stays.
- **B3. Two Rust types for one DPoP schema** (section 5). For the steward to route to the card that changes `chio-kernel/src/dpop.rs`.

**Not verified:**

- Nothing was compiled. The API in 3.1 and 3.6 is a design.
- Read in full: the three `Cargo.toml` files, browser `src/lib.rs`, `src/pure.rs`, `src/wasm.rs`, `src/wire.rs`, `src/evaluate_input.rs`, `src/clock.rs`, `src/rng.rs`; mobile `src/lib.rs`, `src/errors.rs`, `src/chio_kernel_mobile.udl`, `build.rs`, `uniffi.toml`, `src/clock.rs`, `src/rng.rs`, `src/evaluate_input.rs`; C++ `src/lib.rs`, `src/evaluate_input.rs`, `cbindgen.toml`, `include/chio/chio_kernel_ffi.h`; C++ `src/tests.rs` 170-480. Read by test-name grep only: every other test file; their line numbers in section 7 are grep hits. Not read: the crates' README, ARCHITECTURE and bindings docs beyond a count of matching lines; `examples/bindgen.rs`; `chio-custody-hw`.
- wasm-bindgen writes a `&mut [u8]` argument back to the caller's `Uint8Array` [D]. If it does not, the browser seed arguments become `js_sys::Uint8Array` and Rust calls `.fill(0, 0, len)` on it before returning.
- UniFFI 0.32 lowers `bytes` into a `Vec<u8>` that owns the buffer the foreign side filled, so zeroizing the vector wipes it [D]; and `uniffi::rust_call` is public with the shape the mobile test uses [D].
- `base64ct` `alloc` feature name and strict decoding of trailing bits [D].
- Whether the workspace `zeroize` entry lets a member turn off default features (browser `no_std`).
- Whether `scripts/check-trust-boundaries.py` and `scripts/check-self-key-verify.py` match methods in an `impl` or free functions only; and whether `scripts/check-security-clocks.py` (implied by `scripts/tests/check-security-clocks.test.py` [V name]) needs a row for the new clock reads in `subject_proof.rs`. Run each; add rows only where a script names a missing site.
- `RoleKeyResolver`, `AuthorityRole: Ord` and `ensure_schema_role` are taken from the w1b card; no w1b ref exists on the remote.
- `VerifiedCapability::subject()` returning `KeyId` and `verify_capability(token, keys, clock)` are taken from the w2c card; no w2c ref exists.
- No em dash in this file (checked with the grep of section 8).

## 10. Review bar

| # | Point | Where this card meets it |
|---|---|---|
| 1 | Domain separation | The proof is a wrapper v2 signature under its own schema id `chio.dpop_proof.v1` (role `Subject`, checked once by `ensure_schema_role` at policy construction). `action_hash` is SHA-256 of canonical arguments inside that signed body, the kernel's own definition. Receipts stay `chio.receipt.v1`. No new hash is defined. |
| 2 | Identity over bodies | The nonce store is keyed by `(agent_key_id, nonce)`, never by proof or signature bytes; the instance registry by `destination_store_uuid`. Test `resigned_proof_with_the_same_nonce_is_refused`. Outputs carry `KeyId`s. |
| 3 | Hedged signing | No test compares two signatures; proofs are signed fresh in every test. |
| 4 | Constant time, zeroize, Debug | Seeds: `Zeroizing` in Rust, caller buffers wiped in browser and C (3.2 rule 7); test `signing_seed_is_zeroized_on_every_path`, `seed_errors_do_not_echo_the_seed`. Mobile host copies are the host's (stated). No MAC and no secret comparison exist here; key and nonce comparisons are over public values. No config or request type holds a secret, so `Debug` prints none. |
| 5 | Fail closed | Missing proof, malformed `pk1.` or proof, any binding mismatch, stale proof, full store, empty trust set, duplicate instance, poisoned mutex, unconfigured receipt signers: each refuses (section 7). Proof errors are errors, not a degraded verdict. |
| 6 | Negative test per property | Section 7, one or more per property, including the five named in the brief: another key (`subject_proof_under_another_key_is_refused`), replay (`replayed_subject_proof_is_refused`, bound by the instance nonce store, the request and the time window), malformed `pk1.` across the binding, panic across the C and UniFFI boundary (`panic_inside_an_entry_point_returns_the_panic_status`, `uniffi_rust_call_turns_a_panic_into_an_error_status`), seed zeroization. |
| 7 | Illegal states unrepresentable | `ProvenSubject` has no public constructor and no `Deserialize`; `verify_subject_proof` takes `&VerifiedCapability`; `agent_id` cannot be supplied by the caller; trust sets are fixed per instance and typed by role (`PinnedRoleKeys`); the C kernel is an opaque type. |
| 8 | No TOCTOU | The proof is checked against the verified capability value; `evaluate` runs on the same token and resolver; the verdict's capability id and subject are compared with `ProvenSubject` before mapping (3.2 rule 3.7). |
| 9 | Replay, downgrade, confused deputy | Replay: nonce once per instance, time window on the platform clock, start fence, one instance per store per process; residual across processes and tabs stated (same as a8i-2 replicas). Downgrade: one suite, `deny_unknown_fields` on config and request, no stale members accepted. Confused deputy: the proof binds capability, server, tool and arguments; capability keys resolve only as `Capability`, receipt keys only as `Receipt`; the replay authority binds the verifier, so a hosted kernel's proof is refused here. |

**Findings on `origin/main`: works today, not correct by construction**

- **F1.** No adapter proves subject possession. Mobile and C++ take `agent_id` from the caller (`chio-kernel-mobile/src/lib.rs:395`; `chio-cpp-kernel-ffi/src/lib.rs:408` [V]) and return an authoritative `"allow"` (`mobile lib.rs:460-464`; `cpp lib.rs:453-457` [V]). Anyone holding a copy of a capability token can obtain an allow. The browser downgrades every allow to `pending_approval` (`wire.rs:161-169` [V]), so its exposure is diagnostic. Fixed (3.2).
- **F2.** C++ returns `"allow"` for grants with `dpop_required`, invocation limits or cost limits; mobile denies them as needing mediated authorization (`mobile lib.rs:351-364, 455-459` vs `cpp lib.rs:452-457` [V]). The parity test does not cover such a grant (`tests/fixtures/parity/evaluate_cases.json` [V]). Fixed: C++ applies the same rule.
- **F3.** `chio_kernel_verify_capability_with_context_json` is exported (`cpp lib.rs:843-852` [V]) but is absent from `cbindgen.toml`'s include list (22-46) and from the committed header, so a C++ caller cannot declare it. Fixed, with `header_lists_every_exported_symbol`.
- **F4.** The C ABI signs with an all-zero seed (`cpp lib.rs:519-521, 547-549`: `Keypair::from_seed_hex` with no zero check [V]); browser (`pure.rs:150-155`) and mobile (`lib.rs:497-501`) refuse it. Fixed.
- **F5.** Seeds cross every binding as hex text and no copy is wiped: browser `&str` and a stack `[u8; 32]` (`wasm.rs:126-130`, `pure.rs:450`), mobile a `Vec<u8>` and a stack array (`lib.rs:487-505`), C++ an owned `String` (`lib.rs:279-296, 799-803`) [V]. `mint_signing_seed_hex` returns the seed as an immutable JS string (`wasm.rs:238-254` [V]). Fixed (3.2 rule 7).
- **F6.** Seed hex accepts upper case and a `0x` prefix (`pure.rs:440, 474`; `mobile lib.rs:268` [V]); authority input is trimmed (`pure.rs:500-539` [V]). Several spellings of one value. Gone with bytes and `pk1.`.
- **F7.** Browser `verify_receipt_pure` reports `signature_valid` under the receipt's embedded key in the same result as a trusted check (`pure.rs:325-335` [V]); the same shape as w2c F3. Fixed (decision 15).
- **F8.** C argument reading runs outside `catch_unwind` (`cpp lib.rs:773-777` and every export [V]). `read_c_str` cannot panic today except on allocation failure; moved inside `run_ffi` so a later change cannot open a path.
- **F9.** Caller-pinned clocks (`now_secs`, `clock_override_unix_secs`) set the capability time window in every adapter (`pure.rs:89-123`; `mobile lib.rs:402-410`; `cpp lib.rs:412-417` [V]). Kept for the capability window; never used for the proof (decision 5). For the lead: whether a production entry point should accept a pinned clock at all.
- **F10.** The C++ crate lacks the panic, indexing and `as`-conversion lint block the other two adapters carry, and uses `as u64` at `lib.rs:379` [V]. Fixed.
- **F11.** Trust sets are per call; an empty list is accepted and every token is then untrusted (fail closed, but a misconfiguration that is silent until first use). Fixed: a non-empty set at construction.
- **F12.** `chio-kernel-browser/Cargo.toml:21-23` says the crate imports `verify_passport`; it exports none [V]. Doc corrected.

## Steward read (2026-12-12)

Accepted at size L. The map is updated to match. The author's case 2 holds: each adapter proves possession before `evaluate`. Author decisions are confirmed, with these changes:

1. **No new key container.** `role_keys.rs` / `PinnedRoleKeys` is not added to kernel-core. The adapters use w1b's `KeySet` behind `RoleKeyResolver`, which w2c already consumes. If w1b lacks a no_std fixed-set resolver, that is a change request to w1b through the steward, not a local type.
2. **One DPoP type (B3).** `subject_proof.rs` in kernel-core (no_std) is the only Rust type for `chio.dpop_proof.v1`. `chio-kernel/src/dpop.rs` is deleted and its callers use the kernel-core type. That move is w3a's, and it is added to w3a's scope. w3c adds the kernel-core module as a feature layer after w2c merges.
3. **No caller-pinned clock (F9).** Every exported adapter entry point reads the platform clock. The pinned-clock parameter is deleted from all three bindings, because a caller-chosen clock lets an expired token pass. Tests inject time only through a `cfg(test)` seam inside each crate. Test: `exported_api_has_no_clock_parameter` (a binding signature check).
4. **No secret returned to a garbage-collected host.** `mint_signing_seed_hex` and any other export that returns seed bytes to JS, Swift or Kotlin are deleted. Agent key generation belongs to the wave 7 SDK cards, on the platform keystore. Seeds passed in stay as bytes, wiped in place, as the card says.
5. **F4 (all-zero seed in the C ABI)** is refused, with the test `c_abi_refuses_an_all_zero_seed`.
6. **Order:** after w2c, w2-trust (chio-custody-hw, for mobile) and the body freeze (B1, `agent_key_id`). B2 follows the freeze outcome as written.
7. The cutover-wave-items entry "Subject possession in the adapters" is closed by this card.
