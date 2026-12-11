# WS1: Core cryptographic suite and `chio-core-types` redesign

Planned against arc `origin/main` (`2949907fc5`). Code facts are marked **[V]** (read at the cited path:line on that ref) or **[I]** (inferred). Web facts are marked **[W]** (page opened today, 2026-12-11, by me or a research sub-agent) or **[U]** (unverified, from memory; confirm before relying on it).

## 0. Suite decisions (the contract)

Suite name: **`chio-pq-1`**. There is exactly one suite. No artifact carries an algorithm member.

| Topic | Decision |
|---|---|
| Signature scheme | **ML-DSA-87** (FIPS 204, category 5) for every Chio signature. ML-DSA-65 and ML-DSA-44 have no role in keys Chio controls. |
| Signing mode | **Pure ML-DSA, hedged** (fresh 32-byte `rnd` per signature). No HashML-DSA. Deterministic signing exists only in the KAT test build. |
| FIPS 204 context string | **Always empty.** Domain separation is in the signed bytes (the signing wrapper), not in `ctx`. |
| Signed bytes | **Signing wrapper v2, 152 bytes**: `"chio.signing-wrapper.v2\0"` (24) ‖ SHA-512(schema_id) (64) ‖ SHA-512(canonical_body) (64). Exempt formats stay JWS signing input and DSSE PAE. |
| Hash-based hedge | **SLH-DSA-SHA2-256s** (FIPS 205) as a second, mandatory signature ("root seal") on three artifact classes only: key-directory roots, checkpoint-chain heads at a bounded cadence, release manifests. Everything else is ML-DSA-87 alone. |
| KEM | **ML-KEM-1024** (FIPS 203). |
| Sealing construction | **HPKE base mode** (RFC 9180 key schedule): KEM `0x0042` ML-KEM-1024, KDF `0x0003` HKDF-SHA512, AEAD `0x0003` ChaCha20-Poly1305, plus an exported 32-byte key commitment. |
| Symmetric and hash | Unchanged: SHA-256 for Merkle, content ids and key ids; SHA-512 only inside the signing wrapper; ChaCha20-Poly1305; HKDF-SHA-512 for new derivations. |
| Private key form | The **32-byte FIPS 204 seed ξ** (ML-DSA), the 64-byte `d‖z` seed (ML-KEM), the 3×32-byte seed triple (SLH-DSA). Expanded keys are never stored or transported. |
| Key identity | **`KeyId`** = SHA-256(`"chio.key-id.v1\0"` ‖ kind byte ‖ key bytes), rendered as 64 lowercase hex characters. Signed bodies carry key ids; full keys travel once, in a key directory or an unsigned side table. |
| Wire encoding | Keys and signatures: `<label>.<base64url-nopad>` in JSON (`pk1.`, `sig1.`, `rpk1.`, `rsig1.`, `kem1.`); `0x01`/`0x02`/`0x03` kind byte ‖ raw bytes in binary. Key ids: bare hex. |
| Algorithm agility | **None at run time.** `SigningAlgorithm` is deleted. The digit in each label and the kind byte are the suite identifier; a future suite adds a new label and a new type. |
| Implementations | std targets (server, CLI, mobile): **aws-lc-rs** (ML-DSA, ML-KEM in TLS). `no_std`/wasm32: **RustCrypto `ml-dsa`**. SLH-DSA: RustCrypto `slh-dsa`. HPKE: `hpke` crate over RustCrypto `ml-kem`. `fips204`/`fips203`/`fips205` are dev-only cross-check oracles. |
| Named exception (pending adversarial review) | **LMS, RFC 8554 / SP 800-208, `LMS_SHA256_M32_H5` with `LMOTS_SHA256_N32_W4`, on chain only, owned by WS6.** One key per escrow or bond authorises release in the contracts and is bound off chain by an ML-DSA-87-signed offer. Stateful. Not part of `chio-pq-1`; never used for a Chio-native artifact. See section 9. |
| Sizes | Public key 2,592 B; signature 4,627 B; root signature 29,792 B; root public key 64 B; KEM key and ciphertext 1,568 B each. |

**Settled by orchestrator ruling (2026-12-11):** (1) wrapper v2 stands at 152 bytes with SHA-512 digests; WS2 and WS5 plan against it, not the 88-byte v1 wrapper. (2) There is no algorithm enum of any kind. The SLH-DSA root seal is a separate type on separate root key types and is mandatory for key-directory enrolment and rotation and for sealed checkpoint heads (a revocation takes effect on its ML-DSA signature alone and is sealed in the next directory root); carrying it in a checkpoint's cosigner slot is a layout choice only and does not make it optional.

Three things here differ from the brief's provisional suite; they are listed again in section 8: the wrapper digests move to SHA-512, signed bodies carry key ids instead of keys, and BBS receipt material in `chio-core-types` has to go with the rest of the pairing cryptography.

## 1. Target design

### 1.1 Signature scheme: ML-DSA-87

Sizes [W, RFC 9881]: ML-DSA-65 is 1,952 / 3,309 bytes (key / signature); ML-DSA-87 is 2,592 / 4,627. Cost: ML-DSA-87 signs and verifies roughly 1.3 to 1.5 times slower than ML-DSA-65 [U].

Reasons for 87:

- It is the only scheme protecting every Chio claim and there is no classical co-signature behind it. The margin has to live in the parameter set.
- The lattice results published 2026-11-30 are asymptotic (quasi-polynomial quantum time for fixed-rank module lattices with large `n`), and their authors state they are "not practical for the parameter sets of ML-KEM and ML-DSA" [W]. NIST's 2026-12-03 statement names no parameter set [W], and no agency has advised moving up a level because of them [W, absence after search]. They still reduce confidence in the structure ML-DSA rests on; category 5 is the cheap response.
- CNSA 2.0 requires ML-DSA-87 and ML-KEM-1024 [U: NSA pages returned 403; a secondary source agrees]. Choosing 65 now would mean a second migration for any CNSA-bound deployment.
- There are no users, so the size cost is paid once, in design. The delta is about 1.3 KB of signature and 0.6 KB of key per use, which the key-id design below mostly removes for keys.

Rejected: ML-DSA-65 (smaller, but the only argument for it is bytes); ML-DSA-44 for high-volume receipts (category 2, and two parameter sets means two code paths and a downgrade surface).

ML-DSA-44 appears in one place Chio does not control: C2SP `tlog-cosignature` fixes ML-DSA-44 for witness cosignatures (signature type `0x06`) [W]. That is a third-party boundary for WS2/WS6. Recommendation: Chio-operated witnesses cosign in Chio's own format with ML-DSA-87; C2SP cosignatures are accepted as extra evidence and never counted toward a quorum that a Chio claim rests on.

**Hedged signing.** FIPS 204's default. It removes the fault and nonce-related failure modes of deterministic signing, and the kernel already accepts that "randomized signatures are independently valid over that same body" (`crates/kernel/chio-kernel/src/kernel/signing_task.rs:21-23` [V]). A failed entropy draw is a signing error; nothing falls back to deterministic. Receipt ids are content-derived from the body, not from the signature [V: `receipt/signing.rs:94-105`], so non-reproducible signatures break nothing.

**Pure, not pre-hash.** Every signed message is a fixed 152-byte wrapper or a short JWS/DSSE input, so pre-hashing buys nothing. HashML-DSA is forbidden by RFC 9881 and RFC 9964 [W] and absent from aws-lc-rs.

**Context string: always empty.** Rejected alternative: `ctx = schema_id`. Reasons:

- The vendored aws-lc-rs signs and verifies with no context parameter (`third_party/aws-lc-rs-chio/src/pqdsa.rs:155,161`, `pqdsa/key_pair.rs:244` [V]). RFC 9964 (JOSE/COSE) and RFC 9881 (X.509) mandate the empty context [W]. A non-empty `ctx` would exclude the FIPS-validated module, JOSE reuse of the same primitive, and most KMS/HSM interfaces.
- The wrapper already separates domains inside the message, where every implementation and every custody boundary sees it, and its layout is Kani-modelled. Two separation mechanisms are worse than one.

ML-DSA binds the public key into the message representative (`tr = H(pk)`), so no key digest is added to the wrapper.

### 1.2 Signing wrapper v2

Today's wrapper is 88 bytes: prefix ‖ SHA-256(schema_id) ‖ SHA-256(body) (`crypto/wrapper.rs:3-7,18-21` [V]); the spec notes that SHA-256 "caps the collision resistance of every signature at 128 bits" (`spec/PROTOCOL.md:375-377` [V]). Keep the structure, change the hash:

```text
wrapper_v2 = "chio.signing-wrapper.v2" || 0x00      (24 bytes, byte 23 = 0x00)
          || SHA-512(utf8(schema_id))                 (64 bytes)
          || SHA-512(canonical_body)                  (64 bytes)      total 152 bytes
```

- `SIGNING_WRAPPER_PREFIX = b"chio.signing-wrapper.v2\0"`, `SIGNING_WRAPPER_LEN = 152`.
- All rules of `spec/PROTOCOL.md` §4.5 carry over: schema id from verification context, registered ids only, JWS/DSSE disjointness by byte 23 and the `DSSEv1 ` prefix, remote signers accept only a 152-byte message with the prefix.
- Why SHA-512: a category-5 signature over a 128-bit-collision digest is a category-2 binding, and CNSA 2.0 requires SHA-384 or SHA-512 in the signature path. Every vector is being regenerated anyway, so this is the only free moment. Rejected: keeping v1 bytes (less churn, permanent 128-bit cap); dropping the pre-hash and signing bodies directly (breaks the fixed-size remote-signer contract).
- Not changed: Merkle trees, content hashes, receipt ids and key ids stay SHA-256. On-chain verifiers and OpenTimestamps fix that hash. State plainly in the spec: objects referenced by hash inside a signed body are bound at 128-bit collision strength (NIST category 2); the signature's own binding to its body is 256-bit.

### 1.3 Root seals: SLH-DSA-SHA2-256s

The hedge wins over simplicity in three places and nowhere else:

1. **Key-directory roots.** The statement that enrols or rotates ML-DSA keys (key-log checkpoints in `chio-keyring`, trust-root sets). If ML-DSA falls, a forged enrolment forges everything.
   - **Revocation is the exception (WS2 reconciliation ruling).** A revocation takes effect on its ML-DSA-87 signature alone, so revoking a key never waits on an offline SLH-DSA root. A forged revocation is denial of service; a forged enrolment is a total break.
   - Revocation is one-way: nothing unsealed can reinstate a key. Reinstating means a fresh sealed enrolment.
   - Unsealed revocations are folded into the next sealed directory root. Verifiers report each revocation as `sealed` or `pending seal`; both deny the key.
2. **Checkpoint-chain heads.** Receipts already reduce to SHA-256 Merkle checkpoints. One hash-based signature over a chain head makes the whole archive up to that head survive a complete lattice break. This is one 30 KB signature per period for the entire receipt volume.
3. **Release manifests** (WS6). Here `RootSeal.root_key` may be a **delegated** SLH-DSA key (orchestrator ruling): a dedicated release-seal key enrolled by a sealed key-directory root, scoped to release manifests only and revocable through the directory, so the directory root itself stays cold. A verifier accepts a release seal only when the sealing key is enrolled with that scope in a sealed directory root and is not revoked; a release-seal key is refused on any other artifact class. Key-directory roots and sealed checkpoint heads are sealed by their own pinned root keys, never by a delegated key. The manifest's shipped bytes are its canonical body, so the wrapper's body digest is the hash of the file as distributed.

A sealed artifact is an ordinary ML-DSA-87 signed artifact plus a detached `RootSeal`. Verifiers of those three classes require **both** signatures, so forgery needs a break of both schemes. The single exception is a key revocation pending its seal, as stated in point 1.

```rust
pub struct RootSealBody {            // schema id "chio.root-seal.v1"
    pub subject_schema: String,      // registered schema id of the sealed artifact
    pub subject_wrapper_sha512: String, // hex SHA-512 of the subject's 152-byte wrapper
    pub subject_signer: KeyId,       // ML-DSA key that signed the subject
    pub sealed_at: u64,
}
pub struct RootSeal { pub body: RootSealBody, pub root_key: KeyId, pub signature: RootSignature }
```

The SLH-DSA message is the v2 wrapper over `RootSealBody` under schema id `chio.root-seal.v1`, pure SLH-DSA, empty context, hedged (`opt_rand` fresh).

Parameter set: **SHA2-256s**. "s" because seals are rare and travel to verifiers (29,792 B against 49,856 B for "f"); SHA-2 because servers accelerate it and `sha2` is already a dependency; 256 to match category 5. Signing costs on the order of one second; verification about a millisecond [U]. Rejected: 192s (16 KB, sufficient in theory, but mixing levels needs its own justification); stateful LMS/XMSS (state management is an operational hazard for software keys); the SP 800-230 limited-use sets (still an initial public draft [W]).

Every seal is verified before release (section 1.6): faulted hash-based signatures leak key material, so an unverified seal must never leave the process.

### 1.4 KEM and sealing

**ML-KEM-1024.** Same reasoning as ML-DSA-87; sealing volume is tiny, so 1,568-byte keys and ciphertexts cost nothing.

**HPKE base mode, not a bespoke construction.** IANA has registered KEM `0x0042` (ML-KEM-1024), KDF `0x0003` (HKDF-SHA512), AEAD `0x0003` (ChaCha20Poly1305) [W, registry updated 2026-11-10]. `draft-ietf-hpke-pq` is at -05, a working-group document, not an RFC; RFC 9180bis is in the RFC Editor queue [W]. HPKE gives an analysed key schedule and interop with Go and JS for the SDKs. With HKDF-SHA512 the schedule is the RFC 9180 one, so draft churn is confined to the KEM wrapper. Rejected: bespoke HKDF+AEAD (about sixty lines, but unanalysed and no SDK interop); X-Wing or any hybrid KEM (classical component, ruled out).

`chio-seal` (new crate, std) exposes:

```rust
pub struct KemKeypair;      // from 64-byte seed; ZeroizeOnDrop
pub struct KemPublicKey;    // 1568 bytes; wire "kem1.<b64url>"; KeyId kind 0x03
pub struct SealContext<'a> { pub schema_id: &'a str, pub sender: &'a KeyId, pub recipient: &'a KeyId, pub binding: &'a [u8] }
pub struct Sealed { pub enc: Vec<u8> /*1568*/, pub commitment: [u8; 32], pub ciphertext: Vec<u8> }
pub fn seal(to: &KemPublicKey, ctx: &SealContext, aad: &[u8], plaintext: &[u8]) -> Result<Sealed>;
pub fn open(with: &KemKeypair, ctx: &SealContext, aad: &[u8], sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>>;
```

- `info` = `"chio.seal.v1\0"` ‖ u16be(len) ‖ schema_id ‖ sender KeyId (32) ‖ recipient KeyId (32) ‖ SHA-512(binding) (64).
- `commitment` = HPKE `Export("chio.seal.commit.v1", 32)`. `open` recomputes and compares it in constant time before AEAD open. This makes the envelope key-committing, which ChaCha20-Poly1305 alone is not.
- One message per encapsulation (HPKE sequence number 0). No streaming API.
- The sealed envelope is itself an ML-DSA-87 signed artifact by the sender; HPKE base mode does not authenticate the sender.
- A recipient's KEM key is bound to its signing identity by a signed `chio.kem-key-binding.v1` statement: `{ kem_key: KemPublicKey, owner: KeyId, not_after }`.
- Decapsulation keys are stored as the 64-byte seed, which RFC 9935 recommends and which gives the stronger binding property [W for the recommendation; U for the MAL-BIND result].

### 1.5 Types in `chio-core-types`

Names stay algorithm-neutral, so most of the roughly 1,500 files that mention `Keypair` [V: grep count over `crates sdks bindings`] compile with few edits.

```rust
// crypto/suite.rs
pub const SUITE: &str = "chio-pq-1";
pub const PUBLIC_KEY_LEN: usize = 2592;
pub const SIGNATURE_LEN: usize = 4627;
pub const SEED_LEN: usize = 32;

// crypto/key_id.rs
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId([u8; 32]);          // serde: 64 lowercase hex chars, no prefix
pub enum KeyKind { Signing = 0x01, Root = 0x02, Kem = 0x03 }
impl KeyId { pub fn of(kind: KeyKind, key_bytes: &[u8]) -> Self; pub fn to_hex(&self) -> String; pub fn from_hex(s: &str) -> Result<Self>; }

// crypto.rs
pub struct PublicKey { bytes: SharedBytes /* Arc<[u8; 2592]> */, id: KeyId }
impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self>;   // length check + FIPS 204 pkDecode
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN];
    pub fn id(&self) -> KeyId;
}   // serde: "pk1.<base64url-nopad>" (3,460 chars); Eq/Hash by id

pub struct Signature(Box<[u8; SIGNATURE_LEN]>);        // serde: "sig1.<base64url-nopad>" (6,175 chars)

pub struct Keypair { seed: Zeroizing<[u8; 32]>, public: PublicKey, expanded: /* backend key, zeroized on drop */ }
impl Keypair {
    pub fn generate() -> Result<Self>;                 // OS entropy
    pub fn generate_with(rng: &dyn crate::rng::Rng) -> Result<Self>;
    pub fn from_seed(seed: &[u8; 32]) -> Self;         // FIPS 204 ML-DSA.KeyGen_internal(ξ)
    pub fn from_seed_hex(s: &str) -> Result<Self>;
    pub fn public_key(&self) -> PublicKey;
    pub fn key_id(&self) -> KeyId;
    pub fn seed_bytes(&self) -> Zeroizing<[u8; 32]>;
    pub fn seed_hex(&self) -> Zeroizing<String>;
    pub fn sign_wrapped(&self, schema_id: &str, canonical: &CanonicalBytes<CanonicalJsonWitness>) -> Result<Signature>;
    pub fn sign_exempt(&self, format: ExemptFormat, bytes: &[u8]) -> Result<Signature>;
}

pub struct SigningOutcome { pub public_key: PublicKey, pub signature: Signature }

pub trait Signer: Send + Sync {
    fn public_key(&self) -> Result<PublicKey>;
    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome>;          // identity and signature captured atomically
    fn sign_for(&self, expected: &KeyId, message: SigningMessage<'_>) -> Result<SigningOutcome>; // default: sign, then compare id
}
impl Signer for Keypair { /* local custody */ }

pub trait KeyResolver { fn resolve(&self, id: &KeyId) -> Option<PublicKey>; }
pub struct KeySet(BTreeMap<KeyId, PublicKey>);   // built from an untrusted list; each key re-hashed, mismatches rejected
```

Decisions inside this:

- **`SigningAlgorithm` is deleted**, with `PublicKey::algorithm()`, `Signature::algorithm()`, `SigningOutcome.algorithm` and `Error::SignatureAlgorithmMismatch`. A value of type `PublicKey` is an ML-DSA-87 key. A future suite is a new type with a new label, introduced by a spec change, not a new enum arm that every verifier must remember to refuse. Rejected: keeping a one-variant enum "for agility" (it reintroduces the unsigned-hint and downgrade questions the three floor enums existed to patch).
- **`SigningBackend` becomes `Signer`**; `Ed25519Backend`, `HybridBackend`, `MlDsa65Backend`, `P256Backend`, `P384Backend` are deleted. `Keypair` implements `Signer` directly. The two existing identity-binding methods (`sign_bytes_with_identity`, `sign_bytes_for_identity`, `crypto.rs:873-906` [V]) collapse into `sign` and `sign_for`. `sign_wrapped`, `sign_wrapped_for_identity`, `verify_wrapped`, `verify_wrapped_bytes`, `verify_wrapper`, `verify_exempt` keep their shapes.
- **One signing entry point per artifact.** Each `X::sign(body, &Keypair)` / `X::sign_with_backend(body, &dyn SigningBackend)` pair in core-types collapses into `X::sign(body, &dyn Signer)`; `&Keypair` coerces at call sites (agreed with WS2).
- **`KeyId` replaces `chio-keyring`'s own.** `derive_key_id` there hashes canonical JSON of `{schema, algorithm, public_key}` (`crates/security/chio-keyring/src/event.rs:194-211` [V]). The core derivation is over raw bytes so SDKs and on-chain code can compute it without a JSON canonicalizer; the keyring type and function are deleted in favour of `chio_core_types::KeyId`.
- **Authority roles in the schema registry.** Each registered wrapper schema gains an `authority_role` (closed enum owned by WS2), and `registered_wrapper_schema_role(schema_id) -> Option<AuthorityRole>` lets a role-scoped `Signer` refuse schema ids outside its role before signing. A remote signer cannot see the schema id inside the wrapper (only its digest), so the role check compares `SHA-512(schema_id)` at wrapper bytes 24..88 against the digests of its allowed ids.
- **One verify path.** The `verify` / `verify_strict` split (`crypto.rs:422,461` [V]) and `is_weak_ed25519` exist for Ed25519 malleability. ML-DSA verification per FIPS 204 is already strict (fixed-length signature, hint and norm checks). Signing after-check: `sign` verifies its own output before returning, using the portable implementation (section 1.6).
- **Remote, HSM and KMS custody.** A remote `Signer` receives the 152-byte wrapper (or a named exempt format where its policy allows) and must perform pure ML-DSA-87 with empty context and return 4,627 bytes. The client verifies the returned signature under the pinned key before use, as `sign_wrapped_for_embedded_key` does today (`signer_binding.rs:30-51` [V]). Import and export between custody systems use the 32-byte seed, or PKCS#8 with the seed-only choice of RFC 9881 [W].
- **Key ids in signed bodies.** Fields such as `kernel_key`, `issuer`, `subject`, `delegator`, `delegatee` (`receipt/body.rs:100`, `capability/token.rs:123-125`, `capability/attenuation.rs:68-70` [V]) change type from `PublicKey` to `KeyId`. Pinning compares key ids. A verifier obtains the full key from pinned configuration, a key directory, or an unsigned `keys: [PublicKey]` side table on the transport envelope (WS2's accepted plan adds a per-session cache for agent keys); `KeySet` re-hashes every entry, so the table cannot substitute a key. Rejected: inline keys (3.5 KB per field; a depth-3 capability would carry 28 KB of keys).
  - The 64-hex rendering matches today's Ed25519 key text length, so SQL constraints such as `length(kernel_key) = 64` (`chio-store-sqlite/src/caller_execution_ledger.sql:13` [V]) stay valid.
- **Text encoding: base64url without padding** for keys and signatures (hex would be 9,254 characters per signature against 6,170). Decoders check the label, then the exact encoded length, then decode; canonical base64url only (no padding, no non-zero trailing bits). Hex stays for key ids, digests and seeds.
- **Zeroization.** The seed lives in `Zeroizing`; the expanded key is dropped zeroized by the backend (aws-lc owns its memory; RustCrypto with the `zeroize` feature). `Keypair` is `Clone` through shared ownership of the expanded key. `seed_bytes()` and `seed_hex()` return `Zeroizing` values.
- **Verification memo.** `crypto/ed25519_verification.rs` caches up to 64 successful checks per thread keyed by a SHA-512 commitment [V: lines 1-8]. Keep the mechanism, renamed `crypto/verify_memo.rs`, keyed by `(KeyId, SHA-512(message), SHA-512(signature))`. Delegation chains re-verify the same links on every call and each check now costs about 0.1 ms.

### 1.6 Implementations

| Candidate | Status today | Verdict |
|---|---|---|
| **aws-lc-rs** 1.19.0 (2026-10-28); repo vendors patched 1.18.1 [V: `third_party/aws-lc-rs-chio/Cargo.toml:16`] | ML-DSA-44/65/87 in the stable `signature` API with `from_seed` [V: `pqdsa/key_pair.rs:175`]; ML-KEM in `kem`; AWS-LC-FIPS 4.x certificates #5595/#5596 list ML-KEM and ML-DSA as approved [W]. std only, no `wasm32-unknown-unknown`, no SLH-DSA, empty context only. No PQ-specific advisories [W]. | **Primary on std targets.** |
| **RustCrypto `ml-dsa`** 0.1.3 (2026-12-09), `ml-kem` 0.3.7, `slh-dsa` 0.2.0 | `no_std`, seed-first keys, randomized and deterministic signing, external-μ; very active; "never independently audited"; three verification or timing advisories, all fixed before 0.1.0; timing hardening through December for embedded targets [W]. MSRV 1.87, workspace is 1.95 [V: `Cargo.toml:275`]. | **Primary on `no_std`/wasm32; SLH-DSA everywhere; ML-KEM under HPKE.** |
| `fips204`/`fips203`/`fips205` 0.5.0 (2026-10-23) | `no_std`, no heap, dudect-checked, no audit statement, one maintainer with a 20-month release gap [W]. In the tree today at 0.4.6 [V: `Cargo.toml:416`]. | **Dev-dependency oracle only.** |
| libcrux `ml-dsa`/`ml-kem` 0.0.13 | Verified ML-KEM code paths, but explicitly pre-release, and three verification-soundness advisories against `libcrux-ml-dsa` in 2026 [W]. | Rejected for now. |
| `oqs`, `pqcrypto-*` | Last releases mid-2025 [W]. | Rejected. |

Backend selection in `chio-core-types`:

- The portable backend (`ml-dsa`, `default-features = false`) is always compiled.
- Feature `aws-lc` (implies `std`) routes key generation, signing and verification to aws-lc-rs. Product crates and `chio-kernel-mobile` enable it; `chio-kernel-core`, `chio-kernel-browser` and other `default-features = false` consumers (`chio-kernel-core/Cargo.toml:27`, `chio-kernel-browser/Cargo.toml:40` [V]) do not.
- Feature `fips-module` forwards to aws-lc-rs `fips`. It makes a module-validation claim only together with the operational requirements of the certificate.
- Feature `kat` exposes deterministic signing and replaces `pq-kat`; `scripts/check-signing-exemptions.py` already fails when the KAT signer is reachable from a production build [V: script docstring].

Cross-check rule:

1. **Differential CI job** (`chio-pq-crosscheck`, new test crate): for the same seeds and messages, aws-lc-rs, `ml-dsa` and `fips204` must produce identical public keys from seed, identical deterministic signatures, and accept each other's hedged signatures; each must reject the others' negative vectors. Same for ML-KEM (shared secrets from seed and fixed `m`) and SLH-DSA (`slh-dsa` against `fips205`).
2. **Sign-then-verify across implementations at run time**: when `aws-lc` is on, `Keypair::sign` verifies the aws-lc signature with the portable verifier before returning. Root seals are verified with the `slh-dsa` verifier at run time before release (verification recomputes from the public key, so it catches a faulted signature), and against `fips205` in CI.
3. A release is blocked when any two implementations disagree on any ACVP vector.

### 1.7 Size and performance budget

Text sizes are JSON characters; signature label included.

| Artifact | Today (Ed25519) | `chio-pq-1` | With ML-DSA-65 (rejected) |
|---|---|---|---|
| Receipt: signature + signer reference | 128 + 64 | 6,175 + 64 (**+6.0 KB**) | 4,417 + 64 |
| Receipt in binary storage | 64 + 32 B | 4,628 + 32 B | 3,310 + 32 B |
| Capability token, chain depth n (signed part) | 192·(1+n) approx. | 6,175·(1+n) + 64·(2+2n): **6.3 KB (n=0), 12.6 KB (n=1), 25.0 KB (n=3)** | 4.5 / 9.1 / 17.9 KB |
| Key side table for the same token | none | up to (n+2) × 3,460: 6.9 KB (n=0), 17.3 KB (n=3) | 2,608 each |
| Checkpoint | 192 | 6.2 KB; **46 KB when sealed** (seal 39.7 KB text, 29.8 KB binary) | 4.5 KB + seal |
| Sealed message overhead | n/a | 1,568 (enc) + 32 + 16 B | 1,088 + 48 B |

Cost, order of magnitude [U unless marked]:

| Operation | Server (AVX2/NEON, aws-lc) | wasm32 (portable Rust) | Mobile ARM64 |
|---|---|---|---|
| ML-DSA-87 sign | 0.2–0.4 ms mean, long tail from rejection sampling | 1–2 ms | 0.3–0.8 ms |
| ML-DSA-87 verify | about 0.1 ms | about 0.5 ms | 0.1–0.3 ms |
| SLH-DSA-SHA2-256s sign / verify | 0.5–1.5 s / about 1 ms | not signed there / 3–5 ms | not signed there |
| ML-KEM-1024 encap or decap | under 0.1 ms | n/a | n/a |

The server sign row excludes the sign-then-verify step; a production signature costs the sign row plus a portable-backend verification. For reference, pure JavaScript on an M5 measures ML-DSA-87 at 0.66 ms per signature and 0.27 ms per verification [W, noble-post-quantum README].

What the numbers force:

- **Key ids, not inline keys** (section 1.5).
- **Per-receipt signing stays.** Receipts are signed one at a time by a single signing task with an inline fallback (`signing_task.rs:1-20` [V]; `receipt/body.rs:307-316` [V]). Each signature is followed by the run-time cross-implementation check of section 1.6: sign on aws-lc (0.2 to 0.4 ms) plus verify on the portable backend (0.2 to 0.4 ms, taking portable Rust as 2 to 4 times the native 0.1 ms), so 0.4 to 0.8 ms per receipt, or roughly 1,250 to 2,500 receipts per second per core [U: derived from unverified figures; no build has measured this, and it must be measured before the numbers are quoted anywhere]. That still does not force batching, and a batch-signed receipt would not be verifiable when it is returned. WS2 must re-derive the queue's memory comment ("well under 1 KiB amortised", `signing_task.rs:63-65` [V]) and its byte budget for 4.6 KB replies.
- **Capability tokens no longer fit HTTP header limits** (8 to 16 KB typical) beyond depth 0. WS2/WS5 must carry them in bodies or by reference [I: I did not find how tokens are carried over HTTP].
- **Signatures in SQLite move to BLOB columns** where they are stored outside `raw_json`; `length(signature) <= 16384` style checks (`enterprise_migration_state.rs:40` [V]) need new bounds (WS2).
- **Root seals are rate-limited by cost**: at most one per checkpoint-chain head per period (recommended default: one per hour and at shutdown), never per receipt.
- Open option, not in this migration: once a receipt is covered by a sealed checkpoint, cold storage could drop its ML-DSA signature and keep the inclusion proof. Recommendation: do not build it now.

## 2. Deletions

In `crates/core/chio-core-types`:

- `Cargo.toml`: `ed25519-dalek` (:28), the optional `aws-lc-rs` as wired today (:44) and `fips204` as a runtime dependency (:45); features `fips` (:91), `pq` (:92), `pq-kat`; `ed25519-dalek/std` from `std`. [V]
- `src/pq.rs` whole file; `pub mod pq` and the `HybridBackend`/`MlDsa65Backend`/`P256Backend`/`P384Backend` re-exports (`lib.rs:60-61,97-100`). [V]
- `src/crypto.rs`: `HYBRID_*` and `ML_DSA_65_*` constants (:73-82); `SigningAlgorithm` (:98-133); all four `PublicKeyMaterial` and `SignatureMaterial` variants; `from_p256_sec1`, `from_p384_sec1`, `from_hybrid_parts`; `is_weak_ed25519` (:410); `verify_strict` (:461); `with_hex_bytes` and its P-256 Kani obligations (:530-549); `ed25519_bytes` (:553); `Signature::to_bytes` with its all-zero placeholder (:760-765); `Ed25519Backend` (:1055-1089); `fips_backends` (:1095-1232); `verify_ecdsa_*` and the `false`-returning stubs (:1242-1275); hybrid `alg_set` helpers (:1277-1316). [V]
- `src/crypto/wire.rs` whole file (prefix and hybrid parsing); `src/crypto/ed25519_verification.rs` (replaced by `verify_memo.rs`). [V]
- `src/capability/crypto_floor.rs` and `src/receipt/crypto_floor.rs` whole files (`CapabilityCryptoFloor`, `ReceiptCryptoFloor`, both `*FloorVerifyError` types), and every `*_with_floor` verifier that takes them. [V]
- `Error::SignatureAlgorithmMismatch` (`error.rs:88`). [V]
- `BbsReceiptSignature`, the `bbs_signature` member of `ChioReceiptSigningBody` and the BBS constants (`receipt/signing.rs:16-105`), plus `bbs_projection_version` on the receipt body: BLS12-381 pairing material inside the signed receipt. [V] WS4 owns what replaces selective disclosure; the existing salted-commitment receipt forms are the obvious base.

Elsewhere (owners in brackets; listed so nothing is missed):

- `crates/guards/chio-policy/src/crypto_floor.rs` (`CryptoFloor`) and the `crypto_floor` policy field [WS1 deletes the type; WS2 the wiring]. Files naming a floor: 50 in `chio-kernel`, 8 in `chio-store-sqlite`, 8 in `chio-conformance`, 7 in `chio-kernel-core`, 7 in `chio-credit`, 6 in `chio-control-plane`, plus spec and SDK files. [V: grep counts]
- `KernelCryptoFloor` (`chio-kernel/src/receipt_support/signing.rs:21-`), both `kernel_signing_backend` functions (:429, :462), `sign_receipt_body_hybrid_canonical` (:246), `with_hybrid_signing_backend`. [V] [WS2]
- Feature `pq` in `chio-core` (:44), `chio-kernel` (:38), `chio-control-plane` (:21), `chio-store-sqlite` (:17), `chio-bundle-verify` (:33), `chio-attest-verify` (:46), `chio-custody-hw` (:33), `chio-federation` (:16), `chio-guard-registry` (:26); feature `fips` in `chio-tee` (:16). [V]
- Workspace `Cargo.toml`: `ed25519-dalek` (:415), `fips204` at 0.4.6 with `ml-dsa-65` (:416, becomes a dev-dependency at 0.5.0 with `ml-dsa-87`), `frost-ed25519` and `frost-core` (:417-418) [WS3]. [V]
- `deny.toml`: the `ed25519` and `ed25519-dalek` duplicate-version skips (:305-309). [V]
- `chio-signing-remote`: the Ed25519-only guards (`lib.rs:76,172,213`) and the Vault Transit Ed25519 backend (:263-) [V] [WS2].
- The no-op `delegation` feature in `chio-core-types` is a compatibility shim by its own comment (`Cargo.toml` features [V]); delete it in the same pass.
- Spec: `spec/PROTOCOL.md` §4.4 key encodings and the Ed25519/P-256/P-384/hybrid bullets of §4.5 (:372-380), `spec/SECURITY.md` §2.13, the `pq_signature_downgrade` threat row. [V for PROTOCOL lines] [WS5]

## 3. Change list

Sizes: S under a day, M a few days, L a week or more.

| # | Item | Files (anchors) | Size | Depends on |
|---|---|---|---|---|
| 0 | **Preparation on main, ahead of the cutover branch (WS7 ruling).** Delete the three crypto-floor enums and `KernelCryptoFloor` with their `*_with_floor` verifiers and plumbing, the hybrid path (`HybridBackend`, `MlDsa65Backend`, hybrid wire parsing, `with_hybrid_signing_backend`, `sign_receipt_body_hybrid_canonical`), the P-256/P-384 backends, and the `pq`, `pq-kat` and `fips` features in every manifest listed in section 2. Main stays Ed25519-only and green after this step. | section 2 anchors | M | WS2 for kernel readers; WS7 sequencing |
| 1 | **Dependencies and features.** Add `ml-dsa` (no default features, `zeroize`), `slh-dsa`, `hpke`, `ml-kem` to the workspace; `aws-lc-rs` in core-types behind `aws-lc`; move `fips204` to 0.5.0 dev-only and add `fips203`, `fips205` dev-only; add `base64ct` or equivalent constant-time base64url. Remove `ed25519-dalek` from core-types. | `Cargo.toml:415-418`; `crates/core/chio-core-types/Cargo.toml:28,44-45,69-96` | S | none |
| 2 | **Suite module.** `crypto/suite.rs` (constants), `crypto/key_id.rs`, `crypto/backend/{portable,aws_lc}.rs` with `keygen_from_seed`, `sign_hedged(rnd)`, `sign_deterministic` (`kat` only), `verify`. Confirm by test that aws-lc signing is hedged (two signatures over one message differ) [I today]. | new files under `crates/core/chio-core-types/src/crypto/` | M | 1 |
| 3 | **Wrapper v2.** New prefix, 152 bytes, SHA-512; update `from_bytes`, `assemble_wrapper`, the Kani model constructors, and the capture map key type. | `crypto/wrapper.rs:18-24,39-42,50-60,80-89`; `crypto/wrapper_capture.rs:30` | S | none |
| 4 | **Core types.** Rewrite `Keypair`, `PublicKey`, `Signature`, `SigningOutcome`; `SigningBackend` → `Signer`; one verify path; delete everything in section 2 for `crypto.rs`; replace `wire.rs` with `crypto/text.rs` (label, length, canonical base64url). `sign_exempt` returns `Result`. | `crypto.rs:73-1316`; `crypto/wire.rs`; `crypto/encoding.rs`; `error.rs:19-25,88`; `lib.rs:91-100` | L | 2, 3 |
| 5 | **Verification memo.** Rename and re-key the cache. | `crypto/ed25519_verification.rs` → `crypto/verify_memo.rs` | S | 4 |
| 6 | **Key ids in bodies (non-mechanical; scheduled by WS7 as design work, not as part of a compile-through wave).** Change signer and party fields to `KeyId` in receipt, checkpoint, capability, delegation link; add `KeySet`/`KeyResolver`; `ensure_pinned_signer` compares ids; `signer_binding.rs` checks `backend.public_key().id()`. | `receipt/body.rs:100,140,208,291-323,490-503`; `receipt/checkpoint.rs:174,249`; `capability/token.rs:123-125,166-167`; `capability/attenuation.rs:68-70`; `signer_binding.rs:9-66`; `crypto.rs:1017-1023` | L | 4; coordinate with WS2 |
| 7 | **Delete floors and BBS in core-types.** Remove both floor modules, the `*_with_floor` verifiers, BBS receipt material. The floor part lands in preparation on main (item 0). | `capability/crypto_floor.rs`; `receipt/crypto_floor.rs`; `capability/token.rs:890-960`; `receipt/body.rs:527-560`; `receipt/signing.rs:16-105,165-192` | M | 4; WS4 for BBS replacement |
| 8 | **Root seals.** `crypto/root.rs`: `RootKeypair`, `RootPublicKey`, `RootSignature`, `RootSeal`, `verify_sealed`; register `chio.root-seal.v1` and `chio.kem-key-binding.v1`. | new file; `signed_artifact.rs` registry | M | 3, 4 |
| 8a | **Authority role column** in the signed-artifact registry and the role lookup. | `signed_artifact.rs`; `signed_artifact/schema_specs/*.rs` | S | WS2 supplies the role enum and the assignment |
| 9 | **`chio-seal` crate.** HPKE sealing per 1.4. | new `crates/security/chio-seal` | M | 1, 4 |
| 10 | **Delete `chio_policy::CryptoFloor`** and the policy field. Lands in preparation on main (item 0). | `crates/guards/chio-policy/src/crypto_floor.rs` and its re-export | S | WS2 removes kernel readers first or in the same change |
| 11 | **Workspace compile-through: replaced by WS7's depth-ordered waves 2 to 6.** WS1 does not schedule this; the list here is the mechanical content those waves carry. `Ed25519Backend::new(kp)` → `kp` (224 files), `&dyn SigningBackend` → `&dyn Signer` (197 files), `.to_hex()` on keys → `.id().to_hex()` or serde, 32/64-byte array assumptions (57 files reference `ed25519_bytes`, `is_weak_ed25519` or `verify_strict`), drop `pq`/`fips` features in the ten manifests of section 2. [V: grep counts] | workspace-wide | L | 4, 6, 7; shared with WS2–WS6 by crate ownership |
| 12 | **Gate inputs for WS7.** Supply the allow-list content: the banned crate names, the boundary-file allowlist for the grep gate, the `kat` feature name for `check-signing-exemptions.py`, and the changed Kani harness names. WS7 owns and edits `deny.toml` and the gate scripts. | none edited by WS1 | S | WS7 |
| 13 | **Vectors and spec text for §4.4/§4.5.** Regenerate signing-wrapper vectors with the v2 layout and ML-DSA-87; hand WS5 the normative text. | `scripts/gen-signing-wrapper-vectors.py`; `tests/bindings/vectors/`; `spec/PROTOCOL.md:293-400` | M | 3, 4; WS5 |

Sequencing is WS7's: item 0 lands on main first; items 1 to 5, 8, 8a and 9 are the core of the cutover branch; item 6 is non-mechanical design work; the workspace-wide follow-through runs as WS7's waves 2 to 6. Items 1 to 3 have no dependency on other workstreams.

## 4. Verification

- **Known-answer tests.** NIST ACVP JSON from `usnistgov/ACVP-Server` (`gen-val/json-files`): `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204` (deterministic and hedged with supplied `rnd`), `ML-DSA-sigVer-FIPS204`, `ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203`, `SLH-DSA-keyGen/sigGen/sigVer-FIPS205`, filtered to ML-DSA-87, ML-KEM-1024 and SLH-DSA-SHA2-256s, external interface, pure, empty context. Vendor the files with SHA-256 pins. Extend `crates/core/chio-core/tests/pq_kats.rs` rather than adding a second harness. Add the Wycheproof ML-DSA and ML-KEM files if they cover these parameter sets [U].
- **HPKE.** The `draft-ietf-hpke-pq` test vector for ML-KEM-1024, and round trips against Go `crypto/hpke` in the SDK conformance job (WS5).
- **Cross-implementation.** The differential job of section 1.6, run on x86-64, aarch64 and `wasm32-unknown-unknown` (portable backend under a wasm test runner).
- **Property tests** (`proptest`, already a dev-dependency): text round trip for every type; any single-bit flip in key, signature or wrapper rejects; non-canonical base64url, wrong label, wrong length, padding and trailing bits reject; `KeySet` rejects a key whose hash is not its id; `sign_for` with a different id fails without emitting a signature.
- **Negative tests.** A signature over wrapper v1 bytes rejects; a signature under one schema id rejects under another; an Ed25519-shaped 64-hex string does not parse as a `PublicKey`; a sealed artifact with a valid ML-DSA signature and no seal rejects; a release-seal key on a directory root or checkpoint head rejects; a release seal under a key that is not enrolled, is out of scope or is revoked rejects; an unsealed revocation denies the key and reports `pending seal`; an unsealed statement that would reinstate a revoked key rejects; `open` with a wrong sender, recipient or binding fails before AEAD open.
- **Fuzz targets.** `PublicKey`/`Signature`/`RootSignature`/`Sealed` decoders; `verify` with arbitrary bytes on both backends, asserting identical verdicts.
- **Formal.** Update the Kani wrapper model (`SigningWrapper::from_digests`, `SigningMessage::of_wrapper`, used at `chio-kernel-core/src/receipts.rs:174-176` [V]) to 64-byte digests; delete the P-256 `with_hex_bytes` obligations; re-prove wrapper disjointness from JWS (byte 23) and DSSE. `chio-attest-verify/src/quote.rs:164` hashes the kernel key's hex into report data [V]; it should bind the `KeyId` instead (WS6).
- **Side channels.** dudect-style timing runs on portable signing and decapsulation are informational only and never a gate (WS7 ruling): ML-DSA signing time varies by design through rejection sampling, so a timing-variance check on it would fail for a reason that is not a leak. The aws-lc path relies on the module's validation.
- **Gates that keep classical out.** WS7 owns `deny.toml`, the grep gate and every regression gate. WS1 supplies only the content below as input to WS7.
  - `deny.toml` `[[bans.deny]]`: `ed25519-dalek`, `ed25519`, `curve25519-dalek`, `x25519-dalek`, `p256`, `p384`, `k256`, `ecdsa`, `rsa`, `frost-ed25519`, `frost-core`, `bls12_381`, `ring`, each with a `wrappers` allowlist naming the third-party-boundary crates WS4/WS6 justify.
  - A structural gate (extend `scripts/structural-gates.sh`) that fails on `Ed25519|ed25519|P256|P384|Hybrid|CryptoFloor|crypto_floor|allow_classical|pq_required|SigningAlgorithm` outside an allowlist of boundary files.
  - A manifest gate that fails if any crate declares a feature named `pq` or `fips`.

## 5. Risks and open questions

Decisions already made are above; these are the genuine unknowns.

| Risk or question | Recommended answer |
|---|---|
| The portable implementation (`ml-dsa`) is unaudited and guards every wasm and browser verification. | Accept, with the differential job and ACVP gating; no signing keys of long-lived authorities live on wasm. Commission an audit of the pinned version before any external launch. |
| A lattice break defeats ML-DSA-87 and ML-KEM-1024 together. | Root seals cover directory and archive integrity. Nothing covers confidentiality of sealed payloads; WS3 should keep sealed secrets short-lived (re-share after ceremonies) and say so. |
| `draft-ietf-hpke-pq` changes before publication. | Pin the crate version and the draft number in the `info` label (`chio.seal.v1`); a change is a new label. No deployed ciphertexts exist. |
| aws-lc-rs on iOS/Android inside the uniffi build [I: not built here]. | If it does not build cleanly, mobile uses the portable backend; the API is identical. |
| aws-lc-rs hedging and seed retention behaviour is read from docs, not tested [I]. | Item 2 asserts both by test. If signing is deterministic, supply `rnd` through the lower-level call or use the portable signer. |
| KMS/HSM support for pure ML-DSA-87 with empty context over a 152-byte message (AWS KMS, PKCS#11 3.2, Vault Transit) [U]. | WS2 confirms per provider. The design needs nothing else from a provider: no context, no pre-hash, no external-μ. |
| Rejection sampling gives signing a latency tail. | WS2 sizes queue timeouts on p99, not mean; measure in the first benchmark run after item 4. |
| RustCrypto `ml-dsa` randomized-signing API takes an RNG whose `rand_core` major may differ from the workspace's 0.6 [U]. | Draw 32 bytes through `crate::rng::Rng` and call the `rnd`-taking internal entry point; isolate in `backend/portable.rs`. |
| Seal cadence for checkpoint heads. | Default one per hour and at clean shutdown; WS2 owns the knob. |
| SHA-256 remains for Merkle and content ids. | Keep; document the category-2 collision bound. Revisit only together with the on-chain verifiers. |

## 6. Interfaces to other workstreams

**Provided to all:** the types and traits of section 1.5; sizes and labels of section 0; wrapper v2; `KeyId` derivation; `RootSeal`; `chio-seal`.

| WS | I provide | I need |
|---|---|---|
| WS2 kernel, receipts, custody | `Signer` trait and `Keypair` as local signer; `KeyId` fields in receipt, checkpoint and capability bodies; `RootSeal` and `verify_sealed`; remote-signer contract (152-byte input, 4,627-byte output). | Removal of `KernelCryptoFloor`, hybrid boot path and floor plumbing; a key directory that resolves `KeyId` to `PublicKey`; seal cadence; storage bounds for 4.6 KB signatures; token transport that tolerates 6 KB and up. |
| WS3 federation | `chio-seal` for share distribution; `chio.kem-key-binding.v1`; `RootSeal` for roster and epoch roots. | The threshold design must be built from individual ML-DSA-87 signatures (no threshold PQ scheme exists); tell me if it needs an aggregate or multi-signature container type in core. |
| WS4 transport, JWT, DIDs | `ExemptFormat::JwsSigningInput` signed with the same primitive, which is exactly RFC 9964 `ML-DSA-87` with key type `AKP` and the seed as `priv` [W]. | The replacement for BBS selective disclosure; a DID method keyed on `KeyId` or carrying `pk1.` keys. |
| WS5 SDKs, schemas, spec | Normative text for §4.4/§4.5; regenerated vectors; ACVP subset list. TS: Node 24.6+ `node:crypto` or `@noble/post-quantum`; Go: `crypto/mldsa` from Go 1.27; Python: `cryptography` 47+ [W for versions]. | SDKs move from wrapper v1 to v2 (WS5 verified that the TS, Python and Go SDKs on arc already sign the 88-byte wrapper; the inventory's contrary note describes the stale mirror) and add the `keys` side table; schema changes from `PublicKey` to `KeyId` fields. SLH-DSA verification availability per language for sealed checkpoints. |
| WS6 third-party boundary | `KeyId` (32 bytes) as the value to anchor on chain and bind in attestation report data; SLH-DSA release-manifest seal. | Confirmation that no boundary crate needs a classical type re-exported from core-types; the `deny.toml` wrapper allowlist entries. |
| WS7 verification and rollout | Gate definitions of section 4; the differential job; item ordering of section 3. | CI capacity for three targets; the vector-pinning convention; WS7's wave plan, which supersedes item 11. |

## 7. What I read

Code [V]: `chio-core-types` `Cargo.toml`, `src/crypto.rs` (lines 1-1420), `pq.rs`, `crypto/wrapper.rs`, `crypto/wire.rs`, `crypto/encoding.rs`, heads of `crypto/ed25519_verification.rs` and `crypto/wrapper_capture.rs`, `rng.rs`, both `crypto_floor.rs` files, `signer_binding.rs`, `receipt/signing.rs:1-200`, grep-level reads of `receipt/body.rs`, `receipt/checkpoint.rs`, `capability/token.rs`, `capability/attenuation.rs`, `signed_artifact.rs:1-140`, `lib.rs`; `chio-kernel` `kernel/signing_task.rs:1-80`, `receipt_support/signing.rs:1-40,100-125,420-475`, `checkpoint.rs:1-60`; `spec/PROTOCOL.md:290-402`; workspace `Cargo.toml` dependency lines; `deny.toml` (grep); vendored aws-lc-rs `pqdsa.rs`, `pqdsa/key_pair.rs`, `kem.rs` (grep). Not read: `tenant_index`, the bodies of token and receipt verification, `chio-keyring`, the SDKs.

## 8. Divergences from the brief's provisional suite

1. The signing wrapper's two digests become SHA-512 (the brief says SHA-256 "unless WS1 says otherwise"). Merkle and content hashing stay SHA-256.
2. Signed bodies carry `KeyId`, not public keys. This changes receipt, checkpoint and capability schemas owned by WS2 and WS5.
3. BBS receipt material lives in `chio-core-types` and must be deleted there; its replacement belongs to WS4.
4. The SLH-DSA hedge is recommended, as a second mandatory signature on three artifact classes, not as an alternative signer.

## 9. Conflicts and named exceptions

**LMS on chain (WS6), pending adversarial review.** Recorded as a named exception, not as a suite member.

- Scope: release authorisation inside `ChioEscrow` and `ChioBondVault` only. The reason is that no chain Chio targets can verify ML-DSA-87 at acceptable cost or assurance and no precompile exists (WS6 plan, section on Ethereum and Solidity ML-DSA).
- It does not enter `chio-core-types`: no `Signer` implementation, no wire label, no `KeyKind`, no registered wrapper schema signed by an LMS key. The LMS public key appears only as data inside the ML-DSA-87-signed `chio.web3.escrow-release-key.v1` offer and in contract storage. A Chio claim about a release rests on that ML-DSA signature plus the on-chain event.
- Stateful: custody must persist `(escrow id, leaf index q, message digest)` durably before a signature leaves the signer, and return the stored signature for a repeated digest. The contract's used-leaf bitmap stops a reused leaf from being accepted on chain; it does not stop the key leak if two different messages are ever signed at one leaf, so the off-chain rule is the real control. WS2 owns that store.
- The implementation lives in WS6's `chio-lms` crate and `ChioLms.sol`, verified against RFC 8554 Appendix F vectors and by Rust-signs/contract-verifies differential tests. Software LMS is outside SP 800-208's hardware-module condition, so no FIPS claim attaches to it.

**Should it be SLH-DSA or a different hash? No.** With the contract enforcing one-time leaf use, SLH-DSA's statelessness buys nothing on chain and costs about three times the calldata (7,856 B against 2,348 B) and several times the hash calls. SHA-256 with n = 32 is the right LMS hash here: it is the EVM's cheap precompile, and LM-OTS security rests on second-preimage resistance (256-bit classical, 128-bit under Grover), not on collisions. Two requests to WS6, neither a blocker: derive the 16-byte LMS identifier `I` from the same HKDF output as the seed so it is unique per escrow, and commit the operator's ML-DSA key on chain as WS1's `KeyId` (SHA-256 of `"chio.key-id.v1\0"` ‖ `0x01` ‖ raw key) so one derivation serves chain, attestation and artifacts.

**Residual note.** The LMS message is a Keccak-256 digest of ABI-encoded fields, not the signing wrapper (accepted by ruling; the wrapper rule covers Chio-native signatures only), so on-chain release authorisation depends on Keccak-256 as well as SHA-256. That is inherent to the EVM and acceptable; it is stated so the claim is accurate.

