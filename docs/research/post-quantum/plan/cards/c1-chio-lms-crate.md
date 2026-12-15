# C1: the `chio-lms` crate (LM-OTS single key, one-time state store, known answers)

Paths marked [V] were checked on arc `origin/main` at `2949907fc5`. Nothing was built.

## 1. Goal

A new crate, `chio-lms`, implements LM-OTS `LMOTS_SHA256_N32_W4` (RFC 8554 section 4) as a single one-time key: key derivation, signing and verification. A key signs at most one message, and the record of that message is durable before the signature leaves the crate. The verifier is proven against RFC 8554's own test data and against a second implementation, never only against this crate's signer. The crate is on the cutover frontier.

## 2. Branch

`pq/c1`, started from `project/pq-contracts` (which forks from `project/pq-cutover` after wave 1).

**First task, before any code.** Fetch RFC 8554 from `https://www.rfc-editor.org/rfc/rfc8554.txt` and check Appendix F, Test Case 2, byte for byte against section 3.5 of this card and against `vectors/rfc8554_test_case_2_sig0.json` as it is transcribed. Check section 4 and Appendix A against 3.1 at the same time. This card's author read Appendix F through a summary. If the RFC differs from 3.1 or 3.5 in any way, stop and report; do not adjust the code to make a test pass.

Needs from wave 1: nothing by type. The crate does not depend on `chio-core-types`, so it compiles whatever state the rest of the workspace is in. It needs the frontier file and script from card w0 (`ci-gates/pq-cutover-frontier.toml`, `scripts/check-pq-cutover-frontier.py`).

## 3. Files and crates

### 3.1 Parameter set (fixed; no other set is compiled)

| Item | Value |
|---|---|
| Algorithm | LM-OTS, RFC 8554 section 4, typecode `LMOTS_SHA256_N32_W4` = `0x00000003` |
| n, w, p, ls | 32, 4, 67, 4 |
| Signature | 2,180 bytes: `u32str(3)` (4) then `C` (32) then `y[0..66]` (67 x 32) |
| Identifier `I` | 16 bytes |
| `q` | a `u32`. Chio's own keys always use `q = 0`. The verifier takes `q` as an input so RFC test data (which uses `q = 3`) runs through the same code |
| Public key `K` | 32 bytes. Serialised form, 56 bytes: `u32str(3)` then `I` then `u32str(q)` then `K` |
| Domain constants | `D_PBLC = 0x8080`, `D_MESG = 0x8181` |

Algorithms, written from RFC 8554 (SHA-256 throughout; `u32str`, `u16str`, `u8str` are big-endian):

- `coef(S, i, 4)` = nibble `i` of `S`, high nibble first: `(S[i / 2] >> (4 - 4 * (i % 2))) & 0x0f`.
- `Cksm(Q)` = `(sum over i in 0..64 of (15 - coef(Q, i, 4))) << 4`, as a 16-bit value appended to `Q` big-endian. The digits are `coef(Q || u16str(Cksm(Q)), i, 4)` for `i` in `0..67`.
- Private elements (RFC 8554 Appendix A): `x[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)`, `SEED` 32 bytes.
- Public key: `y[i]` = `x[i]` hashed 15 times with `tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp)` for `j` in `0..15`; `K = H(I || u32str(q) || u16str(0x8080) || y[0] || ... || y[66])`.
- Sign: `Q = H(I || u32str(q) || u16str(0x8181) || C || message)`; for each `i`, `a = digit(i)`, `y[i]` = `x[i]` hashed for `j` in `0..a`.
- Verify (Algorithm 4b): reject unless the signature is exactly 2,180 bytes and its typecode is 3; compute `Q`; for each `i`, hash `y[i]` for `j` in `a..15`; `Kc = H(I || u32str(q) || u16str(0x8080) || z[0] || ... || z[66])`; accept only if `Kc == K`, compared in constant time.
- Randomizer: `C = H(I || u32str(q) || u16str(0xfffd) || u8str(0xff) || SEED)`. It is fixed per key, so signing the same message twice gives the same bytes. RFC 8554 section 7.1 allows "another unpredictable process"; `C` is unpredictable until the one signature is published.

### 3.2 `crates/economy/chio-lms` (new; no such path on main [V])

| Path | Content |
|---|---|
| `Cargo.toml` | `name = "chio-lms"`, `publish = false`, workspace version, edition, rust-version, license, `[lints] workspace = true`, in the shape of `crates/economy/chio-web3/Cargo.toml` [V]. Features: `default = ["sqlite-store"]`, `sqlite-store = ["dep:rusqlite", "dep:rustix"]`. `[dependencies]`: `sha2`, `subtle`, `zeroize`, `thiserror`, `hex` (all workspace [V root `Cargo.toml` 440, 435, 470, 412, 431]), `hkdf = "0.12"` (0.12.4 is already in `Cargo.lock` [V]), `rusqlite = { workspace = true, optional = true }`, `rustix = { workspace = true, optional = true }` (for `fsync` of the marker file; `chio-custody-hw` uses both the same way [V]). `[dev-dependencies]`: `serde`, `serde_json`, `tempfile`, `proptest` (workspace), `lms-signature = "=0.0.1"` (the second implementation, see 3.5). |
| `README.md` | What the crate is, the parameter table above, the one-time rule, the restore rule (3.4), and the sentence "On-chain only. Never used for a Chio-native artifact." (master plan section 3). |
| `src/lib.rs` | `#![forbid(unsafe_code)]`, module declarations, re-exports. |
| `src/params.rs` | The constants of 3.1. |
| `src/lmots.rs` | `coef`, `checksum`, `digits`, chain hashing, `public_key_candidate`, `verify`, and the private signing primitive. |
| `src/key.rs` | `LmotsIdentifier`, `LmotsPublicKey`, `LmotsSignature`, `LmotsSecret`. |
| `src/derive.rs` | `MasterSecret`, `MasterId`, `ReleaseKeyContext`, `derive_release_key`. |
| `src/store.rs` | `OneTimeStateStore`, `KeyTag`, `IssuedKey`, `KeyState`, `StoreError`, `MemoryStateStore`. |
| `src/store_sqlite.rs` | `SqliteStateStore` behind `sqlite-store`. |
| `src/signer.rs` | `OneTimeSigner`. |
| `src/error.rs` | `LmsError`. |
| `examples/write_vectors.rs` | Writes `vectors/lmots_sha256_n32_w4.json` (3.6). |
| `vectors/rfc8554_test_case_2_sig0.json` | Transcribed from RFC 8554 Appendix F, Test Case 2 (3.5). Hand-written by the author from the RFC text; no generator. |
| `vectors/lmots_sha256_n32_w4.json` | Generated by the build lane (3.6). |
| `tests/rfc8554.rs`, `tests/differential.rs`, `tests/negatives.rs`, `tests/one_time.rs`, `tests/derive.rs`, `tests/vectors_file.rs` | Section 7. |

### 3.3 Public API

```rust
pub const LMOTS_SHA256_N32_W4: u32 = 3;
pub const SIGNATURE_LEN: usize = 2180;
pub const IDENTIFIER_LEN: usize = 16;
pub const PUBLIC_KEY_LEN: usize = 56;

pub struct LmotsIdentifier([u8; 16]);          // from_bytes, as_bytes
pub struct LmotsPublicKey { /* identifier, q: u32, k: [u8; 32] */ }
impl LmotsPublicKey {
    pub fn new(identifier: LmotsIdentifier, q: u32, k: [u8; 32]) -> Self;
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LmsError>;   // exactly 56 bytes, typecode 3
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN];
    pub fn identifier(&self) -> &LmotsIdentifier;
    pub fn q(&self) -> u32;
    pub fn k(&self) -> &[u8; 32];
}
pub struct LmotsSignature(/* Box<[u8; SIGNATURE_LEN]> */);
impl LmotsSignature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LmsError>;   // exactly 2,180 bytes, typecode 3
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN];
}

/// Algorithm 4b. Errors on wrong length or typecode; never panics on any input.
pub fn public_key_candidate(identifier: &LmotsIdentifier, q: u32, message: &[u8], signature: &[u8])
    -> Result<[u8; 32], LmsError>;
pub fn verify(public_key: &LmotsPublicKey, message: &[u8], signature: &[u8]) -> Result<(), LmsError>;

pub struct LmotsSecret { /* seed: Zeroizing<[u8; 32]>, identifier, q */ }   // not Clone, not Debug, not Serialize
impl LmotsSecret {
    pub fn from_seed(identifier: LmotsIdentifier, q: u32, seed: [u8; 32]) -> Self;
    pub fn public_key(&self) -> LmotsPublicKey;
    // No public sign method. Signing is `pub(crate)` and reached only through OneTimeSigner.
}

pub struct MasterSecret(/* Zeroizing<[u8; 32]> */);                     // from_bytes; not Clone, not Debug
pub struct MasterId([u8; 32]);
impl MasterSecret { pub fn id(&self) -> MasterId; }
// id = SHA-256("chio.lms.master-id.v1\0" || HKDF-SHA-512(ikm = master, salt = "chio.lms.master-id.v1", info = "", 32 bytes))

#[derive(Clone, Copy)] pub enum ReleasePurpose { Escrow = 1, Bond = 2 }
pub struct ReleaseKeyContext {
    pub purpose: ReleasePurpose,
    pub chain_id: [u8; 32],     // uint256, big-endian
    pub contract: [u8; 20],
    pub subject: [u8; 32],      // capabilityId (escrow) or bondId (bond)
    pub party: [u8; 20],        // depositor (escrow) or principal (bond)
    pub nonce: [u8; 32],        // fresh random per key
}
impl ReleaseKeyContext { pub fn to_info(&self) -> [u8; 137]; }   // purpose (1) || chain_id || contract || subject || party || nonce; fixed widths, no length prefixes, no separators
pub fn derive_release_key(master: &MasterSecret, context: &ReleaseKeyContext) -> LmotsSecret;
// okm = HKDF-SHA-512(ikm = master, salt = "chio.lms.release-key.v1", info = context.to_info(), 48 bytes)
// seed = okm[0..32], I = okm[32..48], q = 0

pub struct KeyTag { pub master: MasterId, pub identifier: LmotsIdentifier }
pub struct IssuedKey { pub tag: KeyTag, pub public_key: LmotsPublicKey, pub context_info: [u8; 137] }
pub enum KeyState { Issued, Signed { message_digest: [u8; 32], signature: LmotsSignature }, Abandoned }
pub enum CommitOutcome { Committed, AlreadyCommittedSame(LmotsSignature) }

pub trait OneTimeStateStore: Send + Sync {
    fn master(&self) -> Result<MasterId, StoreError>;
    fn issue(&self, key: &IssuedKey) -> Result<(), StoreError>;            // idempotent for an identical record; a different record under the same tag is an error
    fn state(&self, tag: &KeyTag) -> Result<Option<KeyState>, StoreError>;
    fn commit(&self, tag: &KeyTag, message_digest: &[u8; 32], signature: &LmotsSignature)
        -> Result<CommitOutcome, StoreError>;                               // durable before it returns
}

pub struct OneTimeSigner<'a> { /* master: &'a MasterSecret, store: &'a dyn OneTimeStateStore */ }
impl<'a> OneTimeSigner<'a> {
    pub fn new(master: &'a MasterSecret, store: &'a dyn OneTimeStateStore) -> Result<Self, LmsError>;  // refuses if store.master() != master.id()
    pub fn issue(&self, context: &ReleaseKeyContext) -> Result<LmotsPublicKey, LmsError>;
    pub fn public_key(&self, context: &ReleaseKeyContext) -> Result<LmotsPublicKey, LmsError>;   // KeyNotIssuedHere unless this store issued it; never issues
    pub fn sign(&self, context: &ReleaseKeyContext, message: &[u8]) -> Result<LmotsSignature, LmsError>;
}
```

### 3.4 The one-time rule (normative for this crate)

`OneTimeSigner::sign` does exactly this, in this order:

1. Derive the key from `context`. Compute `message_digest = SHA-256(message)`.
2. `store.state(tag)`. `None`: refuse with `LmsError::KeyNotIssuedHere`. A key signs only in the store that issued it, so a master secret restored next to an empty store can sign for nothing issued before.
3. `Abandoned`: refuse with `LmsError::KeyAbandoned`. `Signed` with the same digest: return the stored signature. `Signed` with a different digest: refuse with `LmsError::KeyAlreadyUsed`. No signature is computed in this case.
4. `Issued`: compute the signature, verify it with `verify`, then `store.commit`. Return the signature only after `commit` returned `Committed` (or `AlreadyCommittedSame`, in which case return the stored bytes). Any store error returns the error and drops the computed signature.

`SqliteStateStore`:

- `open(db_path, marker_path, master: &MasterSecret)`. Tables: `meta(instance_id BLOB, master_id BLOB, commit_counter INTEGER)` with exactly one row, and `lmots_keys(identifier BLOB PRIMARY KEY, public_key BLOB, context_info BLOB, message_digest BLOB, signature BLOB)`. `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`.
- The store is bound to one master. Opening with a master whose id differs from `meta.master_id` is `StoreError::WrongMaster`.
- Rollback check. The marker file holds `instance_id` (32 random bytes written at creation) and the last `commit_counter`, written with a temporary file, `fsync`, rename, and `fsync` of the directory. `commit` increments the counter in the same SQLite transaction that writes the signature, and rewrites the marker after the transaction is durable. On `open`: a missing marker beside an existing database, a different `instance_id`, or a database counter lower than the marker's counter is `StoreError::RolledBack`. This is what "a restored backup cannot re-arm a used key" means in practice: a database file restored from an earlier copy is refused.
- `commit` uses one `BEGIN IMMEDIATE` transaction with `UPDATE ... WHERE identifier = ? AND signature IS NULL`; zero rows changed means it reads the row and returns `AlreadyCommittedSame` or `StoreError::AlreadySignedDifferentMessage`.

Residual (steward ruling 2026-12-12: this is the intent of master plan 5.5). The crate `README.md` and the operator documentation carry this sentence in these words: "A whole-volume snapshot restore is not detected, and after any restore every issued and unsigned key is abandoned." The escrow or bond then pays out at its deadline. `SqliteStateStore::abandon_unsigned(&self) -> Result<u64, StoreError>` moves every `Issued` key to `KeyState::Abandoned`, durably and with a counter increment; `sign` refuses an abandoned key with `LmsError::KeyAbandoned`, and no call moves a key out of that state.

### 3.5 Known answers from outside this crate

A verifier tested only against its own signer is not accepted. Two independent sources:

1. **RFC 8554 Appendix F, Test Case 2.** Its top level is `LMS_SHA256_M32_H10` with `LMOTS_SHA256_N32_W4`, so `sig[0]` of that test case contains one standalone W4 LM-OTS signature: `q = 3`, under the top-level `I`, over the 56-byte second-level LMS public key. The test case gives the top-level root `T[1]`, the authentication path and the top-level `SEED`, but not the LM-OTS public key `K` of leaf 3. `K` is therefore established two independent ways, both in `tests/rfc8554.rs`:
   - from the signature: `Kc = public_key_candidate(I, 3, message, lmots_signature)`, then the leaf `H(I || u32str(1024 + 3) || u16str(0x8282) || Kc)` is folded up the ten path nodes with `H(I || u32str(r / 2) || u16str(0x8383) || left || right)` and must equal `T[1]`;
   - from the seed: `LmotsSecret::from_seed(I, 3, SEED).public_key().k()` must equal the same `Kc`.
   Test Case 1 uses W8 at both levels and gives no W4 data. The RFC has no errata against section 4, Appendix A or Appendix F (checked 2026-12-12).
2. **RustCrypto `lms-signature` 0.0.1** as a dev-dependency (`lms_signature::ots::{SigningKey, VerifyingKey, Signature}` with mode `LmsOtsSha256N32W4`, `SigningKey::new_from_seed(q, id, seed)`). Its README says the code was reviewed internally by a security firm and has not been externally audited. `tests/differential.rs` runs both directions: its signatures verify here, this crate's signatures verify there, and both derive the same public key from the same `(I, q, SEED)`.

`vectors/rfc8554_test_case_2_sig0.json` fields, all lower-case hex: `identifier`, `q` (number), `message`, `signature` (2,180 bytes: the LM-OTS part of `sig[0]`), `auth_path` (array of 10), `root`, `seed`, plus `source: "RFC 8554 Appendix F, Test Case 2"`.

### 3.6 Vector file for the contract tests

`examples/write_vectors.rs` writes `vectors/lmots_sha256_n32_w4.json`: one object `{ "schema": "chio.lms.lmots-vectors.v1", "cases": [...] }`. Cases: the RFC case with `k` filled in (`source: "rfc8554"`), and eight generated cases (`source: "chio-lms"`) from seeds `SHA-256("chio-lms vector " || decimal index)`, identifier = first 16 bytes of `SHA-256("chio-lms identifier " || decimal index)`, `q = 0`, message = `SHA-256("chio-lms message " || decimal index)` (32 bytes, the shape the contracts sign). Each case: `identifier`, `q`, `k`, `message`, `signature`. Output is deterministic. The build lane runs `cargo run -p chio-lms --example write_vectors -- crates/economy/chio-lms/vectors/lmots_sha256_n32_w4.json` once and commits the file; this card authorises that. Card c2 reads the file.

### 3.7 Workspace root and frontier

| Path | Change |
|---|---|
| `Cargo.toml` | Add `"crates/economy/chio-lms"` to `members` after `"crates/economy/chio-link"` (line 91 [V]). Add `chio-lms = { version = "=0.1.0", path = "crates/economy/chio-lms", default-features = false }` to `[workspace.dependencies]` next to `chio-link` (line 573 [V]). |
| `Cargo.lock` | Regenerated by the build lane. New packages: `lms-signature` 0.0.1 and whatever it brings. |
| `supply-chain/config.toml` | Exemptions for the new dev-only packages, as ruled for a8e. |
| `ci-gates/pq-cutover-frontier.toml` | Add, in sorted position: `[[crate]]` `name = "chio-lms"`, `wave = "c1"`, `commands = ["cargo test -p chio-lms", "cargo test -p chio-lms --no-default-features", "cargo clippy -p chio-lms --all-targets -- -D warnings"]`. |

## 4. Plan corrections that apply

- Owner decision 2: one settlement per escrow, a single LM-OTS key. No LMS tree, no leaf counter, no HSS.
- Master plan section 3, "On chain": `LMOTS_SHA256_N32_W4`, contracts only, one key per escrow or bond, never used for a Chio-native artifact.
- Section 5.5: HKDF `info` uses fixed-width fields; the release secret store is keyed to the master secret's identity so a restored backup cannot re-arm a used key; WS6 owns that store. Sections 3.3 and 3.4 are this card's reading of that sentence.
- Section 12, row `ws6-third-party-boundary.md`: "LM-OTS single key per decision 2". The LMS parameters in section 2.1 of that file (`LMS_SHA256_M32_H5`, 2,348-byte signatures, a used-leaf bitmap) are superseded.
- WS1 request recorded in that file: the identifier `I` comes from the same HKDF output as the seed.
- Section 2b: the on-chain LM-OTS verifier is in the external audit scope. This crate is the reference the audit compares it with.

## 5. Dependencies and overlaps

- Must merge first: w0 (frontier file and script). Nothing else.
- c2 reads `vectors/lmots_sha256_n32_w4.json`. c4 depends on the API in 3.3.
- `Cargo.toml` (root), `Cargo.lock`, `supply-chain/config.toml`, `ci-gates/pq-cutover-frontier.toml`: shared with every card that adds a crate. This card adds lines only. The lockfile-pin rule of `cards/README.md` does not apply on `project/pq-contracts`; wave 9 re-pins once.
- A5's gates: this crate uses SHA-256 and HKDF-SHA-512 only. `lms-signature` 0.0.1 is accepted as a dev-dependency for the differential tests only (steward ruling 2026-12-12). It brings `rand` 0.8 and a pre-release `signature` crate. That `signature` crate is outside the scope of the signer-trait gate only because it is a dev-dependency of a known-answer style test. If an a5 gate flags it, stop and report; do not add an allowlist entry.
- `cargo vet`: the new packages get exemptions in `supply-chain/config.toml` by the process of card a8e. The author lists the packages and versions in the PR; chio-lead posts the justification comment. The author does not write the justification, and writes no audit entry in `supply-chain/audits.toml`: agents do not write cargo-vet audit entries (lead rule, 2026-12-12).

## 6. Must not change

- No file outside the paths in section 3.
- `chio-core-types` and the suite: LM-OTS is not a `Signer`, has no `AuthorityRole`, no `KeyId`, no text prefix, and is never accepted where an ML-DSA signature is expected. Do not implement `chio_core_types::crypto::Signer` for anything in this crate.
- No other LM-OTS parameter set, no LMS, no HSS, no SHAKE variants.
- No public function that signs without a store.
- No `#[ignore]` attribute anywhere in the crate (the frontier `markers` check fails on an unmarked one in a new file).

## 7. Tests

Add.

`tests/rfc8554.rs`
- `test_case_2_sig0_candidate_folds_to_the_published_root`
- `test_case_2_seed_regenerates_the_same_public_key`
- `test_case_2_sig0_verifies_under_the_derived_key`
- `test_case_2_file_matches_its_declared_lengths` (56-byte message, 2,180-byte signature, ten 32-byte path nodes)

`tests/differential.rs` (64 cases from a fixed-seed generator; no system randomness)
- `second_implementation_signatures_verify_here`
- `signatures_from_here_verify_in_the_second_implementation`
- `both_implementations_derive_the_same_public_key`

`tests/negatives.rs`
- `wrong_message_is_rejected`
- `flipped_bit_in_typecode_is_rejected`
- `flipped_bit_in_randomizer_is_rejected`
- `flipped_bit_in_each_chain_element_is_rejected` (loops all 67 elements, one bit each)
- `other_typecodes_are_rejected` (0, 1, 2, 4 and `0xffffffff`)
- `short_long_and_empty_signatures_are_rejected` (2,179, 2,181, 0 bytes)
- `wrong_identifier_wrong_q_and_wrong_k_are_rejected`
- `signature_under_another_key_is_rejected`
- `verify_never_panics_on_arbitrary_bytes` (proptest, lengths 0 to 4,096)
- `checksum_digits_match_a_hand_computed_case` (all-zero `Q` gives checksum `960 << 4`; all-`0xff` `Q` gives 0)

`tests/one_time.rs` (each store test runs against `MemoryStateStore` and `SqliteStateStore`)
- `sign_requires_an_issued_key`
- `public_key_lookup_never_issues` (in a fresh store it returns `KeyNotIssuedHere` and the store stays empty)
- `same_message_returns_the_same_signature`
- `second_message_is_refused_and_no_signature_is_returned`
- `signature_is_durable_before_it_is_returned` (a store wrapper that fails `commit` proves `sign` returns an error and no bytes)
- `crash_after_commit_leaves_the_key_used` (**added after release, 2026-12-12, chio-lead**; `SqliteStateStore` only). A store wrapper `CrashAfterCommit` forwards `commit` to the inner store and, once the inner `commit` has returned `Committed`, panics before returning. The test runs `sign` inside `std::panic::catch_unwind` and asserts that no signature reached the caller. It then drops the store, reopens it from the same files with `open`, and asserts: `state` for the key is `Signed` with the digest of the first message; `sign` for a second, different message returns `KeyAlreadyUsed` and no bytes; `sign` for the first message returns the stored signature, and that signature verifies. This is the proof that the record of use is durable before the signature is released. `signature_is_durable_before_it_is_returned` above covers the other side: a `commit` that fails releases nothing.
- `reopened_store_still_refuses_a_second_message`
- `store_refuses_another_master`
- `fresh_store_refuses_keys_issued_elsewhere`
- `database_restored_from_an_earlier_copy_is_refused` (copy the database file, commit, put the copy back so the marker is newer than the database, `open` returns `RolledBack`)
- `missing_marker_beside_an_existing_database_is_refused` (delete the marker, `open` returns an error, and afterwards the marker path still does not exist: it is never recreated silently)
- `abandoned_keys_cannot_sign`
- `concurrent_signers_release_one_message` (8 threads, two messages; exactly one digest is ever committed)

`tests/derive.rs`
- `info_is_137_bytes_with_fixed_offsets`
- `each_context_field_changes_the_key` (one test per field: purpose, chain id, contract, subject, party, nonce)
- `identifier_comes_from_the_same_okm_as_the_seed`
- `derivation_matches_a_reference_computed_outside_the_crate` (expected hex produced by the Python one-liner in the test's comment, standard library `hmac` and `hashlib` only)
- `master_id_does_not_equal_a_plain_hash_of_the_master`

`tests/vectors_file.rs`
- `committed_vector_file_is_the_generator_output`
- `every_case_verifies_here_and_in_the_second_implementation`

Delete: none.

## 8. Acceptance evidence

Run by the build lane on `pq/c1`.

```
cargo run -p chio-lms --example write_vectors -- crates/economy/chio-lms/vectors/lmots_sha256_n32_w4.json
git diff --exit-code -- crates/economy/chio-lms/vectors          # after the first commit of the file: nothing
cargo test -p chio-lms
cargo test -p chio-lms --no-default-features
cargo clippy -p chio-lms --all-targets -- -D warnings
python3 scripts/check-pq-cutover-frontier.py validate
python3 scripts/check-pq-cutover-frontier.py run                 # last line: failed=0, and a PASS line for each chio-lms command
python3 scripts/check-pq-cutover-frontier.py markers             # no line for chio-lms
cargo vet
cargo tree -p chio-lms -e normal,build -i lms-signature
cargo tree --workspace -e normal,build -i lms-signature
cargo metadata --format-version 1 --no-deps | python3 -c "import json,sys; d=json.load(sys.stdin); print(sorted((p['name'],x['kind']) for p in d['packages'] for x in p['dependencies'] if x['name']=='lms-signature'))"
```

The two `cargo tree` lines must each fail with "did not match any packages" or print no dependent: `lms-signature` is in no normal or build graph. The `cargo metadata` line must print exactly `[('chio-lms', 'dev')]`.

Must print nothing:

```
git grep -nE 'chio[-_]core' HEAD -- crates/economy/chio-lms/Cargo.toml crates/economy/chio-lms/src
git grep -nE 'impl .*Signer for' HEAD -- crates/economy/chio-lms/src
git grep -n '#\[ignore' HEAD -- crates/economy/chio-lms
git grep -nE 'pub fn sign' HEAD -- crates/economy/chio-lms/src/key.rs crates/economy/chio-lms/src/lmots.rs
git grep -nE 'OsRng|thread_rng|getrandom' HEAD -- crates/economy/chio-lms/src
```

`tests/rfc8554.rs` passing is the evidence that the verifier agrees with the RFC; `tests/differential.rs` passing is the evidence that it agrees with a second implementation.

## 9. Unverified

- Nothing was compiled.
- RFC 8554 Appendix F was read through a summary, not verbatim. The first task in section 2 is the check. To confirm there: Test Case 2's top level is typecode 6 (`LMS_SHA256_M32_H10`) with LM-OTS typecode 3; `sig[0]` has `q = 3`; the signed message is the 56-byte second-level public key (`u32str(5) || u32str(4) || I || K`); the top-level `SEED` is printed. If any of this is wrong, stop and report: the RFC then gives no W4 vector and the second implementation is the only outside source.
- The Appendix A formula for `x[i]` and the `D_LEAF = 0x8282`, `D_INTR = 0x8383` constants were taken from the same summary and from memory of the RFC.
- `lms-signature` 0.0.1: the exact type names and that `new_from_seed` follows Appendix A were read from its documentation. Whether its `ots` signing API accepts `q = 3`, whether its randomizer can be supplied, and whether it builds on the workspace toolchain (1.95) were not checked. Pre-releases 0.1.0-rc.0 to rc.2 exist; this card pins the last full release.
- The randomizer derivation in 3.1 (`0xfffd`, `0xff`) follows the convention of the RFC author's reference implementation as remembered; it is this crate's choice, not an RFC requirement, and the differential tests do not depend on it.
- `rustix` and `rusqlite` workspace entries and features were not re-read for this card; `chio-custody-hw` uses both.
- The exact text `cargo tree -i` prints for a package that is in no selected graph was not checked; the `cargo metadata` line is the binding evidence.
- Whether `crates/economy` is the right family for the crate. It sits beside `chio-settle` and `chio-web3`, its only users.

## Lead rulings (2026-12-12)

- **Cross-check oracle:** `lms-signature = "=0.1.0-rc.2"` as a dev-dependency only, with a cargo-vet exemption at safe-to-run. A guard (a check in the card's acceptance) fails if it ever appears as a normal or build dependency.
- **Durable use before release, unconditional.** The one-time-key store marks a key used and makes that durable before the signature leaves the signing function. The file is synced (`File::sync_all`, accepted in place of rustix fsync), and if a rename is involved the parent directory is fsynced too. Crash-injection test: a crash injected between the durable mark and the return never lets that key sign again after restart, and a crash before the mark never yields a signature.

## Steward rulings on the worker's second design gap (2026-12-12)

- **Generated vectors go through the real path.** No raw-seed signer exists, public or `doc(hidden)`. The eight cases in `vectors/lmots_sha256_n32_w4.json` are made as follows:
  - master `SHA-256("chio-lms vector master")`, a per-case `ReleaseKeyContext` from `SHA-256("chio-lms vector <field> " || i)`, purposes alternating Escrow and Bond, message `SHA-256("chio-lms message " || i)`, signed by `OneTimeSigner` over a `MemoryStateStore`;
  - each case carries identifier, `q`, `k`, message, signature and `context_info` hex;
  - section 3.6's raw-seed definition is replaced by this;
  - the dev-only RustCrypto oracle verifies every vector in a test, and RFC 8554 Test Case 2 stays as the primitive check.
- **Key state is one column, not two booleans.** `lmots_keys` holds `state TEXT NOT NULL CHECK (state IN ('issued','used','abandoned'))` in place of separate used and abandoned flags, so "used and abandoned" cannot be stored. Transitions are issued to used and issued to abandoned only, enforced in one `UPDATE ... WHERE state = 'issued'` whose affected-row count is checked. Test: each illegal transition is refused.
- **`instance_id` comes from the OS, at exactly one allowlisted site.** It does not come from SQLite `randomblob`, whose generator depends on the SQLite build. The store's create function calls `getrandom` once, and the acceptance grep allowlists that one line by file and function. Every other site stays forbidden.
- **`checksum` and `digits` stay `pub(crate)`.** Their hand checks move into a unit test inside the crate. The public API does not widen.
- Accepted as proposed:
  - `derive_release_key` returns `Result`;
  - `MasterSecret::from_bytes` returns `Result` and caches the id;
  - a database missing beside an existing marker is `RolledBack`;
  - `issue()` returns `KeyAbandoned` for a key already abandoned;
  - STRICT tables with CHECKs, `user_version = 1`, and an unknown version refused.
