# W1b: `KeySet`, `AuthorityRole`, `RoleSigner` and the seal types in `chio-core-types`

Master plan section 6, wave 1, second of two cards. Size M. Owner WS1, one worker. WS2 reviews the role table.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5` on 2026-12-11; **[A0]** `a0-results.md`; **[U]** not verified (section 9).

## 1. Goal

On this branch `chio-core-types` has the pieces every later wave builds on: a key set that re-hashes untrusted keys to their ids, a key resolver trait, the closed `AuthorityRole` enum, a `RoleSigner` that refuses a schema outside its role, and verify-only SLH-DSA-SHA2-256s seal types. Nothing in the crate uses them yet except their own tests. This card adds; it removes nothing.

## 2. Branch

`pq/w1b`, from `pq/w1a` (or from `project/pq-cutover` once W1a is merged). Merges into `project/pq-cutover`. The body freeze starts when it merges.

## 3. Files and crates

### 3.1 Public API (`chio_core_types::crypto`)

```rust
pub trait KeyResolver {
    fn resolve(&self, id: &KeyId) -> Option<PublicKey>;
}

/// Keys that arrived beside a signed body, not inside it. Built only from untrusted input.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeySet { /* BTreeMap<KeyId, PublicKey> */ }
impl KeySet {
    pub fn from_untrusted_keys<I: IntoIterator<Item = PublicKey>>(keys: I) -> Result<Self>;
    pub fn from_untrusted_entries<I: IntoIterator<Item = (KeyId, PublicKey)>>(entries: I) -> Result<Self>;
    pub fn get(&self, id: &KeyId) -> Option<&PublicKey>;
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    pub fn iter(&self) -> impl Iterator<Item = (&KeyId, &PublicKey)>;
}
impl KeyResolver for KeySet { .. }
// Serialize: a JSON object from key-id hex to "pk1." text, in id order.
// Deserialize: goes through from_untrusted_entries; a repeated member is refused.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityRole {          // closed: no non-exhaustive attribute
    Receipt, Dispatch, Capability, Checkpoint, ActiveResponse, FindingPool, Revocation,
    KeyLogOperator, KeyLogWitness, Recovery, Manifest, GuardModule, CaptureFrame, Swarm,
    StopRoot, ClusterPeer, Subject,
    ExemptJws, ExemptDsse,
}

pub trait RoleKeyResolver {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey>;
}

pub struct RoleSigner { /* role: AuthorityRole, inner: Arc<dyn Signer> */ }
impl RoleSigner {
    pub fn new(role: AuthorityRole, inner: Arc<dyn Signer>) -> Self;
    pub fn role(&self) -> AuthorityRole;
}
impl Signer for RoleSigner { .. }

pub fn registered_wrapper_schema_role(schema_id: &str) -> Option<AuthorityRole>;
pub fn ensure_schema_role(schema_id: &str, role: AuthorityRole) -> Result<()>;

pub const SEAL_PUBLIC_KEY_LEN: usize = 64;
pub const SEAL_SIGNATURE_LEN: usize = 29_792;
pub const SEAL_PUBLIC_KEY_TEXT_LEN: usize = 91;       // "rpk1."  + 86
pub const SEAL_SIGNATURE_TEXT_LEN: usize = 39_729;    // "rsig1." + 39,723

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SealPublicKey { /* 64 bytes, cached KeyId */ }
impl SealPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self>;
    pub fn as_bytes(&self) -> &[u8; SEAL_PUBLIC_KEY_LEN];
    pub fn id(&self) -> KeyId;                         // kind constant "rpk1\0"
    pub fn from_text(text: &str) -> Result<Self>;
    pub fn to_text(&self) -> String;
}

#[derive(Clone, PartialEq, Eq)]
pub struct SealSignature { /* shared 29,792 bytes */ }
impl SealSignature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self>;
    pub fn as_bytes(&self) -> &[u8];
    pub fn from_text(text: &str) -> Result<Self>;
    pub fn to_text(&self) -> String;
}

pub fn verify_seal(pinned: &SealPublicKey, wrapper: &SigningWrapper, seal: &SealSignature) -> Result<()>;
pub fn verify_sealed<T: Serialize>(pinned: &SealPublicKey, schema_id: &str, value: &T, seal: &SealSignature) -> Result<()>;
```

Rules behind the signatures.

- **`KeySet`.** Every key's id is recomputed from its bytes. `from_untrusted_entries` refuses the whole set, with `Error::InvalidKeyId`, when a claimed id differs from the recomputed one, when one id appears with two different keys, or when the same entry appears twice. There is no constructor that trusts a supplied id and no way to insert after construction.
- **`RoleSigner::sign`.** For a wrapper message: read the schema digest (bytes 24..88, `SigningMessage::wrapper_schema_digest`) and look it up in the role's digest set, which is `SHA-512(schema id)` for every schema id the role table assigns to that role, computed once. A digest outside the set is `Error::RoleRefusedSchema { role }` and the inner signer is never called. For an exempt message: only `ExemptJws` signs `JwsSigningInput` and only `ExemptDsse` signs `DssePae`; every other role refuses, and the two exempt roles refuse every wrapper. After signing, the outcome's key must equal `inner.public_key()`.
- **Role table.** `src/signed_artifact/roles.rs` holds `pub(crate) const SCHEMA_ROLES: &[(&str, AuthorityRole)]`. Its rows come from the artifact table of `ws2-kernel-authorities.md`, with one correction from master plan 3.1: `chio.execution_nonce.v1`, `chio.operation_execution_nonce.v1` and the caller dispatch authorization are `Dispatch`, not `Receipt`. A schema id with no row has no role, and every `RoleSigner` refuses it. A schema id may have one role only; a duplicate row fails a test. If a row names a schema id that is not registered, stop and ask WS2.
- **`ensure_schema_role`** is what verifiers call (from wave 2 on) before resolving a key through `RoleKeyResolver`; it returns `Error::RoleRefusedSchema` on a mismatch or a missing row.
- **Seals.** SLH-DSA-SHA2-256s (FIPS 205), pure, empty context, over the subject's own 152-byte wrapper. Verification only, through RustCrypto `slh-dsa` `=0.2.0` [A0 row 3]. There is no seal keypair type, no seal signing function and no `Signer` impl in this crate: OpenSSL 3.5 signs on the sealing host. There is no `RootSealBody` and no `chio.root-seal.v1` schema. Text forms `rpk1.` and `rsig1.` follow the W1a decoding rules (length first, label, alphabet, zero trailing bits).
- `SealPublicKey` and `PublicKey` are different types with different id kind constants, so a seal key can never be resolved where a signing key is expected.

### 3.2 crates/core/chio-core-types

| Path | Change |
|---|---|
| `Cargo.toml` | Add `slh-dsa = { version = "=0.2.0", default-features = false }`. |
| `src/crypto/key_set.rs` (new) | `KeyResolver`, `KeySet`. |
| `src/crypto/role.rs` (new) | `AuthorityRole`, `RoleKeyResolver`, `RoleSigner`, `ensure_schema_role`. |
| `src/crypto/seal.rs` (new) | The seal types and `verify_seal`, `verify_sealed`. |
| `src/crypto.rs` | `mod` lines and re-exports for the three files. |
| `src/crypto/suite.rs` | The four seal constants and the labels `rpk1.`, `rsig1.`. |
| `src/crypto/key_id.rs` | The second kind constant `"rpk1\0"`. |
| `src/signed_artifact/roles.rs` (new) | `SCHEMA_ROLES` and `registered_wrapper_schema_role`. |
| `src/signed_artifact.rs` | `mod roles;` and the re-export. The registry tuples in `schema_specs/core_artifacts.rs` and `ecosystem_artifacts.rs` (`SignedArtifactSchemaSpec`, `(schema id, Option<(name, vector)>)` [V]) are **not** changed. |
| `src/error.rs` | Add `RoleRefusedSchema { role: AuthorityRole }`, with both message forms. |
| `src/lib.rs` | Re-exports. |
| `README.md`, `ARCHITECTURE.md` | One paragraph each on key sets, roles and seals. |
| `tests/key_set.rs`, `tests/role_signer.rs`, `tests/seal.rs` (new) | Section 7. |

### 3.3 Outside the crate

| Path | Change |
|---|---|
| `supply-chain/audits.toml` | `slh-dsa` 0.2.0 and its dependencies move to `safe-to-deploy`. WS7 reviews. |
| `Cargo.lock` | Regenerated by the build lane. |

## 4. Plan corrections that apply

- Master plan 3.1: `AuthorityRole` and `RoleSigner` live in `chio-core-types`; execution nonces have their own role, `Dispatch`; roles are enforced where trust is decided, so verifiers take the expected role.
- Section 12, row `ws2-kernel-authorities.md`: `RootSeal` is not an `AuthorityRole` (the WS2 enum at its line 42 lists it; it is left out here). No `kind` member.
- Section 12, row `ws1-core-suite.md`: no `RootSealBody`, no `chio.root-seal.v1`, no `RootKeypair`, no `chio.kem-key-binding.v1`; seals are signed by OpenSSL.
- Section 3, "Exempt formats": a key enrolled for an exempt format is refused for every wrapper schema, and the reverse. The two `Exempt*` roles implement that; they are this card's addition to the WS2 list and need the steward's confirmation (section 9).
- Section 3, "Key identity": two different keys for one id reject the whole set.
- Section 5.1, sealer rule: every seal is verified before release. `verify_seal` is the function a sealer and a verifier both call.
- Lead decision D3: seals use OpenSSL's hedged default; `signature::Signer` is not used on `slh-dsa` keys outside KAT and test code.

## 5. Dependencies and overlaps

- **Must merge first:** W1a.
- **Body freeze** completes the role table (one row per registered schema id) and decides where each envelope carries its `keys` side table. It then un-ignores `every_registered_schema_has_a_role`.
- **Wave 3** builds `KernelAuthorities` from `RoleSigner`.
- **WS6** release signing and **WS2**'s sealer use the seal types.
- No file is shared with another open card. `src/signed_artifact/schema_specs/*.rs` belongs to W1a (label rename) and the freeze.

## 6. Must not change

- Anything W1a delivered: `Keypair`, `PublicKey`, `Signature`, `Signer`, wrapper v2.
- Signed bodies and the registry tuples.
- No call site in the crate is moved to `RoleSigner` here.
- No seal signing code and no `fips205` dependency (it stays in `chio-pq-crosscheck`).

## 7. Tests

**Add**

`tests/key_set.rs`
- `keys_are_indexed_by_recomputed_id`
- `claimed_id_that_does_not_match_rejects_the_whole_set`
- `one_id_with_two_keys_rejects_the_whole_set` (built through a mislabelled entry)
- `repeated_entry_rejects_the_whole_set`
- `serde_round_trip_is_in_id_order`
- `deserialize_refuses_repeated_member_and_bad_id_text` (uses `chio_test_support::duplicate_keys`)
- `resolver_returns_none_for_an_unknown_id`

`tests/role_signer.rs`
- `role_signs_its_own_schema`
- `role_refuses_another_roles_schema_without_calling_the_inner_signer` (the inner signer counts calls)
- `role_refuses_a_schema_with_no_row`
- `receipt_role_refuses_execution_nonce_schemas` and `dispatch_role_signs_them`
- `exempt_roles_refuse_every_wrapper` and `wrapper_roles_refuse_exempt_formats`
- `exempt_jws_role_refuses_dsse_and_the_reverse`
- `role_signer_refuses_an_outcome_from_another_key`
- `no_schema_id_has_two_roles`
- `role_rows_name_registered_schema_ids_only`
- `every_registered_schema_has_a_role`, with `#[ignore = "pq-cutover-freeze: role assignment for every schema id"]`
- `authority_role_serde_names_are_snake_case_and_unknown_names_fail`

`tests/seal.rs` (bodies run through `chio_test_support::stack::on_big_stack`; the test makes its seals with `slh-dsa`'s hedged signing entry point, which is test code)
- `seal_over_a_wrapper_verifies`
- `seal_over_another_wrapper_fails`, `seal_under_another_key_fails`
- `seal_with_a_nonempty_context_fails`
- `mutated_seal_fails`, `truncated_and_extended_seals_are_refused_by_length`
- `seal_text_round_trips_and_strict_decoding_holds`
- `seal_key_id_differs_from_a_signing_key_id_over_the_same_bytes_prefix` (the two kind constants give different ids)
- `ml_dsa_signature_is_not_a_seal` (type-level: a compile-fail doctest on `verify_seal`)

**Delete.** None, so no `#2054` line is needed.

## 8. Acceptance evidence

Run by the build lane on `pq/w1b`.

```
cargo test --locked -p chio-core-types
cargo test --locked -p chio-core-types --features kat
cargo clippy --locked -p chio-core-types --all-targets --features kat -- -D warnings
cargo build --locked -p chio-core-types --no-default-features --lib
cargo build --locked -p chio-core-types --no-default-features --lib --target wasm32-unknown-unknown
cargo vet --locked
```

`tests/seal.rs` finishes in under two minutes (SLH-DSA-SHA2-256s signing takes about 0.4 s per seal with the A6 profile overrides [A0 row 3]).

Must print nothing:

```
git grep -nE 'RootSealBody|root-seal\.v1|RootKeypair|KeyKind|kem1\.|non_exhaustive' HEAD -- crates/core/chio-core-types/src/crypto
git grep -nE 'fips205|fips204' HEAD -- crates/core/chio-core-types/Cargo.toml
git grep -nE 'signature::Signer' HEAD -- crates/core/chio-core-types/src
git grep -nE 'impl (crate::crypto::)?Signer for Seal' HEAD -- crates/core/chio-core-types
```

Must print exactly one new marker line: `git grep -n 'pq-cutover-freeze: role assignment' HEAD -- crates/core/chio-core-types`.

The cutover frontier workflow is green for `chio-core-types`.

## 9. Unverified

- Nothing was compiled.
- The `slh-dsa` 0.2.0 verify call for SHA2-256s with an empty context, its error type, and whether it builds `no_std` for wasm32 without `alloc`-only caveats. A0 measured verification on native and wasm32 but did not record the `no_std` flags.
- The role list. It is the WS2 enum minus `RootSeal`, plus `Dispatch` (steward ruling) and the two `Exempt*` roles added here. Whether the exempt roles should instead be one role, or split per boundary user (JWT issuer, in-toto attestor), needs the steward.
- The rows of the WS2 artifact table were not re-read for this card; the worker copies them from that file and WS2 reviews the result.
- Whether a `KeySet` should refuse an exact duplicate entry or accept it. This card refuses, on the fail-closed rule.
- The seal text lengths were computed by hand: 64 bytes give 86 base64url characters, 29,792 bytes give 39,723.
- Whether verifying a seal on the default 2 MiB test stack overflows without `on_big_stack`. The tests use the helper either way.
