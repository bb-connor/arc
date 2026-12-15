# W2b: `chio-did` names a `KeyId`, resolves through a `KeyResolver`, and carries no Ed25519 path

Master plan section 6, wave 2, the `chio-did` row. Size M (part A S, part B S once ruled). Owner WS4, one worker.

Evidence tags: **[V]** read by the card author with `git show origin/main:<path>` at `2949907fc5` (equal to `origin/project/pq-cutover` on 2026-12-11), or on `origin/pq/w1a` at `a8dbaf718b` where named; **[W]** read on the web on 2026-12-11; **[U]** not verified (section 9). Every file of the crate was read in full: `Cargo.toml`, `README.md`, `ARCHITECTURE.md`, `src/lib.rs` (389 lines), `src/fuzz.rs`, `tests/integration_smoke.rs`.

## 1. Goal

On this branch `did:chio:<64 lowercase hex>` means w1a's `KeyId`, not an Ed25519 key. A `DidChio` holds only the id; a key is obtained only by resolving the id through a caller's `KeyResolver` (the key directory, or a `KeySet` built from an envelope's `keys` side table), which checks that the key hashes to the id. Nothing in the crate parses, encodes or names Ed25519, and no API returns a key from the identifier alone. Part A (identifier and resolution) is done when the crate's tests pass. Part B (the W3C DID document view) is held: the document type the crate emits today cannot carry an ML-DSA-87 key, and the lead must choose a replacement (section 9).

## 2. Branch

`pq/w2b`, from `project/pq-cutover` after w1b has merged into it. Merges back into `project/pq-cutover`. Part B lands on the same branch if ruled before the merge, otherwise on `pq/w2b-2` from the cutover branch.

## 3. Files and crates

### 3.1 What the crate does today [V]

- `DidChio { public_key: PublicKey, ed25519_bytes: [u8; 32] }` (`src/lib.rs:47-51`). `from_public_key` refuses any key whose `algorithm()` is not Ed25519 and copies `ed25519_bytes()` (54-67); `try_from_public_key` and `TryFrom<PublicKey>` are the same call (69-71, 127-133).
- The identifier text is `did:chio:` plus `PublicKey::to_hex()` (79-81). `FromStr` requires exactly 64 lowercase hex characters and decodes them with `PublicKey::from_hex` (135-149). The key is the identifier.
- `resolve` and `resolve_with_options` build a document with context `https://www.w3.org/ns/did/v1`, one verification method `#key-1` of type `Ed25519VerificationKey2020`, `publicKeyMultibase` = `z` + base58btc(`0xed 0x01` + 32 key bytes), and `authentication` and `assertionMethod` both naming `#key-1` (22-25, 88-118). `resolve_did_chio(text, options)` parses and resolves in one call (262-264).
- Services: `DidService::new` requires an `https` URL (206-225); `receipt_log` and `passport_status` build `#receipt-log`, `#receipt-log-2`, ... fragments (227-260). Unchanged by this card.
- The crate signs nothing and verifies nothing. It has no signed schema id, so it needs no `AuthorityRole`.
- `src/fuzz.rs` drives `DidChio::from_str`, `resolve_did_chio`, `DidService::new` and `serde_json::from_slice::<DidDocument>` (60-75). `fuzz/fuzz_targets/did_resolve.rs` calls it [V].

w1a deletes everything the crate stands on: `SigningAlgorithm`, `PublicKey::{algorithm, ed25519_bytes, from_hex, to_hex}` (w1a card 3.1, "Deleted with no replacement"). The crate does not compile on the cutover branch until this card.

### 3.2 Public API after part A (`chio_did`)

```rust
use chio_core_types::crypto::{KeyId, KeyResolver, PublicKey};

/// did:chio:<KeyId as 64 lowercase hex>. Holds no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DidChio(KeyId);
impl DidChio {
    pub const fn from_key_id(id: KeyId) -> Self;
    pub fn for_public_key(key: &PublicKey) -> Self;          // = from_key_id(key.id())
    pub fn key_id(&self) -> &KeyId;
    pub fn verification_method_id(&self) -> String;         // "did:chio:<hex>#key-1"
    pub fn resolve(&self, keys: &dyn KeyResolver) -> Result<BoundDid, DidError>;
}
impl FromStr for DidChio { .. }      // prefix, then KeyId::from_hex (strict: 64 chars, [0-9a-f], no "0x")
impl Display for DidChio { .. }
impl Serialize, Deserialize for DidChio { .. }   // the text form, through FromStr

/// A DID whose key was resolved and checked against the id. Only `DidChio::resolve` builds one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundDid { did: DidChio, key: PublicKey }
impl BoundDid {
    pub fn did(&self) -> &DidChio;
    pub fn public_key(&self) -> &PublicKey;
}

pub enum DidError {
    InvalidPrefix,
    InvalidMethodSpecificId,     // KeyId::from_hex refused the suffix
    Unresolved,                  // the resolver has no key for this id
    KeyMismatch,                 // the resolver returned a key whose id() differs
    InvalidServiceEndpoint(String),
}

pub struct ResolveOptions { .. }   // unchanged
pub struct DidService { .. }       // unchanged, with new, receipt_log, passport_status
pub const RECEIPT_LOG_SERVICE_TYPE: &str;      // unchanged
pub const PASSPORT_STATUS_SERVICE_TYPE: &str;  // unchanged
```

Rules.

- `resolve` calls `keys.resolve(&id)`, refuses `None` with `Unresolved`, and refuses a key whose `id()` differs with `KeyMismatch`. `KeySet` already re-hashes (w1b 3.1), but `KeyResolver` is a trait and a directory resolver is not obliged to; the check is here so the guarantee does not rest on the resolver.
- No constructor of `DidChio` takes a key and keeps it; no function returns a `PublicKey` from a `DidChio`.
- Only `PublicKey` (ML-DSA-87) resolves. A seal key (`SealPublicKey`, kind constant `"rpk1\0"`) has a `KeyId` of the same shape but `KeyResolver` returns only `PublicKey`, so a seal key's DID never resolves. This is deliberate (section 4, decision 3).
- Text rules are w1a's `KeyId::from_hex` rules (`origin/pq/w1a:crates/core/chio-core-types/src/crypto/key_id.rs` [V file exists]; rule text in w1a 3.1): upper case, `0x`, 63 or 65 characters are refused.

### 3.3 crates/trust/chio-did

| Path | Change |
|---|---|
| `src/lib.rs` | Rewrite to 3.2. Delete `ED25519_VERIFICATION_KEY_2020`, `ED25519_PUB_MULTICODEC_PREFIX` (24-25), the `SigningAlgorithm` import (18), `DidChio::{from_public_key, try_from_public_key, public_key, as_str, public_key_multibase, resolve, resolve_with_options}` (54-118), `TryFrom<PublicKey>` (127-133), `is_lower_hex_byte` (151-153), `resolve_did_chio` (262-264), `DidError::{InvalidPublicKey, UnsupportedKeyAlgorithm}` (37-41). Keep `ResolveOptions`, `DidService` and `service_fragment` (155-171, 197-260). Part A deletes the Ed25519 document builder and does not add another; `DidDocument` and `DidVerificationMethod` (173-195) are deleted in part A and replaced in part B. Module doc (1-7) rewritten. |
| `src/fuzz.rs` | Drive `DidChio::from_str`, `DidChio::resolve` against an empty `KeySet` and a one-key `KeySet`, and `DidService::new`. The `DidDocument` JSON path returns in part B. Module doc updated. |
| `tests/integration_smoke.rs` | Rewrite: a DID from `Keypair::from_seed(&[9; 32]).public_key()`, resolved through a `KeySet`, with a receipt-log service. |
| `Cargo.toml` | Delete `bs58` (18) [V]: its only use is the Ed25519 multibase (93). Part B adds what its option needs. `serde_json` stays optional for the fuzz feature. |
| `README.md`, `ARCHITECTURE.md` | Rewrite the guarantees (README 34-42) and data flow (ARCHITECTURE 9-11, 21-34, 43-44, 58) [V]: the id is a hash, a key comes only from a resolver, no document in part A. |
| `ci-gates/pq-cutover-frontier.toml` | Add the `chio-did` row, `wave = "w2b"`. |

### 3.4 Part B: the DID document (held; see section 9)

After the lead picks an option, part B adds `BoundDid::document(&self, options: &ResolveOptions) -> DidDocument` with one verification method `did:chio:<hex>#key-1`, controller the DID, referenced by `authentication` and `assertionMethod`, and the services. The document is a derived view for outside consumers; nothing in Chio parses one to obtain a key (WS4 4.1, "Chio itself never parses it to obtain a key"). Part B's tests: round trip; the key material decodes to the bound key's bytes; the method id matches `verification_method_id()`.

## 4. Plan corrections that apply

- Master plan 5.4: "`did:chio:<KeyId>` is the only DID method." Section 12, row `ws4-transport-identity.md`: `did:web`, `did:key`, `did:jwk` are out (this crate never parsed them [V `ARCHITECTURE.md:43-44`]).
- Master plan 3: one `KeyId` (SHA-256 over label, kind constant and key bytes), `pk1.` for keys, full keys travel once in a key directory or a `keys` side table re-hashed on load.
- WS4 4.1 and D7 (`ws4-transport-identity.md` lines 19, 258-304): `DidChio(KeyId)`, `BoundDid` built only by `resolve`, resolution through `KeyResolver`. This card follows them, with the differences below.

**Author decisions the plan does not state:**

1. The fragment stays `#key-1`, not WS4's `#<id>`. One key per DID makes the id fragment redundant, and the canonical pattern `didChioKeyFragment` `^did:chio:[0-9a-f]{64}#key-1$` (A3 card, line 102) and its site then do not change.
2. `resolve` checks `key.id() == did` itself, beyond what `KeySet` guarantees.
3. Seal keys get no resolvable DID (WS4 line 271 said an SLH-DSA root key "gets a DID of the same shape"; nothing in the plan consumes one).
4. `resolve_did_chio(text, options)` is deleted, not re-signatured: with no key in the text it would need a resolver parameter, which is `DidChio::from_str(..)?.resolve(keys)`.
5. Part A ships with no document builder rather than a placeholder.

## 5. Dependencies and overlaps

- **Must be on `project/pq-cutover` first:** w1a (`KeyId`, `PublicKey::id`), w1b (`KeyResolver`, `KeySet`), w0 (frontier file).
- **No body-freeze dependency**: the crate has no signed body.
- **Callers that break and are fixed in their own waves** (they read a key out of a DID today; WS4 row 17 moves them to `resolve` with a `KeyResolver`): `chio-credentials` (`challenge.rs`, `cross_issuer.rs`, `financial.rs`, `financial/agent_passport.rs`, `financial/authority/*`), `chio-control-plane` (`reputation.rs`, `revocation_partner.rs`, `trust_control.rs`, `trust_control/passport_handlers.rs` and three test files), `chio-credit` (`financial_credentials.rs`), `chio-cli` (`did.rs`, `passport.rs`, `tests/passport.rs`) [V by `git grep -c DidChio`]. Wave 7 owns `fuzz/fuzz_targets/did_resolve.rs` and `fuzz/README.md`; wave 9 owns `docs/reference/DID_CHIO_METHOD.md` [V exists] and `spec/PROTOCOL.md` 4.4.
- The canonical encodings table (A3, `spec/schemas/crypto-encodings.v1.schema.json`): `didChio` keeps its pattern (64 lowercase hex); the cutover deletes `didChioAnyCase` if no site still needs it. That table is the freeze's and A3's, not this card's.

## 6. Must not change

- The text shape `did:chio:` plus 64 lowercase hex, and refusal of upper case.
- `DidService` constructors, the `https` rule and fragment numbering.
- No network resolution, no other DID method, no Ed25519 or multicodec `0xed01` anywhere, no compatibility parser for the old key-bearing form (an old DID parses as a `KeyId` that no resolver knows, and is refused as `Unresolved`).

## 7. Tests

**Add** (in `src/lib.rs` `mod tests` unless named)
- `did_text_is_the_key_id_hex`
- `parse_and_display_round_trip`
- `uppercase_0x_and_wrong_length_suffixes_are_refused`
- `resolve_through_a_key_set_binds_the_key`
- `resolve_refuses_an_unknown_id`
- `resolve_refuses_a_resolver_that_returns_another_key` (a custom `KeyResolver` returning a different key)
- `pre_cutover_did_text_is_unresolved` (a 64-hex string in the old key-bearing form parses as a `KeyId` and does not resolve)
- `serde_uses_the_text_form_and_refuses_bad_text`
- `verification_method_id_uses_key_1`
- keep: `service_fragment_uses_unsuffixed_first_entry_and_one_based_suffixes`, `attaches_validated_receipt_log_services_deterministically` (rewritten without a document: checks the service ids), `rejects_invalid_receipt_log_service_endpoint`, `rejects_non_https_service_endpoints`, `rejects_invalid_method_specific_id`, `rejects_uppercase_method_specific_id`
- `tests/integration_smoke.rs`: `did_chio_resolves_through_a_key_set_with_service_metadata` (replaces the current test)

**Delete** (PR body: `refs #2054 <path>`; no file matches the `regression_*.rs` guard)
- #2054 `crates/trust/chio-did/src/lib.rs`: `rejects_non_ed25519_public_keys` (299-309) and `resolves_document_with_ed25519_multibase_key` (311-335) [V]. The first tests an algorithm check that cannot exist; the second tests the Ed25519 document. Part B adds the document test.
- #2054 `crates/trust/chio-did/tests/integration_smoke.rs`: `did_chio_resolves_with_public_service_metadata` (4-22) [V], replaced.

## 8. Acceptance evidence

Run by the build lane on `pq/w2b`.

```
cargo test --locked -p chio-did
cargo test --locked -p chio-did --features fuzz
cargo clippy --locked -p chio-did --all-targets --features fuzz -- -D warnings
python3 scripts/check-pq-cutover-frontier.py validate
```

Must print nothing:

```
git grep -niE 'ed25519|0xed, *0x01|SigningAlgorithm|PublicKey::from_hex|bs58|resolve_did_chio|public_key_multibase' HEAD -- crates/trust/chio-did
git grep -n $'\xe2\x80\x94' HEAD -- crates/trust/chio-did
```


The frontier workflow is green with the `chio-did` row.

## 9. Unverified, held and blocked

**Held for the lead: the DID document cannot carry ML-DSA-87 under the type it uses, and the obvious replacement is not standard yet.**

- `Ed25519VerificationKey2020` is an Ed25519-only type; there is no ML-DSA form of it.
- `Multikey` (W3C Controlled Identifiers 1.0, section 2.2.2 [W]) defines public-key headers for P-256, P-384, Ed25519, BLS12-381 G2 and SM2 only, requires the base58btc `z` prefix for those, and says implementations "will raise errors in the event of a Multikey header value that is not in the public key header table"; other specifications "MAY define additional header values". The multicodec code `mldsa-87-pub` 0x1212 exists with status draft (WS4 line 302 [W, by WS4]), and WS4's `u` (base64url) form follows a W3C quantum-resistant draft, not the Recommendation. So a `Multikey` with an ML-DSA-87 key is not conformant today.
- Options:
  - (a) `JsonWebKey` verification method with `publicKeyJwk` an AKP JWK (`kty` `AKP`, `alg` `ML-DSA-87`, `pub` base64url), the same JOSE form master plan 5.4 adopts for Chio JWTs ("RFC 9964 JOSE (`AKP`, `ML-DSA-87`, `kid` = `KeyId`)"). Standards-track if that RFC is final [U: the RFC's status and the CID 1.0 `JsonWebKey` text were not read]. Author's recommendation: one external key form for JWTs and DIDs.
  - (b) `Multikey` with header `varint(0x1212)` and the `u` encoding, as WS4 proposed, accepting draft status (WS4 Q9 recommended accepting it); non-conformant to CID 1.0 until a specification defines the header.
  - (c) No document at all: delete `DidDocument` and the CLI's document output; `did:chio` is used only as an identifier inside Chio artifacts, and outside consumers use the `keys` side table.
- Until ruled, part B is not written and `chio-cli did.rs` (wave 6) has no document to print.

**Blocked on the role table:** nothing. The crate signs and verifies nothing.

**Not verified:**

- Nothing was compiled.
- Whether `KeyResolver` is object-safe as w1b declares it (`fn resolve(&self, id: &KeyId) -> Option<PublicKey>` looks object-safe) and exported from `chio_core_types::crypto` on the branch (w1b is not on origin yet).
- Whether any spec schema validates a `DidDocument` (the A3 site map counts 10 `didChio`, 2 `didChioAnyCase`, 1 `didChioKeyFragment` sites; their files were not opened).
- Whether `DID_CHIO_METHOD.md` states the method's resolution rule in a way that wave 9 must rewrite beyond the identifier (not opened).
- Whether a DID Core resolver contract (a DID must resolve to a document) is a requirement Chio claims anywhere; option (c) drops it.
- No em dash in this file (checked with the grep in section 8).

## Lead rulings applied (2026-12-12)

- **Part A goes now** (key id only, keys through `KeyResolver`, no Ed25519).
- **Part B, option (a).** The verification method is `JsonWebKey` with `kty` `AKP` and `alg` `ML-DSA-87`, per draft-ietf-cose-dilithium (revision 11 went to the RFC Editor in November 2025; the datatracker reports it published as RFC 9964, not confirmed by the steward). The worker confirms the published document and cites its exact number or revision in the crate docs and spec text. Chio's resolver reads only this form and refuses any other verification method type. External resolvers are boundary register row 23: one that does not know `AKP` fails closed. Tests: `did_document_verification_method_is_akp_ml_dsa_87`, `did_document_with_another_key_type_is_refused`, and a vector whose public key round-trips through the `pub` member.

## Steward read (2026-12-12), against the review bar

Read in full. Part A accepted and released. Review bar: (1) domain separation comes from `KeyId`'s label and kind constant, so a seal key and an ML-DSA key cannot share an id; (2) identity is the `KeyId`, never key or signature bytes; (3) not applicable, nothing is signed; (4) nothing secret is handled; (5) every resolution failure is an error; (7) `BoundDid` is the verified type and only `resolve` builds it, and no API returns a key from the identifier alone, which makes the unverified state unusable by construction; (8) the key used is the key that was checked; (9) an old key-bearing DID parses as a `KeyId` that no resolver knows and is refused, a SHA-256 preimage away from any collision.

Two additions for part A:

- Negative test `seal_key_did_does_not_resolve` (a `KeySet` holding a seal key whose id equals the DID's: `Unresolved`), for decision 3, which today has no test.
- `resolve_refuses_a_resolver_that_returns_another_key` must use a key whose id differs, and a second case where the resolver returns a key whose bytes differ but which claims the right id through `from_bytes_with_id`, if that constructor exists on the branch; the check is `key.id()` recomputed, not a carried id.

Part B (lead ruling: option (a), AKP JWK) adds: the document is built only from a `BoundDid`; a negative test that a JWK with any `alg` other than `ML-DSA-87`, any `kty` other than `AKP`, or a `pub` of the wrong length is refused by Chio's own reader; and the fuzz target returns with the JWK path.
