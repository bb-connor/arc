# A8a: capability by reference, shared core and `chio-tower`

Card 1 of 4 for master plan item A8 "capability-by-reference transport". Order: this card, then `a8a-2-capability-by-reference-sidecar.md`, then `a8a-3-capability-by-reference-sdks.md`.

## 1. Goal

`chio-http-core` owns one implementation of capability handles: a random 32-byte handle, stored only as a SHA-256 hash, bound to the caller that presented the token. Every presentation proves possession of the capability's subject key. The handle then binds to the presenting connection's mTLS peer certificate when there is one, and otherwise to the subject key, which must be proven again on every use. A caller that cannot prove the subject key cannot present. `chio-tower` serves `POST /v1/capabilities/present`, reads a handle (never a token) from `X-Chio-Capability`, and no longer reads the `chio_capability` query parameter. Nothing in this card depends on ML-DSA; it lands green on main with today's Ed25519 tokens.

## 2. Branch

`pq/a8a`, from `main`.

## 3. Files and crates

All paths checked on arc `origin/main` at `2949907fc5`.

### `chio-http-core` (`crates/platform/chio-http-core`)

No new dependency. `hex`, `sha2`, `subtle`, `thiserror`, `serde`, `chio-kernel` and `chio-core-types` are already in `Cargo.toml`. Do not edit `Cargo.toml` or `Cargo.lock`.

**New file `src/capability_handle.rs`.** Complete public surface:

```rust
use std::sync::Arc;
use chio_core_types::rng::Rng;
use crate::CallerIdentity;

/// Header that carries a capability handle. Lower case, as `http` stores it.
pub const CAPABILITY_HANDLE_HEADER: &str = "x-chio-capability";
/// Wire label. A handle is this label followed by 64 lowercase hex characters.
pub const CAPABILITY_HANDLE_LABEL: &str = "caph1.";
pub const CAPABILITY_HANDLE_BYTES: usize = 32;
/// 6 label bytes plus 64 hex characters.
pub const CAPABILITY_HANDLE_WIRE_LEN: usize = 70;
/// Default and largest handle lifetime.
pub const MAX_CAPABILITY_HANDLE_TTL_SECS: u64 = 900;
pub const DEFAULT_CAPABILITY_HANDLE_TTL_SECS: u64 = MAX_CAPABILITY_HANDLE_TTL_SECS;
/// Smallest lifetime an operator may configure.
pub const MIN_CAPABILITY_HANDLE_TTL_SECS: u64 = 30;
pub const DEFAULT_CAPABILITY_HANDLE_CAPACITY: usize = 65_536;
pub const DEFAULT_CAPABILITY_HANDLES_PER_BINDING: usize = 64;
/// Largest request body `POST /v1/capabilities/present` accepts: the envelope,
/// one token of at most `MAX_CAPABILITY_BYTES`, and room for the `keys` table the
/// cutover adds.
pub const MAX_PRESENTED_CAPABILITY_BYTES: usize = 2 * crate::input::MAX_CAPABILITY_BYTES;

/// Body of `POST /v1/capabilities/present`.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityPresentationRequest {
    /// The capability token JSON, as a string. The subject proof signs the
    /// SHA-256 of the UTF-8 bytes of this string (a8i-2).
    pub capability: String,
    /// The subject proof (a8i-2 `caller_proof` string). Required: a body
    /// without it does not decode.
    pub caller_proof: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CapabilityHandleError {
    #[error("capability presentation requires a verified caller identity")]
    Unauthenticated,
    #[error("capability handle is malformed")]
    Malformed,
    #[error("capability handle is unknown, expired or bound to another caller")]
    Unknown,
    #[error("capability handle store is full")]
    StoreFull,
    #[error("caller holds too many live capability handles")]
    BindingQuotaExceeded,
    #[error("entropy source failed: {0}")]
    Entropy(&'static str),
    #[error("capability handle store failed: {0}")]
    Store(String),
}

/// SHA-256 over the domain tag and the binding input: the mTLS peer
/// certificate fingerprint when there is one, else the proven subject key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CapabilityHandleBinding([u8; 32]);

impl CapabilityHandleBinding {
    /// The binding for a presenting caller. Requires a subject proof.
    pub fn for_presentation(caller: &CallerIdentity) -> Result<Self, CapabilityHandleError>;
    /// The binding a later request can claim. `None` when the caller has
    /// neither an mTLS peer nor a subject proof.
    pub fn for_use(caller: &CallerIdentity) -> Option<Self>;
    pub fn as_bytes(&self) -> &[u8; 32];
}

#[derive(Clone)]
pub struct CapabilityHandleRecord {
    pub handle_hash: [u8; 32],
    pub binding: CapabilityHandleBinding,
    pub token_json: Arc<str>,
    pub capability_id: String,
    /// `capability.subject` of the stored token.
    pub subject: chio_core_types::crypto::PublicKey,
    pub expires_at: u64,
}

pub trait CapabilityHandleStore: Send + Sync {
    /// Drops records with `expires_at <= now`, then inserts. Fails closed with
    /// `StoreFull` or `BindingQuotaExceeded`; never evicts a live record.
    fn insert(&self, record: CapabilityHandleRecord, now: u64) -> Result<(), CapabilityHandleError>;
    /// Returns the record only while `expires_at > now`.
    fn get(&self, handle_hash: &[u8; 32], now: u64)
        -> Result<Option<CapabilityHandleRecord>, CapabilityHandleError>;
    /// The subject of a record for `capability_id` with `expires_at > now`, if any.
    /// Used by a8i-2 to accept a proof only for a capability presented here.
    fn subject_of(&self, capability_id: &str, now: u64)
        -> Result<Option<chio_core_types::crypto::PublicKey>, CapabilityHandleError>;
}

pub struct InMemoryCapabilityHandleStore { /* Mutex<HashMap<[u8; 32], CapabilityHandleRecord>>, capacity, per_binding */ }

impl InMemoryCapabilityHandleStore {
    pub fn new(capacity: usize, per_binding: usize) -> Self;
}
impl Default for InMemoryCapabilityHandleStore { /* the two DEFAULT_ constants */ }

/// What `POST /v1/capabilities/present` returns. Serializes as
/// `{"handle": "...", "capability_id": "...", "expires_at": 1234}`.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct PresentedCapabilityHandle {
    pub handle: String,
    pub capability_id: String,
    pub expires_at: u64,
}

#[derive(Clone)]
pub struct CapabilityHandleRegistry { /* store: Arc<dyn CapabilityHandleStore>, rng: Arc<dyn Rng + Send + Sync>, ttl_secs: u64 */ }

impl CapabilityHandleRegistry {
    pub fn new(
        store: Arc<dyn CapabilityHandleStore>,
        rng: Arc<dyn Rng + Send + Sync>,
        ttl_secs: u64,
    ) -> Result<Self, CapabilityHandleError>;
    /// `InMemoryCapabilityHandleStore::default()`, `chio_kernel::rng::OsEntropyRng`, default TTL.
    pub fn in_memory() -> Self;
    /// Stores an already validated token. Callers outside this crate use
    /// `HttpAuthority::present_capability`, which validates first.
    pub fn present(
        &self,
        caller: &CallerIdentity,
        token_json: &str,
        capability_id: &str,
        subject: &chio_core_types::crypto::PublicKey,
        token_expires_at: u64,
        now: u64,
    ) -> Result<PresentedCapabilityHandle, CapabilityHandleError>;
    pub fn resolve(
        &self,
        caller: &CallerIdentity,
        wire_handle: &str,
        now: u64,
    ) -> Result<Arc<str>, CapabilityHandleError>;
}
```

`subject_of` in `InMemoryCapabilityHandleStore`: keep a second map under the same mutex, `HashMap<String, Vec<[u8; 32]>>` from capability id to handle hashes, updated on insert and when expired records are dropped, so the lookup does not scan the store. Return the subject of the first entry whose record has `expires_at > now`.

**The lookup a8i-2 needs.** a8i-2 defines `chio_http_core::PresentedCapabilities` and accepts a proof outside presentation only for a capability that was presented to this process and still has a live handle. This card implements it:

```rust
impl crate::PresentedCapabilities for CapabilityHandleRegistry {
    fn presented_subject(&self, capability_id: &str, now: u64)
        -> Result<Option<chio_core_types::crypto::PublicKey>, crate::PresentedCapabilityError> {
        self.store.subject_of(capability_id, now).map_err(|_| crate::PresentedCapabilityError)
    }
}
```

and gives it to the authority. Where an adapter builds through `HttpAuthorityBuilder`, it calls a8i-2's `presented_capabilities(registry.clone())`. `HttpAuthority::new` and `new_ephemeral` (`authority.rs:465`, `479`) take no builder; for those a8i-2 also defines `HttpAuthority::with_presented_capabilities(self, Arc<dyn PresentedCapabilities>) -> Self` (confirmed by its author 2026-12-11). This card calls both and defines neither.

Until an adapter passes the registry, a8i-2 refuses every proof handle (`ProofUnavailable`).

Rules the implementation must follow:

- Handle bytes come from `Rng::fill_bytes` on a `[u8; 32]`. An entropy error is `CapabilityHandleError::Entropy`. No fallback source.
- Wire form: `caph1.` plus `hex::encode(bytes)`. Parsing accepts exactly 70 bytes, the exact label, and 64 characters from `0-9a-f`. Anything else is `Malformed`. A bare 64-hex string (a content hash) is `Malformed`.
- Stored key: `SHA-256(b"chio.capability-handle.v1\0" || handle_bytes)`. The raw handle is never stored and never logged. `PresentedCapabilityHandle` and `CapabilityHandleRecord` get hand-written `Debug` impls that print `handle: "<redacted>"` and omit `token_json`.
- **Verified source (ruled 2026-12-11).** A handle binds to a verified source of the caller and to nothing else; which part of the source is set by the binding rule below. The type is final and comes from `a8i-1a-verified-caller-type.md` and `a8i-2-subject-proof.md` (read "Interface for consumers" at the top of a8i-1): `caller.verified_source() -> Option<&VerifiedCallerSource>` with the cases `MtlsPeer { fingerprint }`, `SubjectProof { subject_key }` and `MtlsPeerAndSubjectProof { fingerprint, subject_key }`. No code outside `chio-http-core` can build one, and a deserialized `CallerIdentity` is always unverified. The adapter (tower service, proxy handler, sidecar handler) calls `HttpAuthority::authenticate_caller` once per request and passes the returned caller to `present_capability` and `resolve_capability_handle`; those two verify nothing themselves and never call `authenticate_caller`.
- **Binding (lead ruling 2026-12-12, which replaces "both present binds both").** The binding input is a two-case value, private to `capability_handle.rs`:

  ```rust
  #[derive(serde::Serialize)]
  #[serde(tag = "kind", content = "value", rename_all = "snake_case")]
  enum BindingInput<'a> {
      MtlsPeer(&'a /* the fingerprint type of VerifiedCallerSource::MtlsPeer */),
      SubjectKey(&'a chio_core_types::crypto::PublicKey),
  }
  ```

  Binding: `SHA-256(b"chio.capability-handle-binding.v2\0" || canonical_json_bytes(&input))`, using `chio_core_types::canonical::canonical_json_bytes` (re-exported at `src/lib.rs:95`). The tag makes a fingerprint and a key with the same bytes hash differently. `subject`, `tenant`, `agent_id` and `auth_method` are not part of the binding. A bearer token, API key or cookie never binds, whatever a custom extractor sets (confirmed 2026-12-11): a handle bound to a claim nobody verified would be a bearer token with extra steps.
- **Every presentation proves the subject key.** `for_presentation` returns `Unauthenticated` unless `caller.verified` is `true` and the verified source carries a subject proof (`SubjectProof` or `MtlsPeerAndSubjectProof`). A caller whose only source is `MtlsPeer` cannot present. `present` also requires `subject_key.key() == &capability.subject`; otherwise it returns `Unauthenticated`. a8i-2 separately refuses a proof whose `capability_id` is not the presented token's id. These checks run before any entropy is drawn. This card adds no proof parsing or verification of its own.
- **What the handle binds to.** `for_presentation` returns the binding of `MtlsPeer(fingerprint)` when the presenting caller's source is `MtlsPeerAndSubjectProof`, and of `SubjectKey(subject_key)` when it is `SubjectProof`. With an mTLS peer the subject key is not part of the binding: possession was proven once, at presentation, and mutual TLS carries the binding from then on.
- **What a later request can claim.** `for_use` returns the binding of `MtlsPeer(fingerprint)` when the caller's source is `MtlsPeer` or `MtlsPeerAndSubjectProof` (a proof on that request is neither required nor part of the comparison), the binding of `SubjectKey(subject_key)` when it is `SubjectProof`, and `None` otherwise.
- **Consequences, which the README and the spec text must state.**
  - A handle presented over mutual TLS resolves on any request from the same peer certificate, with or without a proof. It does not resolve on a connection without that certificate, even with a valid proof under the subject key, and it does not resolve for another certificate.
  - A handle presented without mutual TLS needs a fresh proof under the subject key on every use (a proof is single use, a8i-2). It does not resolve by certificate alone: a request from an mTLS peer with no proof claims the certificate binding, which is not the stored one. A request from an mTLS peer that also carries a proof claims the certificate binding as well, so such a handle is usable only from callers with no mTLS peer.
  - On a use that resolves by subject key, the proof's `capability_id` must be the id of the token the handle resolves to (the `capability_id` returned by `present`); pass the caller's proof to `validate_capability_token` the way `prepare` does after a8i-2.
  - A deployment whose callers cannot make a subject proof cannot present a capability, and every request that needs one is denied. Mutual TLS alone is not enough to present. The sources come only from `authenticate_caller` (a8i-1 for mTLS, a8i-2 for the proof). No default is changed in this card to make presentation easier.
- **Lifetime (ruled 2026-12-11).** A handle lives for `min(token expiry, configured value)`. An operator can only lower the value: `CapabilityHandleRegistry::new` returns `CapabilityHandleError::InvalidTtl` unless `MIN_CAPABILITY_HANDLE_TTL_SECS <= ttl_secs <= MAX_CAPABILITY_HANDLE_TTL_SECS` (30 to 900). Add the variant `#[error("capability handle lifetime must be 30 to 900 seconds")] InvalidTtl` to `CapabilityHandleError`. `chio-tower` passes the value through its evaluator constructor; `chio-api-protect` takes it from configuration (card 2). There is no way to raise it and no per-request lifetime.
- `present`: derive the binding with `for_presentation`, draw the handle, compute `expires_at = min(token_expires_at, now + ttl_secs)`. If `expires_at <= now` return `Unknown`. Insert, then return the wire handle.
- `resolve`: parse the wire form, hash, `get`, then compare the stored binding with `for_use(caller)` using `subtle::ConstantTimeEq`. A missing record, an expired record, a binding mismatch and a caller for which `for_use` is `None` all return `Unknown`, so the error is not an oracle.
- **Replay authority (ruled 2026-12-11).** A proof names the deployment's replay authority. It is client configuration, required, with no default (a8i-2, `proof_replay_authority`); the server also publishes it at `GET /v1/proofs/authority`. The presentation answer does not carry it: `PresentedCapabilityHandle` has the three members shown above and no more.
- A handle is reusable until it expires. Presenting the same token twice gives two different handles.
- No `unwrap`, `expect` or `panic!` outside `#[cfg(test)]`. A poisoned mutex maps to `CapabilityHandleError::Store`.

**`src/routes.rs`.** Add next to the other path constants (`EVALUATE_PLAN_PATH` is at line 42):

```rust
/// Capability presentation endpoint. The request body is a
/// `CapabilityPresentationRequest`; the response is a `PresentedCapabilityHandle`.
pub const CAPABILITY_PRESENT_PATH: &str = "/v1/capabilities/present";
```

**`src/authority.rs`.** Add to `impl HttpAuthority` (the block that holds `prepare` at line 715). `HttpAuthorityInput` and `prepare` do not change; `presented_capability` stays the token JSON.

```rust
#[derive(Debug, thiserror::Error)]
pub enum CapabilityPresentError {
    #[error(transparent)]
    Handle(#[from] crate::capability_handle::CapabilityHandleError),
    #[error("capability token rejected: {0}")]
    Rejected(String),
    #[error("HTTP authority clock rejected the operation: {0}")]
    Clock(#[from] chio_security_types::clock::ClockError),
    #[error("revocation lookup failed: {0}")]
    Revocation(String),
    #[error("capability presentation body is malformed")]
    Malformed,
}

/// A presentation body whose token passed step 1. Fields are private; no
/// public constructor.
pub struct CheckedCapabilityPresentation { /* token_json: String, token: CapabilityToken, caller_proof: String, now: u64 */ }

impl CheckedCapabilityPresentation {
    pub fn capability_id(&self) -> &str;
    pub fn subject(&self) -> &chio_core_types::crypto::PublicKey;
    pub fn caller_proof(&self) -> &str;
    /// Lowercase hex SHA-256 of the UTF-8 bytes of the `capability` string:
    /// the `body_sha256` of the proof binding (a8i-2).
    pub fn capability_sha256(&self) -> String;
}

impl HttpAuthority {
    /// Step 1 of presentation. Decodes the body and validates the token exactly
    /// as `prepare` validates a presented capability with no requested tool
    /// (issuer, signature, time, revocation). Verifies no proof and stores nothing.
    pub fn check_capability_presentation(
        &self,
        body: &[u8],
    ) -> Result<CheckedCapabilityPresentation, CapabilityPresentError>;

    /// Step 3 of presentation. Stores the checked token for `caller` and returns a handle.
    pub fn present_capability(
        &self,
        registry: &CapabilityHandleRegistry,
        caller: &CallerIdentity,
        checked: CheckedCapabilityPresentation,
    ) -> Result<PresentedCapabilityHandle, CapabilityPresentError>;

    /// Returns the stored token JSON for a handle presented by `caller`.
    pub fn resolve_capability_handle(
        &self,
        registry: &CapabilityHandleRegistry,
        caller: &CallerIdentity,
        wire_handle: &str,
    ) -> Result<std::sync::Arc<str>, CapabilityPresentError>;
}
```

**Presentation is three steps, in this order (a8i-2, "A capability comes first").** Every handler (tower here, the two in card 2) does:

1. `let checked = authority.check_capability_presentation(body)?`. Body: decode `CapabilityPresentationRequest` with `crate::input::decode(body, MAX_PRESENTED_CAPABILITY_BYTES)` (failure is `Malformed`), read `now` the way `prepare` does (`self.kernel.authority_clock_reading()?.unix_millis().as_secs()`), call the private `validate_capability_token(&request.capability, self.trusted_capability_issuers(), None, None, now)` (line 1359) and map its error to `Rejected(reason.to_string())`, call the private `presented_capability_revocation(&token, &|id| self.kernel.is_capability_revoked(id)...)` (line 1256) and map `Ok(Some(reason))` to `Rejected` and `Err(reason)` to `Revocation`.
2. `let caller = authority.authenticate_caller(caller, CallerEvidence::new(tls_peer, carrier, ProofRequest { method: HttpMethod::Post, path: CAPABILITY_PRESENT_PATH, query: &empty, body_sha256: Some(&checked.capability_sha256()) }))`, where `carrier` is `Some(ProofCarrier::InlineWithCapability { proof: checked.caller_proof(), capability_id: checked.capability_id(), subject: checked.subject() })`. The carrier is never `None` on this route: the proof is a required member, with or without a TLS peer. A failure is a8i-2's `401`. A presentation request with a query string is refused with `400` before step 1.
3. `authority.present_capability(&registry, &caller, checked)`: reject a caller whose verified source carries no subject proof (`Handle(Unauthenticated)`; this includes an mTLS peer with no proof, which cannot occur after step 2 but is checked again here), then `registry.present(&caller, &token_json, &token.id, &token.subject, token.expires_at, now)`.

Step 1 comes before step 2 so that no proof is verified and no nonce is stored for a token that no trusted issuer signed. An `x-chio-proof-handle` header on a presentation request is ignored: presenting a capability never uses a proof handle, because a proof handle can only be obtained for a capability that is already presented. `resolve_capability_handle` reads `now` the same way and calls `registry.resolve`.

**Request shape and keys.**

- On `origin/main` a capability reaches `validate_capability_token` (`authority.rs:1359`) as bare token JSON. The token is self-contained: it embeds the issuer key and the subject key, the issuer must be one of the pinned `trusted_issuers` (line 1369), and the signature is checked with the embedded key (`verify_integrity_embedded_key`, line 1373). There is no side table of keys anywhere on this path. A token with an `attenuation_proof` is refused (line 1379), and the delegation chain is read only for revocation by id (line 1261), so no delegation key is needed either.
- This card makes the presentation body an envelope: `{"capability": "<token JSON string>", "caller_proof": "<proof>"}`. `capability` is a string, not an object, so that the bytes the subject proof signs are exactly the bytes the server validates, with no re-serialization on either side. `caller_proof` is required for every caller, including one on mutual TLS; a body without it is `Malformed` (`400`). `MAX_CAPABILITY_BYTES` applies to the `capability` string inside `validate_capability_token`; `MAX_PRESENTED_CAPABILITY_BYTES` (128 KiB) holds one token with JSON string escaping, one proof of at most 16 KiB before encoding (a8i-2 `MAX_HTTP_PROOF_BYTES`), and the later `keys` table.
- Where the keys come from under this card: the issuer key and the subject key from the token itself, the issuer checked against the pinned list; the proof key from the caller's verified source, compared with the token's subject; the certificate fingerprint, when there is one, from the connection. Nothing else.
- Why an envelope now: after the cutover a token carries key ids, and the full subject key (and any delegation keys, if the HTTP path ever accepts them) must arrive beside it in the unsigned `keys` side table of master plan section 5 ("Key identity"), re-hashed on load. The cutover adds `keys` to this struct. No wave card names `CapabilityPresentationRequest` yet: `w1b-keyset-roles-seal.md` leaves the place of each `keys` table to the body freeze, and no card in `cards/` lists this struct (checked 2026-12-11). The plan steward assigns it to a wave 3 card; until a card names it, this is an open item, listed in section 9. With the envelope in place that is one new member, not a new body shape, and the proof binding (a digest of the `capability` string) is unaffected. Until then `deny_unknown_fields` refuses a body that carries `keys`: a spec sample that sends `{capability, keys}` before the cutover gets `400`.

**`src/lib.rs`.** Add `mod capability_handle;` and re-export every public item listed above, plus `CapabilityPresentError` in the existing `pub use authority::{...}` block (line 44) and `CAPABILITY_PRESENT_PATH` in the existing `pub use routes::{...}` block (line 77).

**`README.md`.** Add a "Capability handles" section under "Guarantees": the endpoint, the wire form, the binding rule in these words ("possession of the subject key is proven once, at presentation; mutual TLS then carries the binding; without mutual TLS the subject key is proven again on every use"), the four consequences above, and that a content hash never authorises.

### `chio-tower` (`crates/protocol/chio-tower`)

**`src/evaluator.rs`.**

- Add field `capability_handles: std::sync::Arc<chio_http_core::CapabilityHandleRegistry>` to `ChioEvaluator` (line 64). Initialise it with `Arc::new(CapabilityHandleRegistry::in_memory())` in `new` (line 89), `new_ephemeral` (line 102) and `ChioEvaluatorBuilder::build` (line 418); clone the `Arc` in `impl Clone for ChioEvaluator` (line 486). Add field `capability_handles: Option<Arc<CapabilityHandleRegistry>>` to `ChioEvaluatorBuilder`, set to `None` in `ChioEvaluator::builder` (line 116), with a builder method:

  ```rust
  #[must_use]
  pub fn capability_handle_registry(
      mut self,
      registry: std::sync::Arc<chio_http_core::CapabilityHandleRegistry>,
  ) -> Self
  ```

- Replace `extract_presented_capability` (lines 323-332) with a header-only reader. The `query` parameter and the `chio_capability` lookup at line 331 are deleted:

  ```rust
  fn extract_capability_handle(headers: &http::HeaderMap) -> Option<&str> {
      headers
          .get(chio_http_core::CAPABILITY_HANDLE_HEADER)
          .and_then(|value| value.to_str().ok())
  }
  ```

  `http::HeaderMap` lookups are case-insensitive, so the second `.or_else(|| headers.get("X-Chio-Capability"))` goes too. A header value that is not visible ASCII is treated as an unresolvable handle, not as "no capability": use `headers.contains_key(CAPABILITY_HANDLE_HEADER)` to tell the two apart.

- Add the fail-closed marker and rewrite `prepare` (line 177):

  ```rust
  /// Not valid token JSON. Passing it as the presented capability makes the
  /// authority sign a deny receipt for a handle that did not resolve.
  pub(crate) const UNRESOLVED_CAPABILITY_HANDLE: &str = "unresolved capability handle";

  pub(crate) fn prepare(&self, input: EvaluationInput<'_>) -> Result<PreparedEvaluation, ChioTowerError>
  ```

  Logic: no header, call `prepare_with_presented_capability(input, None)`. Header present, call `self.authority.resolve_capability_handle(&self.capability_handles, &input.caller, value)`. `Ok(token)` passes `Some(&token)`. `Err(CapabilityPresentError::Handle(_))` passes `Some(UNRESOLVED_CAPABILITY_HANDLE)`. `Err(Clock(_))` or `Err(Revocation(_))` returns `ChioTowerError` through a new `From<CapabilityPresentError>` (add variant `CapabilityPresent(String)` in `src/error.rs`), so `fail_open` handling in `service.rs` treats it like any other evaluation error.

- Add the presentation entry point used by `service.rs`:

  ```rust
  pub(crate) fn present_capability(
      &self,
      caller: CallerIdentity,
      tls_peer: Option<&chio_tls::PeerCertificate>,
      body: &[u8],
  ) -> Result<chio_http_core::PresentedCapabilityHandle, ChioTowerError>
  ```

  It runs the three steps of "Presentation is three steps" against `self.authority` and `self.capability_handles`. `caller` is the unverified extractor result; the function authenticates it in step 2.

  The three constructors also hand the registry to the authority: `HttpAuthority::new(..).with_presented_capabilities(registry.clone())` in `new`, the same in `new_ephemeral`, and `builder.presented_capabilities(registry.clone())` in `ChioEvaluatorBuilder::build` (line 400).

  `ChioEvaluator::new` and `new_ephemeral` build an authority with no replay authority, and a8i-2 adds `dpop_replay_authority` to the evaluator builder only. So an evaluator made with `new` or `new_ephemeral` refuses every proof, and because every presentation needs a proof, no capability can be presented to it at all, with or without mutual TLS. The tower tests that present with a subject proof build their evaluator through `ChioEvaluator::builder()` with a replay authority. State this in the crate README beside the presentation text.

  ```rust
  ```

**`src/request_metadata.rs`.** Delete `CHIO_CAPABILITY_QUERY_PARAM`, `DUPLICATE_QUERY_CAPABILITY_PRESENTATION`, the `has_duplicate_query_capability` field and `presented_capability_override`. `RequestMetadata` keeps `parse` and `query`. A `chio_capability` query parameter is now an ordinary parameter: it is hashed and forwarded like any other and never read as a capability.

**`src/service.rs`.**

- Remove the `presented_capability_override` match at lines 125-131; call `evaluator.prepare(evaluation_input)` directly.
- Split the bounded frame loop out of `buffer_request_body` (lines 337-405) into `async fn collect_bounded_body<B>(body: B, max: usize) -> Result<Bytes, BufferBodyError>` with the same bounds on `B`, including the `size_hint().upper()` early reject. `buffer_request_body` calls it and keeps its signature.
- In `call`, after the caller identity is extracted and before `buffer_request_body`, add the presentation branch. It never calls the inner service and ignores `fail_open`:

  ```rust
  if path == chio_http_core::CAPABILITY_PRESENT_PATH {
      return Ok(handle_capability_presentation::<ReqBody, ResBody>(&evaluator, &method, &caller, req).await);
  }
  ```

  `handle_capability_presentation` responses, all with `content-type: application/json` and `cache-control: no-store`:

  | Condition | Status | Body |
  |---|---|---|
  | Method is not `POST` | 405 | `{"error":"method_not_allowed"}` |
  | Body over `MAX_PRESENTED_CAPABILITY_BYTES` | 413 | `{"error":"capability_presentation_too_large"}` |
  | `Malformed` (empty, not UTF-8, not the envelope, unknown member, `caller_proof` missing), or the request has a query string | 400 | `{"error":"capability_presentation_malformed"}` |
  | `Rejected(_)` in step 1 (issuer, signature, time or revocation), an a8i-2 proof failure in step 2, or `Handle(Unauthenticated)` in step 3 (no subject proof, including an mTLS peer without one, or proof key is not `capability.subject`) | 401 | `{"error":"capability_presentation_refused"}` |
  | `Handle(BindingQuotaExceeded)` | 429 | `{"error":"capability_presentation_quota"}` |
  | `Handle(StoreFull)`, `Handle(Entropy)`, `Handle(Store)`, `Clock`, `Revocation` | 503 | `{"error":"capability_presentation_unavailable"}` |
  | Success | 200 | the serialized `PresentedCapabilityHandle` |

  One answer for three causes (ruled 2026-12-12): a token that fails validation, a proof that fails and a caller with no verified source all get the same status, the same body and the same headers, so a holder of token bytes and no key cannot use this route to learn whether a token is valid and unrevoked. The handler does not pass through a8i-2's `chio_caller_proof_refused` body on this route. The order of the three steps is unchanged: the token is checked first, so a forged token spends no proof nonce. Which of the three causes it was is logged with `tracing::warn!` (cause and capability id only, never the token, the proof or a handle) and is not echoed in the body. The handle is never logged. The request body is an envelope, `CapabilityPresentationRequest`: `{"capability": "<token JSON string>", "caller_proof": "<proof>"}`. The handler passes the unverified caller and the body to `evaluator.present_capability`; it does not use the caller that a8i-2's code in `call` authenticated for ordinary requests, because that authentication has no inline proof. See "Request shape and keys" below. Presentation signs no receipt: it performs no protected effect, and every later use of the handle is receipted by the existing path.

**`src/error.rs`.** Add `CapabilityPresent(String)` to `ChioTowerError` and `impl From<chio_http_core::CapabilityPresentError>`.

**`README.md`.** Under "Guarantees", state: unsafe methods need a handle in `X-Chio-Capability`, handles come from `POST /v1/capabilities/present`, the path is reserved by the middleware, query parameters never carry a capability.

**`tests/axum_integration.rs`, `tests/tonic_integration.rs`.** Every request that sets `x-chio-capability` to token JSON (axum line 238; tonic lines 118, 164, 216) first presents the token with `POST /v1/capabilities/present`, then sends the returned handle. The presentation body carries `caller_proof`, built with `chio_http_core::caller_proof::sign_http_proof` under the test capability's subject key over `POST`, `/v1/capabilities/present`, no query and the SHA-256 of the `capability` string. Every later request that uses the capability handle first posts a fresh proof for that request to `POST /v1/proofs/present` and sends the returned `x-chio-proof-handle` (a8i-2). A caller with no verified source cannot present. Unit tests in `chio-http-core` that need an mTLS caller use `verified_mtls_caller_for_tests` (a8i-1, `test-util` feature, dev-dependencies only).

### Spec

**`spec/HTTP-SUBSTRATE.md`.** Replace the unsafe-methods bullet at lines 482-484 and add a subsection "6.1 Capability presentation" that states, normatively: the endpoint and method; the request body is the envelope `{"capability": "<token JSON string>", "caller_proof": "<proof>"}`, both members required, with no other member before the cutover; the order token check, then proof, then handle; the size cap; response fields; the `caph1.` wire form; the handle is 32 random bytes and the server stores only its SHA-256 hash; every presentation MUST carry a proof of possession under the capability's subject key, and a presentation without one MUST be refused, with or without mutual TLS; possession of the subject key is proven once, at presentation, and mutual TLS then carries the binding: a handle presented over mutual TLS is bound to the peer certificate only, resolves for that certificate with or without a later proof, and MUST NOT resolve without that certificate even with a valid proof; a handle presented without mutual TLS is bound to the subject key, MUST be accompanied by a fresh proof on every use, and MUST NOT resolve by certificate alone; lifetime is the smaller of token expiry and 900 seconds; a content hash, token id or token JSON in `X-Chio-Capability` MUST be denied; a capability MUST NOT be read from a query parameter; a server MUST answer a rejected token, a failed proof and a caller with no verified source with the same status, body and headers (`401`, `{"error":"capability_presentation_refused"}`) and MUST NOT disclose which it was to the caller; the status table above.

## 4. Plan corrections that apply

- Section 5.2, "Capability over HTTP": random 32-byte handle, stored hashed, valid only for the verified source that presented it. The master plan's words are "authenticated session or mTLS identity"; by rulings of 2026-12-11 and 2026-12-12 that means: the subject key is proven at every presentation, and the handle binds to the mTLS peer certificate when there is one, else to the subject key; nothing weaker, so a bearer session never binds (section 3); a content hash may identify a token and never authorises one; the query fallback at `chio-tower/src/evaluator.rs:331` is deleted.
- Section 12, row `ws5-sdks-spec-vectors.md`: "`X-Chio-Capability` carries a bound random handle, not a content hash." The content-hash design in the workstream file is void.
- Section 5 hash rule: SHA-256 for identifiers and digests outside the signing wrapper. Both hashes in this card are SHA-256.
- Section 8 negative vectors: "a content hash presented as a capability handle" is covered by the tests below.
- Section 6: Phase A items are green PRs on main and do not depend on ML-DSA.

## 5. Dependencies and overlaps

- **Dependency chain (as ruled, from a8i-2 section 5).** To `main` in this order: a7a, `a8i-1a-verified-caller-type.md`, `a8h-sidecar-evaluate-auth.md`, `a8i-2-subject-proof.md`, then `a8a-capability-by-reference.md`, alone. `a8i-1b-mtls-listener-wiring.md` gives listeners the mTLS source and follows the TLS joint merge (a7c, a7d, a7e, a7f, a7h); a8a does not wait for it, and until it lands the only source a deployment can use is the subject proof. Then `pq/a8a-joint` (a8a-2, a8a-6, a8a-3a to 3d) branches from `main` and merges as one. `a8a-5-envoy-ext-authz-capability-header.md` merges alone any time after a8a. `a8a-4-capability-lambda-extension.md` has no dependency.
- **Merges alone, before the joint merge (ruled 2026-12-11).** This card changes `chio-http-core` (new API only; `HttpAuthorityInput` and `prepare` are unchanged) and `chio-tower` (header carries a handle, query lookup deleted), and rewrites `chio-tower`'s own tests. `main` stays green with it alone: a search of `crates`, `sdks`, `examples`, `deploy` and `docs/sdk` on `origin/main` found no crate, SDK, driver or example that sends a capability to a `chio-tower` service (the only mentions outside the crate are comments, a metrics probe in `crates/products/chio-cli/src/doctor/kernel_runtime.rs`, and one guard name string). The SDKs and examples talk to `chio-api-protect`, which this card does not change. `a8a-2` and the four `a8a-3` cards then land together on `pq/a8a-joint`, which branches from `main` after this card. If the build lane finds a consumer this search missed, this card joins the joint merge: stop and tell the plan steward.
- `a8i-1a-verified-caller-type.md` and `a8i-2-subject-proof.md` (WS4) must merge first. a8i-1 defines the type and the mTLS source; a8i-2 adds the proof source, which this card's tests use. `crates/platform/chio-http-core/src/authority.rs` is shared with a8i-2: whichever merges second adds the proof argument at the other's `validate_capability_token` call site.
- `a8a-2-capability-by-reference-sidecar.md` and `a8a-3-capability-by-reference-sdks.md` build on the `chio-http-core` API added here and must merge after this card.
- `crates/platform/chio-http-core/src/authority.rs` is also edited by the suite cutover cards (issuer keys become `KeyId`). This card adds two methods and one error enum and changes no existing line; the cutover card owns everything else in the file.
- `spec/HTTP-SUBSTRATE.md`: this card owns section 6 only. The WS5 spec rewrite card owns the rest.
- `crates/protocol/chio-tower/**`: this card owns every file in the crate for Phase A.
- Other A8 items (opaque OAuth handles, entropy fixes, Solana deletion, `webauthn-rs`) share no file with this card.

## 6. Must not change

- `HttpAuthorityInput`, `HttpAuthority::prepare`, `validate_presented_capability` and `validate_capability_token`: signatures and behaviour stay. `chio-api-protect` must compile untouched.
- Token validation on use: every request still validates the resolved token (trusted issuer, signature, time, revocation, scope). A handle caches nothing but the token bytes.
- Safe methods stay session-allowed without a capability. Deny receipts for unsafe methods without a capability stay as they are.
- Receipt formats, `x-chio-receipt-id`, the 413 transport-deny path and `DEFAULT_MAX_BODY_BYTES`.
- `IdentityExtractor` and `extract_identity`.
- No schema file, generated file, vector, manifest or baseline changes.
- `chio-api-protect`, `chio-envoy-ext-authz` and every SDK keep their current behaviour until cards 2 and 3.

## 7. Tests

Add in `crates/platform/chio-http-core/src/capability_handle.rs` (`#[cfg(test)] mod tests`, with a deterministic test `Rng`):

- `handle_wire_form_is_label_plus_64_hex`
- `store_keeps_only_the_handle_hash`
- `resolve_returns_token_for_presenting_caller`
- `resolve_rejects_a_different_subject_proof_key`
- `resolve_rejects_a_different_mtls_fingerprint`
- `anonymous_caller_cannot_present`
- `verified_flag_without_a_source_cannot_present`
- `bearer_only_caller_cannot_present`
- `caller_without_a_source_cannot_resolve_a_handle`
- `subject_proof_handle_is_unknown_on_a_request_without_a_proof`
- `mtls_peer_without_a_proof_cannot_present`
- `subject_proof_key_other_than_capability_subject_cannot_present`
- `presentation_with_mtls_peer_binds_the_certificate_only`
- `certificate_bound_handle_resolves_on_the_same_peer_without_a_proof`
- `certificate_bound_handle_resolves_on_the_same_peer_with_a_proof`
- `certificate_bound_handle_is_unknown_on_another_peer`
- `certificate_bound_handle_is_unknown_with_a_proof_and_no_peer`
- `subject_key_bound_handle_is_unknown_by_certificate_alone`
- `subject_key_bound_handle_is_unknown_from_an_mtls_peer_even_with_a_proof`
- `fingerprint_and_key_with_equal_bytes_have_different_bindings`
- `subject_proof_caller_presents_and_resolves`
- `mtls_caller_with_a_proof_presents_and_resolves`
- `unverified_present_draws_no_entropy_and_stores_nothing`
- `content_hash_presented_as_handle_is_malformed`
- `token_json_presented_as_handle_is_malformed`
- `uppercase_hex_handle_is_malformed`
- `handle_expires_at_token_expiry_when_sooner_than_ttl`
- `handle_expires_at_ttl_when_sooner_than_token_expiry`
- `registry_refuses_ttl_below_30_and_above_900`
- `registry_accepts_ttl_30_and_900`
- `presentation_body_is_an_envelope_with_capability`
- `capability_member_must_be_a_string` (an object value is `400`)
- `token_is_checked_before_the_proof` (token from an untrusted issuer with a valid proof is refused, and the same proof is then still accepted with a trusted token, so its nonce was not spent; the test asserts on the nonce, not on a status that names the cause)
- `rejected_token_failed_proof_and_no_source_get_one_answer` (an untrusted-issuer token, a revoked token, an expired token, a valid token with a bad proof, and a valid token with no source: each is `401`, and the five responses have byte-identical bodies `{"error":"capability_presentation_refused"}` and the same header names and values)
- `refusal_cause_is_logged_and_not_in_the_body` (capture the log: the cause is there; the body is the fixed one)
- `presentation_with_inline_proof_and_no_peer_binds_the_subject_key`
- `presentation_without_caller_proof_is_400` (with and without an mTLS peer)
- `presentation_proof_over_another_capability_string_is_401`
- `presentation_proof_by_a_key_that_is_not_the_subject_is_401`
- `presentation_ignores_a_proof_handle_header`
- `presentation_with_a_query_string_is_400`
- `registry_reports_the_subject_of_a_presented_capability` (`presented_subject`: `Some` while a handle is live, `None` after expiry and for an unknown id)
- `proof_for_a_capability_never_presented_is_refused` (through `POST /v1/proofs/present`: a8i-2's `401`)
- `bare_token_body_is_refused_400`
- `envelope_with_keys_member_is_refused_400`
- `envelope_over_cap_is_refused_413_and_token_over_64_kib_is_refused`
- `expired_handle_is_unknown`
- `full_store_fails_closed_without_evicting_live_handles`
- `per_binding_quota_fails_closed`
- `entropy_failure_is_an_error`
- `same_token_presented_twice_yields_distinct_handles`
- `debug_output_redacts_handle_and_token`

Add new file `crates/platform/chio-http-core/tests/capability_handle.rs` (uses `HttpAuthority::new_ephemeral`):

- `present_capability_rejects_untrusted_issuer`
- `present_capability_rejects_expired_token`
- `present_capability_rejects_revoked_token`
- `presented_handle_resolves_and_authorizes_an_unsafe_method`
- `token_revoked_after_presentation_is_denied_on_use`

Add in `crates/protocol/chio-tower/src/service.rs` tests:

- `service_presents_capability_and_allows_post_with_handle`
- `service_denies_post_with_raw_token_in_header`
- `service_denies_post_with_content_hash_in_header`
- `service_denies_handle_presented_by_another_credential`
- `service_ignores_chio_capability_query_parameter`
- `present_requires_authenticated_caller`
- `present_refuses_caller_with_no_verified_source`
- `present_with_mtls_and_no_proof_is_refused` (the uniform `401` when the member is present and empty or invalid; `400` when it is missing)
- `present_with_mtls_and_a_proof_succeeds_and_later_requests_need_no_proof`
- `handle_bound_to_certificate_a_is_refused_on_certificate_b`
- `present_succeeds_with_subject_proof_source`
- `handle_use_is_denied_when_the_source_is_absent_on_a_later_request`
- `present_rejects_oversized_body_with_413`
- `present_rejects_non_post_with_405`
- `present_never_reaches_inner_service`
- `present_is_not_fail_open`

Rewrite in place (same names, new transport): `service_allows_post_with_capability` (`service.rs:626`), `evaluate_unsafe_method_allowed_with_capability` (`evaluator.rs:828`), `evaluate_invalid_capability_is_denied` (`evaluator.rs:990`), `axum_post_allowed_with_capability`, `grpc_post_allowed_with_capability`, `grpc_receipt_id_format`, `grpc_bearer_identity`.

Delete. None of these is a guarded `regression_*.rs` file; the issue is cited for the record:

- `crates/protocol/chio-tower/src/service.rs` `service_denies_duplicate_query_capability_even_when_one_value_is_valid` #2054
- `crates/protocol/chio-tower/src/request_metadata.rs` `parse_single_capability_query_has_no_override` #2054
- `crates/protocol/chio-tower/src/request_metadata.rs` `parse_duplicate_capability_query_sets_override` #2054
- `crates/protocol/chio-tower/src/request_metadata.rs` `parse_duplicate_percent_encoded_capability_key_sets_override` #2054
- `crates/protocol/chio-tower/src/request_metadata.rs` `parse_duplicate_non_capability_query_does_not_set_override` #2054

Rename `parse_absent_query_has_empty_map_and_no_override` to `parse_absent_query_has_empty_map` #2054 and add `parse_keeps_chio_capability_as_an_ordinary_parameter`.

## 8. Acceptance evidence

```
cargo check -p chio-http-core -p chio-tower -p chio-api-protect --all-targets
```
Exits 0. `chio-api-protect` is in the list to prove the shared crate change broke no dependent.

```
cargo test -p chio-http-core --lib capability_handle
cargo test -p chio-http-core --test capability_handle
cargo test -p chio-http-core
cargo test -p chio-tower
```
Each prints `test result: ok` with 0 failed.

```
cargo clippy -p chio-http-core -p chio-tower --all-targets -- -D warnings
```
Exits 0.

```
git grep -n 'chio_capability' -- crates/protocol/chio-tower/src/evaluator.rs crates/protocol/chio-tower/src/service.rs
git grep -nE 'DUPLICATE_QUERY_CAPABILITY_PRESENTATION|CHIO_CAPABILITY_QUERY_PARAM|presented_capability_override|has_duplicate_query_capability' -- crates/protocol/chio-tower
git grep -n 'X-Chio-Capability' -- crates/protocol/chio-tower/src
```
Each prints nothing. (`request_metadata.rs` keeps the string `chio_capability` only inside the test `parse_keeps_chio_capability_as_an_ordinary_parameter`.)

```
git grep -n 'CAPABILITY_PRESENT_PATH' -- crates/platform/chio-http-core/src/routes.rs crates/protocol/chio-tower/src/service.rs
```
Prints at least one line per file.

```
git grep -n "$(printf '\342\200\224')" -- crates/platform/chio-http-core/src/capability_handle.rs crates/protocol/chio-tower/src crates/protocol/chio-tower/tests
```
Prints nothing (the pattern is the UTF-8 em dash).

## 9. Unverified

- **Binding ruling of 2026-12-12.** The fingerprint type inside `VerifiedCallerSource::MtlsPeer` is a8i-1a's and was not re-read; `BindingInput` borrows it and needs it to implement `Serialize`. The matching change in a8i-2 (a presentation with an mTLS peer still needs the inline proof) is with that card's author. A capability whose grant requires a proof on every call was not traced through a certificate-bound handle used with no proof; if `validate_capability_token` refuses such a call, that is the token's own rule and stands.

- The single refusal answer hides the cause in status, body and headers. It does not equalise timing: a rejected token returns before any proof is verified. Whether that difference is measurable by a remote caller, and whether it matters, was not assessed.

- `crate::input::decode` was assumed to apply its strict rules (duplicate keys, depth) to the envelope. Not compiled.
- The names `PresentedCapabilities`, `PresentedCapabilityError`, `HttpAuthorityBuilder::presented_capabilities`, `ProofCarrier::InlineWithCapability` and `CallerEvidence::new` are as written in a8i-2 (section 3 and "What a8a must do when it merges after this card"), which was not on `origin/main` when this card was written. How the tower service obtains the connection's `chio_tls::PeerCertificate` is a8i-1b's; this card passes on whatever that card gives `call`.
- **Replay authority.** Not part of this card's answer (a8i-2, replacement ruling).
- **Proof carrier.** Presentation carries the proof inline in the body; every other request uses a8i-2's proof handle. Both are verified by a8i-2's `authenticate_caller`; this card adds no proof parsing.
- **`keys` at the cutover.** No card owns adding `keys` to `CapabilityPresentationRequest` (see "Request shape and keys"). Open with the plan steward.
- The constants (`caph1.`, 900 s, 65,536, 64 per caller) were confirmed by the plan steward on 2026-12-11.
- The a8i cards were read at their consumer interface blocks and section 3 of a8i-2; they were not on `origin/main` when this card was written, so their names are as written in those cards, not as merged.
- The per-caller limit of 64 live handles counts by binding. That is 64 per peer certificate for handles presented over mutual TLS, and 64 per subject key otherwise.
- Whether workspace lints deny `unwrap`/`expect` in non-test code was inferred from the style of the files read, not from `Cargo.toml` `[workspace.lints]`.
- `chio_kernel::rng::OsEntropyRng` and `chio_core_types::rng::Rng` were read at `crates/kernel/chio-kernel/src/rng.rs` and `crates/core/chio-core-types/src/rng.rs:10-19`; that `Rng` is usable as `dyn Rng + Send + Sync` was not compiled.
- `ClockError`'s path (`chio_security_types::clock::ClockError`) is copied from `HttpAuthorityError::Clock` at `authority.rs:163`; that `chio-tower` can name it was not compiled (it depends on `chio-security-types`).
- The exact line numbers of the tonic and axum tests' request builders beyond the header lines listed.
- gRPC clients that cannot issue a plain `POST` to the same origin were not surveyed. The tonic tests in this crate can, because the middleware answers the path before the gRPC service.
- Callers of `chio-tower` outside the crate were searched in `crates`, `examples`, `integrations`, `docs` and `sdks` by name only; no Rust crate other than `chio-cli` (doctor text) names it.
- **Verdict-matrix drivers (2026-12-12).** No a8a card owns `crates/tooling/chio-conformance/verdict_matrix/drivers/typescript/run_scenarios.ts`. Like the other HTTP drivers it sends an unsigned `{"id":"cap-<scenario>","scopes":[...]}` stand-in with no subject in `x-chio-capability` to the sidecar's `/chio/evaluate` through `ChioSidecarClient.evaluate` ([V] lines 162 and 308-320) and claims `verified: true` for the caller ([V] line 195); it holds no subject key and calls no presentation route. After a8a-2 that value resolves to nothing. Change needed: delete the stand-in and the `verified` claim, and handle scenarios that need a capability as `a8a-3c` section 3, "Conformance drivers" rules (open ruling in `a8a-3c` section 9). The plan steward assigns the file, most likely to `a8a-3a`, which owns `ChioSidecarClient`. The k8s and lambda drivers are in `a8a-3c`, the dotnet and jvm drivers in `a8a-3d`. `tests/conformance` has no driver that sends a capability.

## Applied by the plan steward's author (2026-12-12)

- Section 9: added "Verdict-matrix drivers", naming the unowned TypeScript driver and the change it needs.
