# A8a: capability by reference, shared core and `chio-tower`

Card 1 of 4 for master plan item A8 "capability-by-reference transport". Order: this card, then `a8a-2-capability-by-reference-sidecar.md`, then `a8a-3-capability-by-reference-sdks.md`.

## 1. Goal

`chio-http-core` owns one implementation of capability handles: a random 32-byte handle, stored only as a SHA-256 hash, bound to the verified source of the caller that presented the token: an mTLS peer certificate, or a proof of possession under the capability's subject key. A caller with neither cannot present and cannot use a handle. `chio-tower` serves `POST /v1/capabilities/present`, reads a handle (never a token) from `X-Chio-Capability`, and no longer reads the `chio_capability` query parameter. Nothing in this card depends on ML-DSA; it lands green on main with today's Ed25519 tokens.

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
    /// The capability token, as a JSON object.
    pub capability: serde_json::Value,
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

/// SHA-256 over the domain tag and the caller's canonical verified source.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CapabilityHandleBinding([u8; 32]);

impl CapabilityHandleBinding {
    pub fn for_caller(caller: &CallerIdentity) -> Result<Self, CapabilityHandleError>;
    pub fn as_bytes(&self) -> &[u8; 32];
}

#[derive(Clone)]
pub struct CapabilityHandleRecord {
    pub handle_hash: [u8; 32],
    pub binding: CapabilityHandleBinding,
    pub token_json: Arc<str>,
    pub capability_id: String,
    pub expires_at: u64,
}

pub trait CapabilityHandleStore: Send + Sync {
    /// Drops records with `expires_at <= now`, then inserts. Fails closed with
    /// `StoreFull` or `BindingQuotaExceeded`; never evicts a live record.
    fn insert(&self, record: CapabilityHandleRecord, now: u64) -> Result<(), CapabilityHandleError>;
    /// Returns the record only while `expires_at > now`.
    fn get(&self, handle_hash: &[u8; 32], now: u64)
        -> Result<Option<CapabilityHandleRecord>, CapabilityHandleError>;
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

Rules the implementation must follow:

- Handle bytes come from `Rng::fill_bytes` on a `[u8; 32]`. An entropy error is `CapabilityHandleError::Entropy`. No fallback source.
- Wire form: `caph1.` plus `hex::encode(bytes)`. Parsing accepts exactly 70 bytes, the exact label, and 64 characters from `0-9a-f`. Anything else is `Malformed`. A bare 64-hex string (a content hash) is `Malformed`.
- Stored key: `SHA-256(b"chio.capability-handle.v1\0" || handle_bytes)`. The raw handle is never stored and never logged. `PresentedCapabilityHandle` and `CapabilityHandleRecord` get hand-written `Debug` impls that print `handle: "<redacted>"` and omit `token_json`.
- **Verified source (ruled 2026-12-11).** A handle binds to a verified source of the caller and to nothing else. The type is final and comes from `a8i-1-verified-caller-mtls.md` and `a8i-2-subject-proof.md` (read "Interface for consumers" at the top of a8i-1): `caller.verified_source() -> Option<&VerifiedCallerSource>` with the cases `MtlsPeer { fingerprint }`, `SubjectProof { subject_key }` and `MtlsPeerAndSubjectProof { fingerprint, subject_key }`. No code outside `chio-http-core` can build one, and a deserialized `CallerIdentity` is always unverified. The adapter (tower service, proxy handler, sidecar handler) calls `HttpAuthority::authenticate_caller` once per request and passes the returned caller to `present_capability` and `resolve_capability_handle`; those two verify nothing themselves and never call `authenticate_caller`.
- Binding: `SHA-256(b"chio.capability-handle-binding.v1\0" || canonical_json_bytes(caller.verified_source()?))`, using `chio_core_types::canonical::canonical_json_bytes` (re-exported at `src/lib.rs:95`). `subject`, `tenant`, `agent_id` and `auth_method` are not part of the binding. A bearer token, API key or cookie is not a source and never binds, whatever a custom extractor sets (confirmed 2026-12-11): a handle bound to a claim nobody verified would be a bearer token with extra steps.
- `for_caller` returns `Unauthenticated` when `caller.verified` is `false` or the caller has no verified source. This is the first check in `present`, before any entropy is drawn. `present` refuses only when neither source is present. When both are present, the binding covers both (ruled 2026-12-11): the handle then resolves only for a request on the same mTLS peer that also carries a fresh proof under the same subject key. Binding one and ignoring the other would let a proof captured on one connection be used on another.
- **Proof of possession source.** For `SubjectProof` and `MtlsPeerAndSubjectProof`, `present` also requires `subject_key.key() == &capability.subject`; otherwise it returns `Unauthenticated`. a8i-2 separately refuses a proof whose `capability_id` is not the presented token's id. Because the source exists only on a request whose proof a8i-2 verified, and a proof is single use, a handle bound this way needs a fresh proof on every use: a request with the handle and no proof has no such source, so `resolve` returns `Unknown`. On use, the proof's `capability_id` must be the id of the token the handle resolves to (the `capability_id` returned by `present`); pass the caller's proof to `validate_capability_token` the way `prepare` does after a8i-2. This card adds no proof parsing or verification of its own.
- **mTLS source.** The handle is usable only on a connection whose peer certificate has the bound fingerprint.
- Consequence that the README and the spec text must state: a deployment with neither mutual TLS nor proof of possession cannot present a capability, and every request that needs one is denied. The sources come only from `authenticate_caller` (a8i-1 for mTLS, a8i-2 for the proof). No default is changed in this card to make presentation easier.
- **Lifetime (ruled 2026-12-11).** A handle lives for `min(token expiry, configured value)`. An operator can only lower the value: `CapabilityHandleRegistry::new` returns `CapabilityHandleError::InvalidTtl` unless `MIN_CAPABILITY_HANDLE_TTL_SECS <= ttl_secs <= MAX_CAPABILITY_HANDLE_TTL_SECS` (30 to 900). Add the variant `#[error("capability handle lifetime must be 30 to 900 seconds")] InvalidTtl` to `CapabilityHandleError`. `chio-tower` passes the value through its evaluator constructor; `chio-api-protect` takes it from configuration (card 2). There is no way to raise it and no per-request lifetime.
- `present`: derive the binding, draw the handle, compute `expires_at = min(token_expires_at, now + ttl_secs)`. If `expires_at <= now` return `Unknown`. Insert, then return the wire handle.
- `resolve`: parse the wire form, hash, `get`, then compare the stored binding with the caller's binding using `subtle::ConstantTimeEq`. A missing record, an expired record and a binding mismatch all return `Unknown`, so the error is not an oracle. A caller with no verified source gets `Unknown` on resolve.
- **Replay authority (ruled 2026-12-11).** A proof names the deployment's replay authority. It is deployment configuration: a client holds it before its first request, as a required configuration value with no default. The server also serves it without a credential at `GET /v1/proofs/authority` (a8i-2, `PROOF_AUTHORITY_PATH`), and a8i-2 fixes the presentation answer member **`proof_replay_authority`** (type `Option<chio_kernel::dpop::authority::DpopReplayAuthority>`, omitted when the authority has none; value from `HttpAuthority::proof_replay_authority()`, a8i-2 section 3). Add that field to `PresentedCapabilityHandle` with `#[serde(skip_serializing_if = "Option::is_none")]` and fill it in `present_capability`. A client never takes the value for its first proof from this answer: that proof is made before any answer exists. The answer member lets a client check that its configured value equals the server's and stop if it does not.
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
}

impl HttpAuthority {
    /// Validates `token_json` exactly as `prepare` validates a presented
    /// capability with no requested tool, then stores it and returns a handle.
    pub fn present_capability(
        &self,
        registry: &CapabilityHandleRegistry,
        caller: &CallerIdentity,
        token_json: &str,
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

`present_capability` body, in order: reject a caller with no verified source first (`Handle(Unauthenticated)`), read `now` the way `prepare` does (`self.kernel.authority_clock_reading()?.unix_millis().as_secs()`), call the private `validate_capability_token(token_json, self.trusted_capability_issuers(), None, None, now)` (line 1359) and map its error to `Rejected(reason.to_string())`, call the private `presented_capability_revocation(&token, &|id| self.kernel.is_capability_revoked(id)...)` (line 1256) and map `Ok(Some(reason))` to `Rejected` and `Err(reason)` to `Revocation`, then `registry.present(caller, token_json, &token.id, token.expires_at, now)`. `resolve_capability_handle` reads `now` the same way and calls `registry.resolve`.

**Request shape and keys.**

- On `origin/main` a capability reaches `validate_capability_token` (`authority.rs:1359`) as bare token JSON. The token is self-contained: it embeds the issuer key and the subject key, the issuer must be one of the pinned `trusted_issuers` (line 1369), and the signature is checked with the embedded key (`verify_integrity_embedded_key`, line 1373). There is no side table of keys anywhere on this path. A token with an `attenuation_proof` is refused (line 1379), and the delegation chain is read only for revocation by id (line 1261), so no delegation key is needed either.
- This card makes the presentation body an envelope with one member, `capability`. `present_capability` takes the raw body: it decodes `CapabilityPresentationRequest` with `crate::input::decode(body, MAX_PRESENTED_CAPABILITY_BYTES)`, serializes `capability` with `serde_json::to_string`, and passes that string to `validate_capability_token` (which applies `MAX_CAPABILITY_BYTES` to the token) and to the registry as `token_json`. Its first parameter is therefore the body bytes, `body: &[u8]`, not a token string.
- Where the keys come from under this card: the issuer key and the subject key from the token itself, the issuer checked against the pinned list; the proof key from the caller's verified source, compared with the token's subject. Nothing else.
- Why an envelope now: after the cutover a token carries key ids, and the full subject key (and any delegation keys, if the HTTP path ever accepts them) must arrive beside it in the unsigned `keys` side table of master plan section 5 ("Key identity"), re-hashed on load. The cutover adds `keys` to this struct. No wave card names `CapabilityPresentationRequest` yet: `w1b-keyset-roles-seal.md` leaves the place of each `keys` table to the body freeze, and no card in `cards/` lists this struct (checked 2026-12-11). The plan steward assigns it to a wave 3 card; until a card names it, this is an open item, listed in section 9. With the envelope in place that is one new member, not a new body shape, and the proof binding (a digest of the body) is unaffected. Until then `deny_unknown_fields` refuses a body that carries `keys`: a spec sample that sends `{capability, keys}` before the cutover gets `400`.

**`src/lib.rs`.** Add `mod capability_handle;` and re-export every public item listed above, plus `CapabilityPresentError` in the existing `pub use authority::{...}` block (line 44) and `CAPABILITY_PRESENT_PATH` in the existing `pub use routes::{...}` block (line 77).

**`README.md`.** Add a "Capability handles" section under "Guarantees": the endpoint, the wire form, the binding rule, and that a content hash never authorises.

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
      caller: &CallerIdentity,
      token_json: &str,
  ) -> Result<chio_http_core::PresentedCapabilityHandle, chio_http_core::CapabilityPresentError>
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
  | Body empty or not UTF-8 | 400 | `{"error":"capability_presentation_malformed"}` |
  | `Handle(Unauthenticated)` (no verified source, or proof key is not `capability.subject`) | 401 | `{"error":"capability_presentation_unauthenticated"}` |
  | `Rejected(_)` | 403 | `{"error":"capability_presentation_rejected"}` |
  | `Handle(BindingQuotaExceeded)` | 429 | `{"error":"capability_presentation_quota"}` |
  | `Handle(StoreFull)`, `Handle(Entropy)`, `Handle(Store)`, `Clock`, `Revocation` | 503 | `{"error":"capability_presentation_unavailable"}` |
  | Success | 200 | the serialized `PresentedCapabilityHandle` |

  The rejection reason is logged with `tracing::warn!` and is not echoed in the body. The handle is never logged. The request body is an envelope, `CapabilityPresentationRequest`: `{"capability": <token object>}`. See "Request shape and keys" below. Presentation signs no receipt: it performs no protected effect, and every later use of the handle is receipted by the existing path.

**`src/error.rs`.** Add `CapabilityPresent(String)` to `ChioTowerError` and `impl From<chio_http_core::CapabilityPresentError>`.

**`README.md`.** Under "Guarantees", state: unsafe methods need a handle in `X-Chio-Capability`, handles come from `POST /v1/capabilities/present`, the path is reserved by the middleware, query parameters never carry a capability.

**`tests/axum_integration.rs`, `tests/tonic_integration.rs`.** Every request that sets `x-chio-capability` to token JSON (axum line 238; tonic lines 118, 164, 216) first presents the token with `POST /v1/capabilities/present`, then sends the returned handle. Each of those requests, the present request and every request that uses the handle, carries a fresh `x-chio-proof` header built with `chio_http_core::caller_proof::sign_http_proof` under the test capability's subject key (a8i-2), because a caller with no verified source cannot present. Unit tests in `chio-http-core` that need an mTLS caller use `verified_mtls_caller_for_tests` (a8i-1, `test-util` feature, dev-dependencies only).

### Spec

**`spec/HTTP-SUBSTRATE.md`.** Replace the unsafe-methods bullet at lines 482-484 and add a subsection "6.1 Capability presentation" that states, normatively: the endpoint and method; the request body is the envelope `{"capability": <token object>}`, with no other member before the cutover; the size cap; response fields; the `caph1.` wire form; the handle is 32 random bytes and the server stores only its SHA-256 hash; the handle is valid only for the verified source that presented it (the mTLS peer certificate, or a proof of possession under the capability's subject key, which is then required on every use); a caller with neither MUST be refused; lifetime is the smaller of token expiry and 900 seconds; a content hash, token id or token JSON in `X-Chio-Capability` MUST be denied; a capability MUST NOT be read from a query parameter; the status table above.

## 4. Plan corrections that apply

- Section 5.2, "Capability over HTTP": random 32-byte handle, stored hashed, valid only for the verified source that presented it. The master plan's words are "authenticated session or mTLS identity"; by ruling of 2026-12-11 that means a verified source from a8i (an mTLS peer certificate, a subject proof, or both) and nothing weaker, so a bearer session never binds (section 3); a content hash may identify a token and never authorises one; the query fallback at `chio-tower/src/evaluator.rs:331` is deleted.
- Section 12, row `ws5-sdks-spec-vectors.md`: "`X-Chio-Capability` carries a bound random handle, not a content hash." The content-hash design in the workstream file is void.
- Section 5 hash rule: SHA-256 for identifiers and digests outside the signing wrapper. Both hashes in this card are SHA-256.
- Section 8 negative vectors: "a content hash presented as a capability handle" is covered by the tests below.
- Section 6: Phase A items are green PRs on main and do not depend on ML-DSA.

## 5. Dependencies and overlaps

- **Dependency chain.** a7a and a7b, then the TLS joint merge (a7c, a7d, a7e, a7f, a7h), then `a8i-1-verified-caller-mtls.md` (it extends the listener a7c rewrites), then `a8i-2-subject-proof.md`. `a8a-capability-by-reference.md` compiles against a8i-1 alone but its proof tests need a8i-2, so it merges after a8i-2, alone. `a8h-sidecar-evaluate-auth.md` is independent and already released. Then `pq/a8a-joint` (a8a-2, a8a-3a to 3d) branches from `main` and merges as one. `a8a-5-envoy-ext-authz-capability-header.md` merges alone any time after a8a. `a8a-4-capability-lambda-extension.md` has no dependency.
- **Merges alone, before the joint merge (ruled 2026-12-11).** This card changes `chio-http-core` (new API only; `HttpAuthorityInput` and `prepare` are unchanged) and `chio-tower` (header carries a handle, query lookup deleted), and rewrites `chio-tower`'s own tests. `main` stays green with it alone: a search of `crates`, `sdks`, `examples`, `deploy` and `docs/sdk` on `origin/main` found no crate, SDK, driver or example that sends a capability to a `chio-tower` service (the only mentions outside the crate are comments, a metrics probe in `crates/products/chio-cli/src/doctor/kernel_runtime.rs`, and one guard name string). The SDKs and examples talk to `chio-api-protect`, which this card does not change. `a8a-2` and the four `a8a-3` cards then land together on `pq/a8a-joint`, which branches from `main` after this card. If the build lane finds a consumer this search missed, this card joins the joint merge: stop and tell the plan steward.
- `a8i-1-verified-caller-mtls.md` and `a8i-2-subject-proof.md` (WS4) must merge first. a8i-1 defines the type and the mTLS source; a8i-2 adds the proof source, which this card's tests use. `crates/platform/chio-http-core/src/authority.rs` is shared with a8i-2: whichever merges second adds the proof argument at the other's `validate_capability_token` call site.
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
- `subject_proof_key_other_than_capability_subject_cannot_present`
- `both_sources_present_binds_both`
- `handle_bound_to_both_sources_is_unknown_with_only_the_mtls_source`
- `handle_bound_to_both_sources_is_unknown_with_only_the_subject_proof`
- `handle_bound_to_both_sources_is_unknown_on_a_different_mtls_peer`
- `handle_bound_to_one_source_is_unknown_when_presented_with_both`
- `subject_proof_caller_presents_and_resolves`
- `verified_mtls_caller_presents_and_resolves`
- `unverified_present_draws_no_entropy_and_stores_nothing`
- `content_hash_presented_as_handle_is_malformed`
- `token_json_presented_as_handle_is_malformed`
- `uppercase_hex_handle_is_malformed`
- `handle_expires_at_token_expiry_when_sooner_than_ttl`
- `handle_expires_at_ttl_when_sooner_than_token_expiry`
- `registry_refuses_ttl_below_30_and_above_900`
- `registry_accepts_ttl_30_and_900`
- `presentation_body_is_an_envelope_with_capability`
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
- `present_succeeds_with_mtls_source`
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

- `crate::input::decode` was assumed to apply its strict rules (duplicate keys, depth) to the whole envelope including the nested token, and `serde_json::to_string` of the parsed `capability` to give a string that `validate_capability_token` accepts. Neither was compiled.
- Function signatures earlier in section 3 that show `token_json: &str` as the first parameter of `present_capability` and of the tower handler are superseded by "Request shape and keys": the parameter is the body bytes.
- **Replay authority field.** Name and type are from a8i-2 as revised on 2026-12-11 (`proof_replay_authority`, `HttpAuthority::proof_replay_authority()`); a8i-2 was not on `origin/main` when this card was written.
- **Proof carrier.** A subject proof on a direct request is presented at `POST /v1/proofs/present` and referenced by a single-use `x-chio-proof-handle` header (a8i-2). This card reads only the caller's verified source and does not touch the carrier. Tests in section 7 that need a `SubjectProof` caller get one through a8i-2's presentation route or its test helper.
- **`keys` at the cutover.** No card owns adding `keys` to `CapabilityPresentationRequest` (see "Request shape and keys"). Open with the plan steward.
- The constants (`caph1.`, 900 s, 65,536, 64 per caller) were confirmed by the plan steward on 2026-12-11.
- The a8i cards were read at their consumer interface blocks and section 3 of a8i-2; they were not on `origin/main` when this card was written, so their names are as written in those cards, not as merged.
- The per-caller limit of 64 live handles counts by binding. With the proof of possession source that is 64 per subject key.
- Whether workspace lints deny `unwrap`/`expect` in non-test code was inferred from the style of the files read, not from `Cargo.toml` `[workspace.lints]`.
- `chio_kernel::rng::OsEntropyRng` and `chio_core_types::rng::Rng` were read at `crates/kernel/chio-kernel/src/rng.rs` and `crates/core/chio-core-types/src/rng.rs:10-19`; that `Rng` is usable as `dyn Rng + Send + Sync` was not compiled.
- `ClockError`'s path (`chio_security_types::clock::ClockError`) is copied from `HttpAuthorityError::Clock` at `authority.rs:163`; that `chio-tower` can name it was not compiled (it depends on `chio-security-types`).
- The exact line numbers of the tonic and axum tests' request builders beyond the header lines listed.
- gRPC clients that cannot issue a plain `POST` to the same origin were not surveyed. The tonic tests in this crate can, because the middleware answers the path before the gRPC service.
- Callers of `chio-tower` outside the crate were searched in `crates`, `examples`, `integrations`, `docs` and `sdks` by name only; no Rust crate other than `chio-cli` (doctor text) names it.
