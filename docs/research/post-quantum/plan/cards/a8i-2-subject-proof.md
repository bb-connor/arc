# A8i-2: verified caller identity, the per-request proof of possession

Master plan: section 5.2 (DPoP with `agent_key_id`; capability handles valid only for the authenticated presenter), section 6 item A8. Approved by the plan steward on 2026-12-11 as `a8i-verified-caller-identity`; split in two. Size L. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[D]** library docs, not compiled; **[U]** not verified (section 9).

Card 2 of 2. `a8i-1-verified-caller-mtls.md` defines `VerifiedCallerSource`, `CallerEvidence`, `CallerAuthError` and `HttpAuthority::authenticate_caller`; read its "Interface for consumers" first. This card fills the `SubjectProof` and `MtlsPeerAndSubjectProof` cases, makes proof-required capabilities work on the HTTP path, and defines how a sidecar receives a proof.

## What consumers get from this card

- **The proof.** A `chio_kernel::dpop::DpopProof` (schema `chio.dpop_proof.v1`, unchanged type [V `crates/kernel/chio-kernel/src/dpop.rs:86-121`]) signed by the caller's key, bound to one HTTP request.
- **Carrier, direct requests (tower, proxy, and `POST /v1/capabilities/present`).** Request header `x-chio-proof`: base64url without padding of the canonical JSON of the `DpopProof`. Exactly one such header.
- **Carrier, sidecar envelope.** `ChioHttpRequest` gains `caller_proof: Option<String>`: the `x-chio-proof` value the middleware received, forwarded byte for byte. The middleware verifies nothing. The envelope's `caller.verified` and `caller.verified_source` are ignored on input (a8i-1). A sidecar cannot know a peer certificate that the application server terminated, so **`SubjectProof` is the only verified source in sidecar mode**; `MtlsPeer` never appears there.
- **Result.** After `authenticate_caller`, `caller.verified_source()` is `SubjectProof { subject_key }`, or `MtlsPeerAndSubjectProof { fingerprint, subject_key }` when the connection also has a verified client certificate. `subject_key.key()` is the key that signed the proof. Nothing has yet tied that key to a capability: the consumer compares it with `capability.subject` (a8a does at `present`; `HttpAuthority` does for proof-required grants).
- **Every use needs a fresh proof.** A proof is single use. A request without one has no `SubjectProof` source.
- **Rust helper.** `chio_http_core::caller_proof::sign_http_proof(..)` builds a valid header value; clients and tests use it.

## 1. Goal

On `origin/main` the HTTP path never checks a proof of possession: `HttpAuthority` sends `dpop_proof: None` to the kernel (`crates/platform/chio-http-core/src/authority.rs:1047` [V]) and refuses every capability whose grant requires one ("proof-required capabilities require kernel-mediated dispatch", lines 1422 to 1445 [V]). The reason given there is real: the authority mints an internal capability for the kernel call, so the caller's proof cannot be passed through as the kernel's `dpop_proof`.

After this card the authority verifies the caller's proof itself, before projection: signature under the key the proof names, bound to this method, path, query and body, fresh, and never seen before. A verified proof becomes a `VerifiedCallerSource`, and a proof-required capability is accepted when that key is its subject.

## 2. Branch

`pq/a8i-2`, from arc `main` after a8i-1. Solo merge, green PR.

## 3. Files and crates

### The proof and what binds it

The proof is a `DpopProof` whose body fields are set as follows. No new schema id and no new wire type: this is why the cutover changes no shape (section 4).

| Field | Value for an HTTP request |
|---|---|
| `schema` | `chio.dpop_proof.v1` |
| `replay_authority` | The `DpopReplayAuthority` the authority was built with (`HttpAuthorityBuilder::dpop_replay_authority`, `authority.rs:348` [V]; `chio-api-protect` already takes it from its config, `src/proxy/state.rs:546` [V]). It names the verifier, so a proof made for one deployment is refused by another. |
| `tool_server` | `chio_http_authority` (`HTTP_AUTHORITY_SERVER_ID`, `authority.rs:33` [V]) |
| `tool_name` | `authorize_http_request` (`HTTP_AUTHORITY_TOOL_NAME`, `authority.rs:35` [V]) |
| `action_hash` | Lowercase hex SHA-256 of the canonical JSON of `HttpProofBinding` (below) |
| `capability_id` | The id of the capability this request uses or presents. |
| `nonce` | Caller-chosen, 16 to 128 characters, unique per proof. |
| `issued_at` | Unix seconds. |
| `agent_key` | The signer's public key. |

```rust
/// What an HTTP proof of possession signs about the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HttpProofBinding<'a> {
    pub schema: &'static str,                    // "chio.http_proof_binding.v1"
    pub method: HttpMethod,                      // "GET", "POST", ...
    pub path: &'a str,                           // the request path as received, not the route pattern
    pub query: std::collections::BTreeMap<&'a str, &'a str>,
    pub body_sha256: Option<&'a str>,            // the same value as `ChioHttpRequest::body_hash`; None for no body
}
```

Replay protection, stated in full:

- **Bound to:** method, path, query, body digest (through `action_hash`); the verifier (through `replay_authority`); the capability id; the signer key.
- **Time window:** `issued_at + proof_ttl_secs >= now` and `issued_at <= now + max_clock_skew_secs`, both from the configured `DpopReplayAuthority` (`proof_ttl_secs()`, `max_clock_skew_secs()`, `crates/kernel/chio-kernel/src/dpop/authority.rs:82-87` [V]), checked with `chio_kernel::dpop::dpop_freshness_admits` (`dpop.rs:218` [V]).
- **Nonce:** each `(nonce, signer key)` is accepted once inside the window.
- **Where the replay store lives:** in the `HttpAuthority` value, in process memory: a `chio_kernel::dpop::DpopNonceStore` (`dpop.rs:194` [V]). It fails closed when full (`DpopError::Capacity`, `dpop.rs:437-443` [V]). It is not durable and not shared between processes.
- **Restart:** the authority records the clock at construction and refuses every proof with `issued_at <= started_at`. A proof seen by the previous process therefore cannot be replayed into the new one; an honest client signs a new proof and retries.
- **Not covered:** two replicas of one deployment do not share the store. A proof captured in transit could be replayed once to another replica inside the window. mTLS on the same connection (the `MtlsPeerAndSubjectProof` case) closes that, because a8a binds the handle to both. A shared replay store is a separate card (section 9).

### crates/platform/chio-http-core

| Path | Change |
|---|---|
| `Cargo.toml` | Add `base64 = { workspace = true }`. |
| `src/caller_proof.rs` (new) | `HttpProofBinding`, `ProofRequest`, `sign_http_proof`, the private verifier. Below. |
| `src/caller_auth.rs` | `CallerEvidence` gains `pub proof: Option<&'a str>` and `pub request: Option<ProofRequest<'a>>`, and a constructor `pub fn new(tls_peer: Option<&'a chio_tls::PeerCertificate>, proof: Option<&'a str>, request: ProofRequest<'a>) -> Self`. `CallerAuthError` gains the variants below. `authenticate_caller` is extended (below). |
| `src/identity.rs` | `CallerIdentity` gains a private `#[serde(skip)] proof_capability_id: Option<String>` and `pub fn proof_capability_id(&self) -> Option<&str>`; `pub(crate) fn with_proof(self, source, capability_id)`. |
| `src/request.rs` | `ChioHttpRequest` (line 16 [V]) gains `#[serde(default, skip_serializing_if = "Option::is_none")] pub caller_proof: Option<String>`; `new` sets `None`. |
| `src/authority.rs` | Builder and struct: keep a clone of the replay authority and build the nonce store (below). `validate_capability_token` (line 1359 [V]) and `validate_presented_capability` each gain a parameter `proof: Option<(&PublicKey, &str)>` (the proven key and the proof's `capability_id`), filled in `prepare` (line 745 [V]) from `input.caller.verified_source()` and `input.caller.proof_capability_id()`. Rule changes below. |
| `src/lib.rs` | `pub mod caller_proof;` and re-exports. |
| `src/authority/tests.rs`, `src/caller_proof.rs` tests | Section 7. |

```rust
// caller_proof.rs
pub const HTTP_PROOF_HEADER: &str = "x-chio-proof";
pub const HTTP_PROOF_BINDING_SCHEMA: &str = "chio.http_proof_binding.v1";
/// Decoded proof JSON may not exceed this. Sized for an ML-DSA-87 signature in hex.
pub const MAX_HTTP_PROOF_BYTES: usize = 16 * 1024;

/// The request the proof must be bound to. Built by the adapter from what it received.
#[derive(Clone, Copy)]
pub struct ProofRequest<'a> {
    pub method: HttpMethod,
    pub path: &'a str,
    pub query: &'a std::collections::HashMap<String, String>,
    pub body_sha256: Option<&'a str>,
}

pub fn http_proof_action_hash(request: &ProofRequest<'_>) -> Result<String, chio_core_types::Error>;

/// Build the `x-chio-proof` value. For clients and tests.
pub fn sign_http_proof(
    keypair: &chio_core_types::crypto::Keypair,
    replay_authority: &chio_kernel::dpop::authority::DpopReplayAuthority,
    capability_id: &str,
    request: &ProofRequest<'_>,
    nonce: &str,
    issued_at: u64,
) -> Result<String, chio_kernel::KernelError>;
```

`sign_http_proof` fills a `DpopProofBody` per the table, calls `DpopProof::sign(body, keypair)` (`dpop.rs:129` [V]) and encodes `canonical_json_bytes(&proof)` with `URL_SAFE_NO_PAD`.

New `CallerAuthError` variants (the enum is `#[non_exhaustive]` from a8i-1):

```rust
#[error("caller proof is not accepted by this authority")] ProofUnavailable,
#[error("caller proof is malformed")] ProofMalformed,
#[error("caller proof does not match this authority or request")] ProofBinding,
#[error("caller proof is outside its validity window")] ProofStale,
#[error("caller proof signature is invalid")] ProofSignature,
#[error("caller proof was already used")] ProofReplayed,
#[error("caller proof store is unavailable")] ProofStoreUnavailable,
```

`HttpAuthority` state: `caller_proof_authority: Option<DpopReplayAuthority>`, `caller_proof_nonces: Option<DpopNonceStore>`, `caller_proof_not_before: u64`. In `HttpAuthorityBuilder::build`, where `self.dpop_replay_authority` is consumed (line 431 [V]), clone it first; when it is `Some`, build `DpopNonceStore::new(chio_kernel::dpop::DEFAULT_DPOP_NONCE_STORE_CAPACITY, Duration::from_secs(authority.proof_ttl_secs() + authority.max_clock_skew_secs()))` and read `caller_proof_not_before` from the kernel clock the way `prepare` reads `now` (lines 719 to 723 [V]).

`authenticate_caller` with `evidence.proof == Some(encoded)`, in this order; the first failure returns and nothing is stored:

1. No configured replay authority: `ProofUnavailable`. `evidence.request` is `None`: `ProofBinding`.
2. Length of `encoded` over `MAX_HTTP_PROOF_BYTES * 4 / 3 + 4`, bad base64url, or JSON that does not decode into `DpopProof` through `crate::input::decode` with the byte limit: `ProofMalformed`. Nonce length outside 16 to 128: `ProofMalformed`.
3. `body.schema != DPOP_SCHEMA`, `body.replay_authority != configured`, `tool_server` or `tool_name` not the two constants, or `body.action_hash != http_proof_action_hash(request)`: `ProofBinding`.
4. `body.issued_at <= caller_proof_not_before`, or `!dpop_freshness_admits(now, issued_at, &config)`: `ProofStale`.
5. `chio_core_types::crypto::verify_wrapped(&body.agent_key, DPOP_SCHEMA, &proof.body, &proof.signature)` (`crates/core/chio-core-types/src/crypto.rs:972` [V]) fails: `ProofSignature`.
6. `nonces.check_and_insert_through(&body.nonce, &format!("http:{}", sha256_hex(body.agent_key.to_hex().as_bytes())), issued_at + proof_ttl_secs)`: `Ok(false)` is `ProofReplayed`; `Err(_)` is `ProofStoreUnavailable`. The insert is last so a forged proof can neither burn a nonce nor fill the store.
7. Attach `SubjectProof { subject_key }`, or `MtlsPeerAndSubjectProof` when `evidence.tls_peer` is also `Some`, and record `proof_capability_id = body.capability_id`.

A presented proof that fails is an error, never a silent fall back to unverified or to mTLS alone. With no proof, behaviour is a8i-1's.

Capability rules in `validate_capability_token`:

- Replace the refusal at lines 1422 to 1445 [V]: when the grant requires proof, accept only if `proof` is `Some((key, id))` with `key == &token.subject` and `id == token.id`; otherwise refuse with "capability requires a proof of possession by its subject". Update the comment: the caller's proof is verified at the HTTP authority; the internal capability and the kernel's own `dpop_proof` field (line 1047, still `None`) are not involved.
- For any presented capability, when the caller carries a proof: `id != token.id` refuses with "proof of possession names another capability". (A proof for capability A does not accompany capability B.)

### crates/protocol/chio-tower

| Path | Change |
|---|---|
| `src/service.rs` | The `authenticate_caller` call a8i-1 added at line 98 [V] moves below `buffer_request_body` (line 100 [V]) because the proof binds the body digest. For the payload-too-large branch (lines 103 to 110 [V]) keep using the unverified extractor result. Evidence: `CallerEvidence::new(tls_peer, single_header(&headers, HTTP_PROOF_HEADER), ProofRequest { method, path: &path, query: request_metadata.query(), body_sha256: body_hash.as_deref() })`. Two `x-chio-proof` headers: `401`. `Err(_)` from authentication: `401`, body `{"error":"chio_caller_proof_refused"}`, `ProofStoreUnavailable` is `503`; no upstream call, and a deny receipt is signed through the existing transport-deny path (`TransportDenyInput`, `authority.rs:123` [V]). |
| `src/service.rs` | Remove `x-chio-proof` from the request before it is forwarded to the inner service. |
| `tests/axum_integration.rs`, `tests/tonic_integration.rs` | Section 7. |

### crates/products/chio-api-protect

| Path | Change |
|---|---|
| `src/proxy/router.rs` | `proxy_handler` (line 150 [V]): build the same evidence (single `x-chio-proof` header, the method, path, query map and body hash it already computes) and pass it to the evaluator call from a8i-1. Strip the header before the upstream request. |
| `src/evaluator.rs` | `evaluate_chio_request` (lines 381 to 431 [V]): take `caller_proof` out of the envelope; `let caller = self.authority.authenticate_caller(caller, CallerEvidence::new(None, caller_proof.as_deref(), ProofRequest { method, path: &path, query: &query, body_sha256: body_hash.as_deref() }))?` before building `HttpAuthorityInput` (line 410). The TLS peer is always `None` here: the sidecar's own connection belongs to the middleware, not to the caller. |
| `src/error.rs` | Map the new variants: all `401` `{"error":"chio_caller_proof_refused"}` (one body for every proof failure, so the answer is not an oracle), `ProofStoreUnavailable` `503`. |
| `src/proxy/tests/caller_identity.rs` | Section 7. |

### Spec and docs

| Path | Change |
|---|---|
| `spec/HTTP-SUBSTRATE.md` | In the "Caller identity" subsection from a8i-1: the header, the envelope field, the field table and `HttpProofBinding` above, the replay rules, the error answers, and the sidecar rule (middleware forwards, sidecar verifies, no mTLS source). State the header size: about 700 bytes with an Ed25519 key today. |
| `spec/schemas/chio-http/v1/` request schema for `ChioHttpRequest` | Add optional `caller_proof` (string, at most 22 KiB) [U which file]. |
| `crates/platform/chio-http-core/ARCHITECTURE.md` | The verification order and the replay store. |

## 4. Plan corrections that apply

- Plan steward requirements: fail closed; replay protection stated (section 3); tests for each source, a forged header, a replayed proof and a proof under the wrong key (section 7); the sidecar verifies and the middleware only forwards; no bare `verified` flag in the envelope.
- Section 5.2: "`agent_key_id` in DPoP". **What changes at the cutover, exactly:** the proof is the kernel's `DpopProof`, so the wave that turns `DpopProofBody::agent_key: PublicKey` (`dpop.rs:104` [V]) into `agent_key_id: KeyId` and the signature into ML-DSA-87 changes this path in four places and nowhere else: (1) step 5, the key passed to `verify_wrapped` is resolved from `agent_key_id` through the key directory instead of read from the proof; (2) step 6, the store id is built from the key id; (3) `ProvenSubjectKey`'s inner type and the two comparisons with `token.subject` in `validate_capability_token`; (4) `sign_http_proof`'s key parameter. The header name, the envelope field, `HttpProofBinding`, the field table, the order of checks and every error stay.
- Section 6: this card lands before the cutover and adds no new signed schema id.

## 5. Dependencies and overlaps

**Must merge first:** a8i-1. **Consumers:** a8a, a8a-2, the a8a-3x SDK cards (they sign proofs and forward `x-chio-proof` as `caller_proof`).

| File | Other card | Owner |
|---|---|---|
| `crates/platform/chio-http-core/src/authority.rs` | a8a (`present_capability`, `resolve_capability_handle`, calls `validate_capability_token` with `None` tool), a8g (execution nonce) | a8i-2 owns the two new parameters and the proof-required rule. Whichever of a8a and a8i-2 merges second adds the argument at the other's call site; a8a passes the caller's proof the same way `prepare` does. |
| `crates/platform/chio-http-core/src/request.rs` | a8a-2, a8g (envelope fields) | a8i-2 owns `caller_proof`. |
| `crates/protocol/chio-tower/src/service.rs` | a8a (presentation route) | a8i-2 owns the authentication block. |
| `crates/products/chio-api-protect/src/evaluator.rs`, `proxy/router.rs`, `error.rs` | a8h, a8a-2 | a8h first if open. |
| `spec/HTTP-SUBSTRATE.md` | a8a, a8h, a8i-1 | Same subsection as a8i-1. |
| `crates/kernel/chio-kernel/src/dpop*` | wave cards | Not touched: only public items are called. |

## 6. Must not change

- `DpopProof`, `DpopProofBody`, `DPOP_SCHEMA`, and the kernel's own verification and durable replay custody for tool calls.
- The kernel request `HttpAuthority` builds (line 1039 [V]): `dpop_proof` stays `None`, `agent_id` stays the kernel agent.
- Behaviour of a request with no proof and no client certificate: unverified, as today.
- Capabilities with a security binding or an attenuation proof stay refused on this path (lines 1380 to 1403 [V]).
- No proof is ever logged, stored or put in a receipt; only its nonce and the hash of the key enter the store.

## 7. Tests

`crates/platform/chio-http-core/src/caller_proof.rs` (unit, with an authority built with a test `DpopReplayAuthority` and a controllable clock):

| Test | Asserts |
|---|---|
| `valid_proof_yields_subject_proof_source` | Source is `SubjectProof` with the signer key; `proof_capability_id()` is the signed id. |
| `valid_proof_on_an_mtls_connection_yields_both` | With `tls_peer` evidence: `MtlsPeerAndSubjectProof` with both values. |
| `replayed_proof_is_refused` | The same header value twice: second is `Err(ProofReplayed)`. |
| `same_nonce_from_another_key_is_accepted` | Nonce uniqueness is per key. |
| `proof_under_the_wrong_key_is_refused` | Body names key A, signature by key B: `ProofSignature`; then the same nonce in a valid proof by A is still accepted (the forged one burned nothing). |
| `proof_for_another_method_path_query_or_body_is_refused` | Four cases, each `ProofBinding`. |
| `proof_for_another_authority_is_refused` | A different `DpopReplayAuthority`: `ProofBinding`. |
| `expired_and_future_proofs_are_refused` | `issued_at` older than the TTL, and beyond the skew: `ProofStale`. |
| `proof_issued_before_the_authority_started_is_refused` | `issued_at == started_at`: `ProofStale`. |
| `malformed_proofs_are_refused` | Not base64url, not JSON, unknown field, 15-character nonce, oversize: `ProofMalformed`. |
| `proof_without_a_configured_authority_is_refused` | Authority built without `dpop_replay_authority`: `ProofUnavailable`, and the caller is not returned unverified. |
| `full_store_fails_closed` | Store of capacity 1 holding a live nonce: `ProofStoreUnavailable`. |
| `action_hash_is_stable` | `http_proof_action_hash` of a fixed request equals a hex literal written in the test; query order does not change it. |

`crates/platform/chio-http-core/src/authority/tests.rs`:

| Test | Asserts |
|---|---|
| `proof_required_capability_is_allowed_with_its_subjects_proof` | Grant with `dpop_required: Some(true)`, proof by the subject naming the capability id: verdict allow. |
| `proof_required_capability_is_denied_without_a_proof` | Deny, reason contains "requires a proof of possession". |
| `proof_required_capability_is_denied_with_another_keys_proof` | A valid proof by a key that is not the subject: deny. |
| `proof_naming_another_capability_is_denied` | Deny, reason contains "names another capability". |
| `mtls_alone_does_not_satisfy_a_proof_required_capability` | `MtlsPeer` source only: deny. |

`crates/protocol/chio-tower/tests/axum_integration.rs`:

| Test | Asserts |
|---|---|
| `x_chio_proof_header_verifies_the_caller` | Allowed request; the upstream handler does not see `x-chio-proof`. |
| `forged_proof_header_is_401` | Random base64url text: `401` `chio_caller_proof_refused`; upstream not called. |
| `replayed_request_is_401` | The identical request twice: second is `401`. |
| `two_proof_headers_are_401` | |
| `identity_headers_and_body_fields_never_verify` | `x-chio-verified: true`, `x-chio-subject-key`, a JSON body with `"verified": true`: caller stays unverified and a proof-required capability is denied. |

`crates/products/chio-api-protect/src/proxy/tests/caller_identity.rs`:

| Test | Asserts |
|---|---|
| `sidecar_verifies_a_forwarded_proof` | Envelope with `caller_proof` signed for the envelope's method, path, query and `body_hash`: allowed for a proof-required capability. |
| `sidecar_ignores_envelope_verified_flag_and_source` | Envelope `caller` with `"verified": true` and a `verified_source` object, no `caller_proof`: proof-required capability denied. |
| `sidecar_refuses_a_proof_for_another_request` | Proof signed for `/a`, envelope says `/b`: `401`. |
| `sidecar_refuses_a_replayed_proof` | Same envelope twice: second `401`. |
| `sidecar_never_reports_an_mtls_source` | Sidecar listener with a client CA and a client certificate on the middleware's connection: the caller's source is `SubjectProof`, not `MtlsPeerAndSubjectProof`. |
| `proxy_proof_and_mtls_yield_both` | Proxy listener with a client certificate and a proof: both. |

## 8. Acceptance evidence

Run from the arc repo root on the build host.

1. `cargo check --workspace --all-targets` must end with `Finished`.
2. ```
   cargo test -p chio-http-core --lib caller_proof
   cargo test -p chio-http-core --lib authority
   cargo test -p chio-tower
   cargo test -p chio-api-protect --lib caller_identity
   cargo test -p chio-api-protect
   ```
   Each must end with `test result: ok`, `0 failed`.
3. The old refusal is gone and nothing passes the caller's proof to the kernel:
   ```
   git grep -n 'proof-required capabilities require kernel-mediated dispatch' HEAD -- crates/platform/chio-http-core/src
   git grep -nE 'dpop_proof: Some' HEAD -- crates/platform/chio-http-core/src/authority.rs
   ```
   Both must print nothing.
4. One verifier: `git grep -nE 'verify_wrapped\(' HEAD -- crates/platform/chio-http-core/src crates/protocol/chio-tower/src crates/products/chio-api-protect/src` must print exactly one line, in `caller_auth.rs` or `caller_proof.rs`.
5. The proof is never logged: `git grep -nE '(warn|info|debug|error|trace)!\(.*(caller_proof|x-chio-proof|encoded)' HEAD -- crates/platform/chio-http-core/src crates/protocol/chio-tower/src crates/products/chio-api-protect/src` must print nothing.
6. `python3 scripts/check-negative-assertions.py`, `python3 scripts/check-architecture-docs.py`, `python3 -I scripts/check-pq-bans.py --mode report` (with the arguments CI passes) must exit 0, with no new entry for these crates.

## 9. Unverified

- **[U]** `DpopNonceStore::new(capacity, ttl)` and `check_and_insert_through` take the system clock; the tests need a controllable one through `with_clock` (`dpop.rs:289` [V], signature not read).
- **[U]** `DpopReplayAuthority` construction in tests: `chio_kernel::dpop::test_authority()` is `pub(crate)` (`dpop.rs:558` [V]); build one with `DpopReplayAuthorityInput` (fields at `dpop/authority.rs:31-37` [V]).
- **[U]** `crate::input::decode` enforces a byte limit and rejects unknown fields for `DpopProof` (it is `deny_unknown_fields` [V]).
- **[U]** How a client learns the deployment's `DpopReplayAuthority` value. Kernel DPoP clients need it already; where it is published was not found. The SDK cards need the answer.
- **[U]** The schema file for the sidecar request envelope under `spec/schemas/chio-http/v1/`.
- **Question for the plan steward (carrier).** Master plan 5.2 says "DPoP proofs travel in the request body". A proxied request's body belongs to the upstream API, so this card uses a header for direct requests and an envelope field for the sidecar. Today the header is about 700 bytes. After the cutover an ML-DSA-87 signature in hex makes it about 13 KiB, above the 8 KiB default header line limit of common front proxies. Options: accept and document a 16 KiB header requirement; change the signature encoding in `DpopProof` to base64 (about 7 KiB, a kernel wire change for the cutover wave); or prove possession once per session and bind handles to a session, which contradicts the a8a ruling that every use carries a fresh proof. The card implements the first.
- **Question (replicas).** The replay store is per process. Replicated proxies behind one name can each accept the same proof once inside the window unless callers also use mTLS. A shared or durable store (the kernel has durable DPoP custody for tool calls) is a separate card; rule whether it is required before a8a ships.
- **Question (capability id before resolution).** With a handle, the authority learns the capability only after a8a resolves it, so the proof's `capability_id` is checked after the signature, in `validate_capability_token`. Between the two steps the caller is "holder of key K", not "holder of capability C". a8a's `present` must compare `subject_key` with `capability.subject` itself (its card says it does).
- **[U]** Clock skew at restart: a client whose clock is behind the server's is refused for up to that lag after a restart, because of the start fence.
