# A8i-2: verified caller identity, the per-request proof of possession

Master plan: section 5.2 (DPoP with `agent_key_id`; "DPoP proofs travel in the request body"; capability handles valid only for the authenticated presenter), section 6 item A8. Approved by the plan steward on 2026-12-11 as `a8i-verified-caller-identity`; split in three. Carrier, replica and discovery rulings of 2026-12-11 are applied (section 4). Size L. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[D]** library docs, not compiled; **[U]** not verified (section 9).

Third of the a8i cards (a8i-1a, a8i-1b, a8i-2). `a8i-1a-verified-caller-type.md` defines `VerifiedCallerSource`, `CallerEvidence`, `CallerAuthError` and `HttpAuthority::authenticate_caller`; read its "Interface for consumers" first. This card fills the `SubjectProof` and `MtlsPeerAndSubjectProof` cases, makes proof-required capabilities work on the HTTP path, and defines how a proof reaches the verifier.

## What consumers get from this card

**The proof.** A `chio_kernel::dpop::DpopProof` (schema `chio.dpop_proof.v1`, unchanged type [V `crates/kernel/chio-kernel/src/dpop.rs:86-121`]) signed by the caller's key and bound to one HTTP request. Its text form everywhere is one string: base64url without padding of the canonical JSON of the `DpopProof`. The JSON member that carries it is always named `caller_proof`.

**No signature travels in a header.** A proof travels only in a request body. There are two carriers:

| Carrier | Used by | What travels |
|---|---|---|
| Present, then reference | Every request to a protected application that uses an already presented capability (tower, proxy, and through SDK middleware to a sidecar), and `POST /approvals/submit` | Step 1: `POST /v1/proofs/present` with body `{"caller_proof": "<proof>"}` returns `{"proof_handle": "prfh1.<64 hex>", "expires_at": <unix seconds>}`. Step 2: the real request carries the header `x-chio-proof-handle: prfh1.<64 hex>`. |
| Inline | Capability presentation, on every listener: `POST /v1/capabilities/present` and `POST /chio/capabilities/present` carry `caller_proof` as a body member next to the token (a8a, a8a-2). Also a party that builds the sidecar envelope itself (`ChioHttpRequest.caller_proof`). | The proof string in the body. No handle. |

**A capability comes first (ruled 2026-12-11).** A proof is accepted only for a capability this process already knows and only from that capability's subject key:

- At capability presentation the token travels in the same body as the proof, so the token is the reference. There is no cycle: presenting a capability never needs a proof handle.
- Everywhere else the proof's `capability_id` must name a capability that was presented to this process (a8a's registry) and has a live handle, and the proof's signer must be that capability's subject. Otherwise the proof is refused before its signature is checked and nothing is stored.
- So the order for a client is: present the capability once (inline proof), then for each request present a proof (get a `prfh1.` handle) and send the request with both handles.
- This is what bounds the unauthenticated presentation route: a party needs a capability from a trusted issuer for every key it wants to use.

**The proof handle.**

- Text form: the label `prfh1.` followed by 64 lowercase hex characters (32 random bytes). 70 characters. Header name `x-chio-proof-handle`, exactly one.
- Single use. The first request that sends it spends it, whether that request is accepted or refused.
- Bound to the method, path, query and body digest the proof signed, to the signer key and to the proof's capability id.
- Lifetime: 60 seconds, or the rest of the proof's own validity if that is shorter.
- Held in the memory of the process that issued it, stored under its SHA-256. At most 16,384 live handles and 64 per signer key; a full store refuses new presentations with `503` and never evicts a live handle.

**Endpoints this card adds.**

| Route | Where | Credential | Purpose |
|---|---|---|---|
| `POST /v1/proofs/present` | tower layer and proxy listener; reserved path, never forwarded upstream | none: the proof authenticates itself | Verify a proof, return a handle. |
| `GET /v1/proofs/authority` | same | none | Return the value a client must sign as `replay_authority`. |
| `POST /chio/proofs/present` | sidecar | evaluate class (`a8h-sidecar-evaluate-auth.md`) | Same as the first; called by SDK middleware relaying an agent's body unchanged. |
| `GET /chio/proofs/authority` | sidecar | evaluate class | Same as the second. |

**Sidecar mode, for the SDK cards (a8a-3a to 3d).** The middleware reserves the two `/v1/proofs/` paths and relays them to the two `/chio/proofs/` routes with the evaluate credential, body and answer unchanged. On every other request it copies the `x-chio-proof-handle` header into the envelope member `caller_proof_handle`, removes the header before the application handler runs, and verifies nothing. An envelope may carry `caller_proof` or `caller_proof_handle`, never both. The envelope's `caller.verified` and `caller.verified_source` are ignored on input (a8i-1a). A sidecar cannot know a peer certificate that the application server terminated, so **`SubjectProof` is the only verified source in sidecar mode**.

**Replay authority, for clients (ruled 2026-12-11, replacing the earlier ruling).** A proof must name the deployment's replay authority, and the first proof a client signs is for a request it makes before it has seen any answer. So the value is deployment configuration that the client holds before its first request: every SDK takes it as a required configuration value with no default. Its name is **`proof_replay_authority`** and its type is the JSON object form of `chio_kernel::dpop::authority::DpopReplayAuthority` (five members: `destination_store_uuid`, `dpop_authority_id`, `expectation_id`, `proof_ttl_secs`, `max_clock_skew_secs` [V `dpop/authority.rs:20-28`]); a client copies it into the proof unchanged. For convenience and diagnostics the server also publishes it: `GET /v1/proofs/authority` answers `{"proof_replay_authority": {..}, "proof_handle_ttl_secs": 60}`. A production client pins the value in configuration and does not fetch it per run. a8a's capability presentation answer does not need to carry it.

**What a fetched value risks, exactly.** The value is public (every agent signs it; it is not a credential [V, type doc comment]). A client that fetches it from an endpoint an attacker chose, and then sends that endpoint its proofs, hands the attacker proofs whose verifier name the real server also accepts, because the attacker can simply relay the real server's value. Each such proof is still bound to one method, path, query, body digest, capability id and nonce, and is valid for `proof_ttl_secs`; the attacker can present it once to the real server for exactly that request inside that window, if the client did not get there first. That is the same exposure as sending any proof to the wrong host, and pinning the value does not remove it: what removes it is the client's TLS check of the server it talks to. What pinning does add: a client pointed at the wrong deployment by mistake signs proofs that deployment refuses, and a fetched value with a very long `proof_ttl_secs` (the type allows up to 3600) cannot widen the window the client signs for. SDKs that fetch must therefore compare the fetched object with the pinned one when one is configured, and refuse on any difference.

**Result.** After `authenticate_caller`, `caller.verified_source()` is `SubjectProof { subject_key }`, or `MtlsPeerAndSubjectProof { fingerprint, subject_key }` when the connection also has a verified client certificate. `subject_key.key()` is the key that signed the proof. Nothing has yet tied that key to a capability: the consumer compares it with `capability.subject` (a8a does at `present`; `HttpAuthority` does for proof-required grants; the approval submit handler does below).

**Every use needs a fresh proof.** A request with no handle and no inline proof has no `SubjectProof` source.

**Rust helper.** `chio_http_core::caller_proof::sign_http_proof(..)` builds a valid `caller_proof` string. It is an ordinary public function of the crate, behind no feature and not test-only, so `chio-cli` can call it: the command that signs and presents a proof for scripts, samples and non-Rust drivers is `a8a-6-cli-present.md` (owned by the capability card author), and it uses this function, the presentation route, the handle form and the authority route defined here.

## 1. Goal

On `origin/main` the HTTP path never checks a proof of possession: `HttpAuthority` sends `dpop_proof: None` to the kernel (`crates/platform/chio-http-core/src/authority.rs:1047` [V]) and refuses every capability whose grant requires one ("proof-required capabilities require kernel-mediated dispatch", lines 1422 to 1445 [V]). The reason given there is real: the authority mints an internal capability for the kernel call, so the caller's proof cannot be passed through as the kernel's `dpop_proof`.

After this card the authority verifies the caller's proof itself, before projection: signature under the key the proof names, bound to this method, path, query and body, fresh, and never seen before. A verified proof becomes a `VerifiedCallerSource`, and a proof-required capability is accepted when that key is its subject.

## 2. Branch

`pq/a8i-2`, from arc `main` after a8i-1a and a8h. Solo merge, green PR.

## 3. Files and crates

### The proof and what binds it

The proof is a `DpopProof` whose body fields are set as follows. No new signed schema id and no new signed wire type: this is why the cutover changes no shape (section 4).

| Field | Value for an HTTP request |
|---|---|
| `schema` | `chio.dpop_proof.v1` |
| `replay_authority` | The `DpopReplayAuthority` the authority was built with (`HttpAuthorityBuilder::dpop_replay_authority`, `authority.rs:348` [V]; `chio-api-protect` already takes it from its config, `src/proxy/config.rs:53` [V]). It names the verifier, so a proof made for one deployment is refused by another. |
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

- **A proof is bound to:** method, path, query, body digest (through `action_hash`); the verifier (through `replay_authority`); the capability id; the signer key.
- **Time window of a proof:** `issued_at + proof_ttl_secs >= now` and `issued_at <= now + max_clock_skew_secs`, both from the configured `DpopReplayAuthority` (`proof_ttl_secs()`, `max_clock_skew_secs()`, `dpop/authority.rs:82-87` [V]), checked with `chio_kernel::dpop::dpop_freshness_admits` (`dpop.rs:218` [V]).
- **Nonce:** each `(nonce, signer key)` is accepted once inside the window, whether the proof arrives inline or at the presentation endpoint. Presenting the same proof twice does not give two handles.
- **A handle is single use:** it is removed from the store by the first lookup, before any comparison. A second request with it is refused as unknown. A request that sends it with another method, path, query or body is refused and the handle is spent.
- **Where the two stores live:** in the `HttpAuthority` value, in process memory: a `chio_kernel::dpop::DpopNonceStore` (`dpop.rs:194` [V]; fails closed when full, `DpopError::Capacity`, `dpop.rs:437-443` [V]) and the `ProofHandleStore` below. Neither is durable or shared between processes.
- **Restart:** the authority records the clock at construction and refuses every proof with `issued_at <= started_at`. A proof seen by the previous process therefore cannot be replayed into the new one. Handles do not survive a restart. An honest client signs a new proof and retries.
- **Replicas (ruled 2026-12-11: accepted and documented).** Two replicas of one deployment do not share either store. Consequences: (1) a proof captured in transit could be accepted once by another replica inside its window, except on a presentation over mTLS, where a8a binds the handle to the certificate (ruling of 2026-12-12); (2) a proof handle is known only to the replica that issued it, so a replicated deployment must route a client's presentation and its next request to the same replica, or the request is refused with `401`. The sidecar logs a startup warning (below). The shared store is the named follow-up in section 6 (`a8n-shared-handle-store`). Accepted for Phase A on the same basis as the capability handle registry.

### crates/platform/chio-http-core

| Path | Change |
|---|---|
| `Cargo.toml` | Add `base64 = { workspace = true }`. |
| `src/caller_proof.rs` (new) | `HttpProofBinding`, `ProofRequest`, `sign_http_proof`, the private verifier. Below. |
| `src/proof_handle.rs` (new) | `ProofHandleStore`, the handle text form, `PresentedProofHandle`. Below. |
| `src/presented.rs` (new) | The trait `PresentedCapabilities` and `PresentedCapabilityError`. Below. |
| `src/caller_auth.rs` | `CallerEvidence` gains `pub proof: Option<ProofCarrier<'a>>` and `pub request: Option<ProofRequest<'a>>`, and a constructor `pub fn new(tls_peer: Option<&'a chio_tls::PeerCertificate>, proof: Option<ProofCarrier<'a>>, request: ProofRequest<'a>) -> Self`. `CallerAuthError` gains the variants below. `authenticate_caller` is extended (below). |
| `src/identity.rs` | `CallerIdentity` gains a private `#[serde(skip)] proof_capability_id: Option<String>` and `pub fn proof_capability_id(&self) -> Option<&str>`; `pub(crate) fn with_proof(self, source, capability_id)`. |
| `src/request.rs` | `ChioHttpRequest` (line 16 [V]) gains `#[serde(default, skip_serializing_if = "Option::is_none")] pub caller_proof: Option<String>` and the same for `pub caller_proof_handle: Option<String>`; `new` sets both `None`. |
| `src/authority.rs` | Builder and struct: keep a clone of the replay authority, build the nonce store and the handle store (below), add `present_caller_proof` and `proof_replay_authority`. `validate_capability_token` (line 1359 [V]) and `validate_presented_capability` each gain a parameter `proof: Option<(&PublicKey, &str)>` (the proven key and the proof's `capability_id`), filled in `prepare` (line 745 [V]) from `input.caller.verified_source()` and `input.caller.proof_capability_id()`. Rule changes below. |
| `src/lib.rs` | `pub mod caller_proof; pub mod proof_handle; pub mod presented;` and re-exports. |
| `src/authority/tests.rs`, tests in the two new files | Section 7. |

```rust
// caller_proof.rs
pub const HTTP_PROOF_BINDING_SCHEMA: &str = "chio.http_proof_binding.v1";
/// Decoded proof JSON may not exceed this. Sized for an ML-DSA-87 signature and key in hex.
pub const MAX_HTTP_PROOF_BYTES: usize = 16 * 1024;
pub const PROOF_PRESENT_PATH: &str = "/v1/proofs/present";
pub const PROOF_AUTHORITY_PATH: &str = "/v1/proofs/authority";
/// Largest body `POST /v1/proofs/present` accepts.
pub const MAX_PROOF_PRESENT_BODY_BYTES: usize = 24 * 1024;

/// The request the proof must be bound to. Built by the adapter from what it received.
#[derive(Clone, Copy)]
pub struct ProofRequest<'a> {
    pub method: HttpMethod,
    pub path: &'a str,
    pub query: &'a std::collections::HashMap<String, String>,
    pub body_sha256: Option<&'a str>,
}

/// How the proof reached this process.
#[derive(Clone, Copy)]
pub enum ProofCarrier<'a> {
    /// The `x-chio-proof-handle` value, or `caller_proof_handle` from an envelope.
    Handle(&'a str),
    /// A `caller_proof` string from a request body, for a capability already presented to this process.
    Inline(&'a str),
    /// A `caller_proof` string that arrives in the same body as the capability token itself
    /// (capability presentation). The caller of `authenticate_caller` must already have checked
    /// the token's issuer, signature and validity time; these two values come from that token.
    InlineWithCapability { proof: &'a str, capability_id: &'a str, subject: &'a chio_core_types::crypto::PublicKey },
}

pub fn http_proof_action_hash(request: &ProofRequest<'_>) -> Result<String, chio_core_types::Error>;

/// Build a `caller_proof` string. For clients and tests.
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

```rust
// proof_handle.rs
pub const PROOF_HANDLE_HEADER: &str = "x-chio-proof-handle";
/// Wire label. A handle is this label followed by 64 lowercase hex characters.
pub const PROOF_HANDLE_LABEL: &str = "prfh1.";
pub const PROOF_HANDLE_BYTES: usize = 32;
pub const PROOF_HANDLE_WIRE_LEN: usize = 70;
pub const PROOF_HANDLE_TTL_SECS: u64 = 60;
pub const DEFAULT_PROOF_HANDLE_CAPACITY: usize = 16_384;
pub const DEFAULT_PROOF_HANDLES_PER_KEY: usize = 64;

/// The answer of the presentation endpoint.
/// `{"proof_handle": "prfh1....", "expires_at": 1234}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PresentedProofHandle { pub proof_handle: String, pub expires_at: u64 }

pub struct ProofHandleStore { /* Mutex<HashMap<[u8; 32], Record>>, capacity, per_key, rng: Arc<dyn chio_core_types::rng::Rng + Send + Sync> */ }
// Record: subject_key: PublicKey, capability_id: String, action_hash: String, expires_at: u64
```

Rules of the store (it has no public constructor that skips them; `HttpAuthority` owns the one instance):

- **Insert.** Draw 32 bytes from the `Rng` (`chio_kernel::rng::OsEntropyRng` in production, the type a8a and a8c use; a fixed `Rng` in tests). Key the record by the SHA-256 of the 32 bytes; the handle itself is never stored. Before inserting, drop every record with `expires_at <= now`. Then, if the store holds `capacity` records, or `per_key` records with this `subject_key`, return `ProofStoreUnavailable` and insert nothing. No live record is ever evicted.
- **Take.** Refuse any value that is not `prfh1.` plus 64 lowercase hex characters with `ProofHandleUnknown`, without touching the store. Otherwise remove the record under the hash and return it; a missing record is `ProofHandleUnknown`. The removal happens before the caller compares anything, so every handle is looked up at most once.
- **Why 60 seconds.** A handle only has to live from the answer of the presentation call to the arrival of the next request from the same client. The kernel's own proof window is configurable up to 3600 seconds (`MAX_DURABLE_DPOP_TTL_SECS`, `dpop/authority.rs:12` [V]); a handle must not extend a proof, so `expires_at = min(now + 60, issued_at + proof_ttl_secs)`. The number is a constant, not an option.
- **Size.** A record holds one public key (32 bytes today, 2,592 after the cutover), a capability id, a 64-character hash and a time. At capacity that is about 46 MiB after the cutover. State this in the doc comment of `DEFAULT_PROOF_HANDLE_CAPACITY`.
- A poisoned mutex is `ProofStoreUnavailable`. No `unwrap`, `expect` or `panic!` outside `#[cfg(test)]`.

```rust
// presented.rs
/// What the authority asks about a capability before it spends work on a proof.
/// a8a's `CapabilityHandleRegistry` implements it.
pub trait PresentedCapabilities: Send + Sync {
    /// The subject key of a capability that was presented to this process and still has a live
    /// handle at `now`. `Ok(None)` when there is none.
    fn presented_subject(&self, capability_id: &str, now: u64)
        -> Result<Option<chio_core_types::crypto::PublicKey>, PresentedCapabilityError>;
}
#[derive(Debug, thiserror::Error)]
#[error("presented capability lookup is unavailable")]
pub struct PresentedCapabilityError;
```

The trait lives in this card so that a8i-2 can merge before a8a (the ruled chain). `HttpAuthorityBuilder` gains `pub fn presented_capabilities(mut self, lookup: Arc<dyn PresentedCapabilities>) -> Self`, and `HttpAuthority` gains `pub fn with_presented_capabilities(self, lookup: Arc<dyn PresentedCapabilities>) -> Self` for the constructors that take no builder (`new`, `new_ephemeral` and the three `*_approval_store*` forms, `authority.rs:465-540` [V]). Both are this card's; a8a calls them and does not define them. Until a8a merges and passes its registry, no production code sets it, and every proof that needs the lookup is refused with `ProofUnavailable`: fail closed. This card's tests use a small map that implements the trait.

New `CallerAuthError` variants (the enum is `#[non_exhaustive]` from a8i-1a):

```rust
#[error("caller proof is not accepted by this authority")] ProofUnavailable,
#[error("caller proof is malformed")] ProofMalformed,
#[error("caller proof does not match this authority or request")] ProofBinding,
#[error("caller proof is outside its validity window")] ProofStale,
#[error("caller proof names a capability this process does not hold")] ProofCapabilityUnknown,
#[error("caller proof is not signed by the capability subject")] ProofSignerNotSubject,
#[error("caller proof signature is invalid")] ProofSignature,
#[error("caller proof was already used")] ProofReplayed,
#[error("caller proof handle is unknown or already used")] ProofHandleUnknown,
#[error("caller proof handle has expired")] ProofHandleExpired,
#[error("caller proof store is unavailable")] ProofStoreUnavailable,
```

`HttpAuthority` state: `presented_capabilities: Option<Arc<dyn PresentedCapabilities>>`, `caller_proof_authority: Option<DpopReplayAuthority>`, `caller_proof_nonces: Option<DpopNonceStore>`, `caller_proof_handles: ProofHandleStore`, `caller_proof_not_before: u64`. In `HttpAuthorityBuilder::build`, where `self.dpop_replay_authority` is consumed (line 431 [V]), clone it first; when it is `Some`, build `DpopNonceStore::new(chio_kernel::dpop::DEFAULT_DPOP_NONCE_STORE_CAPACITY, Duration::from_secs(authority.proof_ttl_secs() + authority.max_clock_skew_secs()))` and read `caller_proof_not_before` from the kernel clock the way `prepare` reads `now` (lines 719 to 723 [V]).

```rust
impl HttpAuthority {
    /// `None` when the authority was built without a replay authority.
    pub fn proof_replay_authority(&self) -> Option<&DpopReplayAuthority>;

    /// Verify a proof and store a single-use handle for it. Used by the two presentation routes.
    pub fn present_caller_proof(&self, encoded: &str) -> Result<PresentedProofHandle, CallerAuthError>;
}
```

One private function `verify_proof(&self, encoded, reference) -> Result<VerifiedProof, CallerAuthError>` holds steps 1 to 7 and is called from every path. `reference` is private: `Registry`, or `Token { capability_id, subject }`. `VerifiedProof` is private: `subject_key`, `capability_id`, `action_hash`, `issued_at`. The first failure returns and nothing is stored:

1. No configured replay authority: `ProofUnavailable`.
2. Length of `encoded` over `MAX_HTTP_PROOF_BYTES * 4 / 3 + 4`, bad base64url, or JSON that does not decode into `DpopProof` through `crate::input::decode` with the byte limit: `ProofMalformed`. Nonce length outside 16 to 128, or `action_hash` not 64 lowercase hex characters: `ProofMalformed`.
3. `body.schema != DPOP_SCHEMA`, `body.replay_authority != configured`, or `tool_server` or `tool_name` not the two constants: `ProofBinding`.
4. `body.issued_at <= caller_proof_not_before`, or `!dpop_freshness_admits(now, issued_at, &config)`: `ProofStale`.
5. The capability gate, before any signature work. With `Registry`: no configured lookup is `ProofUnavailable`; `presented_subject(&body.capability_id, now)` returning `Ok(None)` is `ProofCapabilityUnknown`, `Err(_)` is `ProofStoreUnavailable`, and `Ok(Some(key))` with `key != body.agent_key` is `ProofSignerNotSubject`. With `Token`: `capability_id != body.capability_id` is `ProofCapabilityUnknown`; `subject != &body.agent_key` is `ProofSignerNotSubject`.
6. `chio_core_types::crypto::verify_wrapped(&body.agent_key, DPOP_SCHEMA, &proof.body, &proof.signature)` (`crates/core/chio-core-types/src/crypto.rs:972` [V]) fails: `ProofSignature`.
7. `nonces.check_and_insert_through(&body.nonce, &format!("http:{}", sha256_hex(body.agent_key.to_hex().as_bytes())), issued_at + proof_ttl_secs)`: `Ok(false)` is `ProofReplayed`; `Err(_)` is `ProofStoreUnavailable`. The insert is last so a forged proof can neither burn a nonce nor fill a store.

What an unauthenticated party can make the server do: decode at most 24 KiB and do one map lookup. A signature is checked only for a proof that names a held capability and its subject key, and a slot is taken only after that signature passes. The per-key and global caps stay as a second bound.

`present_caller_proof`: `verify_proof` with `Registry`, then insert into the handle store with `expires_at` as above, then return the handle. The request binding is not compared here: the handle carries the proof's `action_hash` and it is compared when the handle is used.

`authenticate_caller` with `evidence.proof == Some(carrier)`; `evidence.request` is `None`: `ProofBinding`.

- `Inline(encoded)`: `verify_proof` with `Registry`; `InlineWithCapability { .. }`: `verify_proof` with `Token`. Then `action_hash != http_proof_action_hash(request)` is `ProofBinding`. (The nonce is already spent at that point, which is correct: the proof was shown to this verifier.)
- `Handle(text)`: take the record; `expires_at <= now` is `ProofHandleExpired`; `record.action_hash != http_proof_action_hash(request)` is `ProofBinding`. No signature is checked again.
- Then attach `SubjectProof { subject_key }`, or `MtlsPeerAndSubjectProof` when `evidence.tls_peer` is also `Some`, and record `proof_capability_id`.

A presented proof or handle that fails is an error, never a silent fall back to unverified or to mTLS alone. With no proof, behaviour is a8i-1a's.

Capability rules in `validate_capability_token`:

- Replace the refusal at lines 1422 to 1445 [V]: when the grant requires proof, accept only if `proof` is `Some((key, id))` with `key == &token.subject` and `id == token.id`; otherwise refuse with "capability requires a proof of possession by its subject". Update the comment: the caller's proof is verified at the HTTP authority; the internal capability and the kernel's own `dpop_proof` field (line 1047, still `None`) are not involved.
- For any presented capability, when the caller carries a proof: `id != token.id` refuses with "proof of possession names another capability". (A proof for capability A does not accompany capability B.)

### crates/protocol/chio-tower

| Path | Change |
|---|---|
| `src/evaluator.rs` | `ChioEvaluator::new` and `new_ephemeral` build the authority with `HttpAuthority::new` and `new_ephemeral` (lines 89 to 110 [V]), which set no replay authority, and no file under `crates/protocol/chio-tower/src` names `dpop_replay_authority` [V]. So a tower host cannot accept a proof today. Add `pub fn dpop_replay_authority(mut self, authority: DpopReplayAuthority) -> Self` to the evaluator builder (`ChioEvaluator::builder`, line 115 [V]) and pass it to the `HttpAuthorityBuilder` it wraps. An evaluator from `new` or `new_ephemeral` answers every proof with `ProofUnavailable`; say so in their doc comments. |
| `src/service.rs` | Reserve the two paths the way a8a reserves `POST /v1/capabilities/present`: `POST /v1/proofs/present` reads at most `MAX_PROOF_PRESENT_BODY_BYTES`, decodes `{"caller_proof": String}` (unknown members refused), calls `present_caller_proof`, answers `201` with `PresentedProofHandle`; `GET /v1/proofs/authority` answers `200` `{"proof_replay_authority": .., "proof_handle_ttl_secs": 60}` or `404` when the authority has none. Neither reaches the inner service. Any other method on these paths is `405`. |
| `src/service.rs` | The `authenticate_caller` call a8i-1a added at line 98 [V] moves below `buffer_request_body` (line 100 [V]) because the binding includes the body digest. For the payload-too-large branch (lines 103 to 110 [V]) keep using the unverified extractor result. Evidence: `CallerEvidence::new(tls_peer, single_header(&headers, PROOF_HANDLE_HEADER).map(ProofCarrier::Handle), ProofRequest { method, path: &path, query: request_metadata.query(), body_sha256: body_hash.as_deref() })`. Two `x-chio-proof-handle` headers: `401`. `Err(_)` from authentication: `401`, body `{"error":"chio_caller_proof_refused"}`; `ProofStoreUnavailable` is `503`; no upstream call, and a deny receipt is signed through the existing transport-deny path (`TransportDenyInput`, `authority.rs:123` [V]). |
| `src/service.rs` | Remove `x-chio-proof-handle` from the request before it is forwarded to the inner service. |
| `README.md` | The two reserved paths and the header. |
| `tests/axum_integration.rs`, `tests/tonic_integration.rs` | Section 7. |

### crates/products/chio-api-protect

| Path | Change |
|---|---|
| `src/proxy/router.rs` | Mount `chio_http_core::PROOF_PRESENT_PATH` (post) and `PROOF_AUTHORITY_PATH` (get) on the proxy listener next to a8a-2's `CAPABILITY_PRESENT_PATH` route, with no credential. Mount `/chio/proofs/present` (post) and `/chio/proofs/authority` (get) in the evaluate route group a8h creates. All four use two handlers in a new `src/proxy/caller_proof.rs`; the sidecar pair differs only in its route group. |
| `src/proxy/router.rs` | `proxy_handler` (line 150 [V]): build the evidence from the single `x-chio-proof-handle` header and the method, path, query map and body hash it already computes, and pass it to the evaluator call from a8i-1a. Strip the header before the upstream request. |
| `src/evaluator.rs` | `evaluate_chio_request` (lines 381 to 431 [V]): take `caller_proof` and `caller_proof_handle` out of the envelope. Both `Some`: refuse with `ProofMalformed`. Otherwise `let caller = self.authority.authenticate_caller(caller, CallerEvidence::new(None, carrier, ProofRequest { method, path: &path, query: &query, body_sha256: body_hash.as_deref() }))?` before building `HttpAuthorityInput` (line 410). The TLS peer is always `None` here: the sidecar's own connection belongs to the middleware, not to the caller. |
| `src/error.rs` | Map the new variants: all `401` `{"error":"chio_caller_proof_refused"}` (one body for every proof and handle failure, so the answer is not an oracle), `ProofStoreUnavailable` `503` `{"error":"chio_caller_proof_store_unavailable"}`. |
| `src/proxy/approval.rs` | `submit_approval_handler` as in "Sidecar-native routes" below. |
| `src/proxy/config.rs` | `ProtectConfig` (line 11 [V]) gains `/// Number of processes the operator runs behind one name. Used only for a startup warning.` `pub declared_replicas: u32` (default 1; 0 is a configuration error). It changes no behaviour: nothing but `replica_proof_warning` reads it. It is removed by `a8n-shared-handle-store`, together with the warning and the CLI flag. |
| `src/proxy/state.rs` | At startup, after the evaluator is built (line 535 [V]): when `declared_replicas > 1`, `dpop_replay_authority` is `Some`, and the listener has no client CA (`transport.tls_client_ca` from a8i-1a is `None`), log one `tracing::warn!` with the text returned by a new `pub(crate) fn replica_proof_warning(config: &ProtectConfig) -> Option<String>`: `"caller proofs and proof handles are held per process: with <n> declared replicas and no client certificates a proof can be accepted once by each replica, and a proof handle is known only to the replica that issued it"`. With a client CA and more than one replica the warning names only the handle half. |
| `crates/products/chio-cli/src/cli/types/runtime.rs`, `src/cli/dispatch/api_mcp.rs`, `src/cli/runtime.rs` | `chio api protect` gains `/// Number of replicas of this service behind one name (for startup warnings).` `#[arg(long, default_value_t = 1)] declared_replicas: u32`, threaded the way `allow_anonymous_reads` is (`types/runtime.rs:953`, `api_mcp.rs:22, 32`, `runtime.rs:472, 521, 632` [V]). |
| `src/proxy/tests/caller_identity.rs` | Section 7. |

### Sidecar-native routes: capability presentation and approval submission

Two sidecar routes take a body the agent wrote and are relayed by SDK middleware that holds only the evaluate credential (a8h).

| Route | Rule |
|---|---|
| `POST /v1/capabilities/present` and `POST /chio/capabilities/present` (a8a, a8a-2 own both handlers and body shapes) | The proof is the body member `caller_proof`, on both listeners; there is no handle form on these routes. The binding is the request the agent made to the application: `ProofRequest { method: Post, path: "/v1/capabilities/present", query: empty, body_sha256: SHA-256 of the UTF-8 bytes of the string value of the `capability` member }`. The agent's body is `{"capability": "<token JSON string>", "caller_proof": "<proof>"}`; the digest covers the token string only, because a proof cannot sign a body that contains itself. A direct listener and the sidecar compute the same digest: a relay refuses a presentation request with a query string and forwards the agent's body unchanged (a8a-2 carries it as the member `presentation` of its sidecar body), and the sidecar reads `capability` and `caller_proof` out of those bytes. `caller_proof` is required on these routes (lead ruling 2026-12-12): a caller identified only by an mTLS certificate cannot present, and a8a answers it with its uniform `401` `capability_presentation_refused`. With an mTLS peer and a proof the source is `MtlsPeerAndSubjectProof`, and a8a binds the handle to the certificate only. A proof handle header on a presentation request is not read. Order in the handler: (1) check the token's issuer, signature and time (a8a); (2) `authenticate_caller` with `ProofCarrier::InlineWithCapability { proof, capability_id: &token.id, subject: &token.subject }`; (3) a8a's `present_capability`. Step 1 comes first so that a proof is never verified, and no nonce is stored, for a token no trusted issuer signed. |
| `POST /approvals/submit` (`src/proxy/approval.rs:188-293` [V]) | Today the handler checks only that `requested_by` equals `capability.subject` by value (lines 196 to 203 [V]); nobody proves holding the key, and after a8h any holder of the evaluate credential can submit in the name of any capability it can read. Change: read the body bytes first, then authenticate with the single `x-chio-proof-handle` header of the request and `ProofRequest { method: Post, path: "/approvals/submit", query: empty, body_sha256: SHA-256 of the body bytes }`. Require a verified source whose `subject_key.key()` equals `body.capability.subject` and whose `proof_capability_id()` equals `body.capability.id`. Otherwise answer `401` `{"error":"chio_caller_proof_refused"}` before any kernel call. The `requested_by` check stays. `read_body` (used at line 192) must give the handler the raw bytes as well as the decoded value; add a sibling helper if it does not. The submitter gets the handle from `POST /chio/proofs/present` first, and that presentation succeeds only if the same capability was presented to this sidecar process before (`POST /chio/capabilities/present`). So a submission is three calls on a cold start: capability, proof, submit. Who calls it: SDK client code calls this route directly and builds the whole body itself (`sdks/python/chio-sdk-python/src/chio_sdk/client.py:934-947` [V]; no middleware rewrites it), so the signer signs exactly what the sidecar receives. The carrier is a handle, which is not a signature. |

**Is there a route whose proof is not tied to a presented capability? No.** Every path into `verify_proof` passes the capability gate: the two capability presentation routes take the token itself as the reference, and everything else (the proof presentation routes, the envelope's inline `caller_proof`, the handle on `/approvals/submit`) needs the capability in the registry. A sidecar-mode deployment reaches all of these only with the evaluate credential as well.

What this closes, named for a8h: (1) approval submission in another subject's name; (2) an evaluate-credential holder asserting its own `caller`: the envelope's `verified` flag and source are ignored (a8i-1a) and a source exists only where the sidecar verified a proof itself.

`POST /approvals/{id}/respond` and a verified approver: the type serves it without change. An approver who presents a proof for the respond request arrives as `SubjectProof { subject_key }`, and the handler can require `subject_key.key()` to be in the approver roster (`require_current_approver`, line 41 [V]). That is not built here; a8h keeps the route on the control token.

### Spec and docs

| Path | Change |
|---|---|
| `spec/HTTP-SUBSTRATE.md` | In the "Caller identity" subsection from a8i-1a: the two carriers, the four routes and their credential class, the handle form, lifetime and single-use rule, the proof field table and `HttpProofBinding`, the replay rules, the error answers, the sidecar rule (middleware relays and forwards, sidecar verifies, no mTLS source), and the replica consequences. State that no signature is ever accepted from a header. |
| `spec/schemas/chio-http/v1/chio-http-request.schema.json` [V, the file exists; contents not read] | Add optional `caller_proof` (string, at most 22,000 characters) and `caller_proof_handle` (string, pattern `^prfh1\.[0-9a-f]{64}$`). If the schema forbids both together with `not`/`allOf` elsewhere, follow that style; otherwise state the rule in the description. `caller-identity.schema.json` in the same folder is a8i-1a's. |
| `spec/schemas/chio-http/v1/proof-present-request.schema.json`, `proof-present-response.schema.json`, `proof-authority-response.schema.json` (new) | The three bodies above, in the style of `evaluate-request.schema.json` in the same folder [V, name only]. Register them wherever that folder's schemas are listed (find the list with `git grep -n 'evaluate-request.schema.json' HEAD -- spec scripts crates/tooling`). |
| `crates/platform/chio-http-core/ARCHITECTURE.md`, `crates/products/chio-api-protect/README.md` | The verification order, the two stores, the replica note, `--declared-replicas`. |

## 4. Plan corrections that apply

- Plan steward requirements: fail closed; replay protection stated (section 3); tests for each source, a forged proof, a replayed proof and a proof under the wrong key (section 7); the sidecar verifies and the middleware only forwards; no bare `verified` flag in the envelope.
- **Carrier (lead ruling 2026-12-11): present, then reference.** The proof is posted in a body to a Chio endpoint and the proxied request carries only a handle. The handle is single use, bound to method, path, query and body digest, with a short lifetime (60 seconds here). No signature travels in a header: the `x-chio-proof` header of the first draft of this card is deleted. The sidecar envelope keeps the proof in its body. This matches master plan 5.2, "DPoP proofs travel in the request body".
- **Capability first (ruling 2026-12-11):** a proof is stored only if its capability id resolves, in the a8a registry on that process, to a presented capability whose subject key equals the proof's signer; the lookup runs before the signature check. Per-key and global caps stay.
- **Replicas (lead ruling 2026-12-11):** accepted as is, with a startup warning when a deployment declares more than one replica without mTLS, and a named follow-up for a shared store (section 6). `--declared-replicas` as the signal for the warning is accepted.
- **Replay authority (ruled 2026-12-11, replacing the ruling that put it in the presentation answer):** it is required client configuration with no default, named `proof_replay_authority`; the server publishes it on an unauthenticated GET for convenience and diagnostics; the residual of fetching it is stated at the top of this card.
- **Presentation through a sidecar (ruled 2026-12-11):** the proof is a body member and binds to the request the agent made to the application, not to the body the middleware builds.
- Section 5.2: "`agent_key_id` in DPoP". **What changes at the cutover, exactly:** the proof is the kernel's `DpopProof`, so the wave that turns `DpopProofBody::agent_key: PublicKey` (`dpop.rs:104` [V]) into `agent_key_id: KeyId` and the signature into ML-DSA-87 changes this path in four places and nowhere else: (1) step 5, the key passed to `verify_wrapped` is resolved from `agent_key_id` through the key directory instead of read from the proof; (2) step 6 and the per-key quota, the id is built from the key id; (3) `ProvenSubjectKey`'s inner type and the comparisons with `token.subject`; (4) `sign_http_proof`'s key parameter. The routes, the handle, the envelope members, `HttpProofBinding`, the field table, the order of checks and every error stay. A proof grows from about 700 bytes to about 13 KiB; the limits above already allow it.
- Section 6: this card lands before the cutover and adds no new signed schema id.

## 5. Dependencies and overlaps

**Must merge first:** a8i-1a; a8h (the evaluate route group). Ruled chain to `main`: a7a, a8i-1a, a8h, a8i-2, a8a. This card does not need a8i-1b: it uses `chio_tls::PeerCertificate::for_tests` where a test needs an mTLS peer, and two listener tests are deferred (section 7).

**What a8a must do when it merges after this card:** implement `PresentedCapabilities` for its registry (the lookup is by capability id, not by handle) and pass it to `HttpAuthorityBuilder::presented_capabilities`; call `authenticate_caller` with `InlineWithCapability` in its two presentation handlers, after its own token checks. Until then the proof paths are refused in production builds. **Consumers:** a8a, a8a-2, the a8a-3x SDK cards (they sign proofs, call the presentation route, and forward the handle).

| File | Other card | Owner |
|---|---|---|
| `crates/platform/chio-http-core/src/authority.rs` | a8a (`present_capability`, `resolve_capability_handle`, calls `validate_capability_token` with `None` tool), a8g (execution nonce) | a8i-2 owns the two new parameters, the proof-required rule and the accessor. Whichever of a8a and a8i-2 merges second adds the argument at the other's call site; a8a passes the caller's proof the same way `prepare` does. |
| `crates/platform/chio-http-core/src/request.rs` | a8a-2, a8g (envelope fields) | a8i-2 owns `caller_proof` and `caller_proof_handle`. |
| `crates/protocol/chio-tower/src/service.rs` | a8a (presentation route, reserved path) | a8i-2 owns the authentication block and the two proof routes; reuse a8a's reserved-path helper if a8a is merged. |
| `crates/products/chio-api-protect/src/evaluator.rs`, `proxy/router.rs`, `error.rs` | a8h, a8a-2 | a8h first. |
| `crates/products/chio-api-protect/src/proxy/approval.rs` | a8h moves `/approvals/submit` to the evaluate route group | a8h first; a8i-2 owns the proof check inside the handler. |
| `crates/products/chio-cli/src/cli/types/runtime.rs` and the two threading files | a8b, a8k (other subcommand's flags), a8h (`CHIO_SIDECAR_EVALUATE_TOKEN`) | Different lines. |
| `spec/HTTP-SUBSTRATE.md`, `spec/schemas/chio-http/v1/chio-http-request.schema.json` | a8a, a8a-2, a8g, a8h, a8i-1a, a8i-1b | a8i-2 owns the two members named above. |
| `crates/kernel/chio-kernel/src/dpop*` | wave cards | Not touched: only public items are called. |

## 6. Must not change

- `DpopProof`, `DpopProofBody`, `DPOP_SCHEMA`, and the kernel's own verification and durable replay custody for tool calls.
- The kernel request `HttpAuthority` builds (line 1039 [V]): `dpop_proof` stays `None`, `agent_id` stays the kernel agent.
- Behaviour of a request with no proof and no client certificate: unverified, as today.
- Capabilities with a security binding or an attenuation proof stay refused on this path (lines 1380 to 1403 [V]).
- No proof and no handle is ever logged, stored whole or put in a receipt. The stores hold a nonce, the hash of a key, the hash of a handle, and the record fields named above.
- No header carries a signature. A request that sends an `x-chio-proof` header gets no source from it; the header is not read.

**Out of scope, by name:**

- **`a8n-shared-handle-store`** (follow-up card, not written): one shared store for the replicas of a deployment, covering a8a's capability handle registry and this card's proof handle store and nonce store, which have the same problem. It is a condition of the `0.2.0-alpha.1` tag (lead ruling 2026-12-11), and it deletes `declared_replicas`, `--declared-replicas` and the startup warning. Until it lands, the replica consequences in section 3 hold and the startup warning is the only signal.
- **`a8k-mcp-proxy-thumbprint-option.md`**: mTLS thumbprints the MCP edge takes from a proxy header.
- A verified approver on `/approvals/{id}/respond`.
- Envoy: `a8a-5-envoy-ext-authz-capability-header.md`.
- The `chio` command that signs and presents a proof and prints a handle: `a8a-6-cli-present.md`.

## 7. Tests

`crates/platform/chio-http-core/src/caller_proof.rs` (unit; authority built with a test `DpopReplayAuthority`, a controllable clock and a fixed `Rng`). Inline carrier:

| Test | Asserts |
|---|---|
| `valid_proof_yields_subject_proof_source` | Source is `SubjectProof` with the signer key; `proof_capability_id()` is the signed id. |
| `valid_proof_on_an_mtls_connection_yields_both` | With `tls_peer` evidence: `MtlsPeerAndSubjectProof` with both values. |
| `replayed_proof_is_refused` | The same string twice: second is `Err(ProofReplayed)`. |
| `same_nonce_from_another_key_is_accepted` | Nonce uniqueness is per key. |
| `proof_under_the_wrong_key_is_refused` | Body names key A, signature by key B: `ProofSignature`; then the same nonce in a valid proof by A is still accepted (the forged one burned nothing). |
| `proof_for_another_method_path_query_or_body_is_refused` | Four cases, each `ProofBinding`. |
| `proof_for_another_authority_is_refused` | A different `DpopReplayAuthority`: `ProofBinding`. |
| `expired_and_future_proofs_are_refused` | `issued_at` older than the TTL, and beyond the skew: `ProofStale`. |
| `proof_issued_before_the_authority_started_is_refused` | `issued_at == started_at`: `ProofStale`. |
| `malformed_proofs_are_refused` | Not base64url, not JSON, unknown field, 15-character nonce, an `action_hash` in upper case, oversize: `ProofMalformed`. |
| `proof_without_a_configured_authority_is_refused` | Authority built without `dpop_replay_authority`: `ProofUnavailable`, and the caller is not returned unverified. |
| `full_nonce_store_fails_closed` | Store of capacity 1 holding a live nonce: `ProofStoreUnavailable`. |
| `action_hash_is_stable` | `http_proof_action_hash` of a fixed request equals a hex literal written in the test; query order does not change it. |

`crates/platform/chio-http-core/src/proof_handle.rs` and the handle carrier:

| Test | Asserts |
|---|---|
| `presented_proof_returns_a_handle_of_the_wire_form` | `prfh1.` plus 64 lowercase hex, 70 characters; `expires_at == now + 60`. |
| `handle_expiry_never_exceeds_the_proof` | Proof with 10 seconds left: `expires_at == issued_at + proof_ttl_secs`. |
| `handle_verifies_the_matching_request` | Source is `SubjectProof` with the signer key and the signed capability id. |
| `used_handle_is_refused` | The same handle on a second identical request: `ProofHandleUnknown`. |
| `handle_with_a_different_body_is_refused` | `ProofBinding`; then the right body with the same handle is `ProofHandleUnknown` (the handle was spent). |
| `handle_with_a_different_method_is_refused`, `handle_with_a_different_path_is_refused`, `handle_with_a_different_query_is_refused` | Each `ProofBinding`. |
| `expired_handle_is_refused` | Clock advanced 61 seconds: `ProofHandleExpired`. |
| `unknown_handle_is_refused` | A well-formed handle never issued: `ProofHandleUnknown`. |
| `malformed_handle_is_refused_without_a_lookup` | Wrong label, 63 hex characters, upper case hex, a `caph1.` capability handle: `ProofHandleUnknown`; the store is unchanged. |
| `same_proof_presented_twice_gives_one_handle` | Second `present_caller_proof` is `ProofReplayed`. |
| `proof_for_an_unknown_capability_is_refused_and_nothing_is_stored` | Valid signature, capability id not in the lookup: `ProofCapabilityUnknown`; handle store and nonce store are empty. |
| `proof_signed_by_a_key_that_is_not_the_subject_is_refused` | Capability held with subject A, valid proof by B: `ProofSignerNotSubject`; nothing stored. |
| `capability_lookup_runs_before_signature_verification` | A proof with a forged signature for an unknown capability returns `ProofCapabilityUnknown`, not `ProofSignature`. |
| `proof_without_a_configured_lookup_is_refused` | Authority built without `presented_capabilities`: `ProofUnavailable`. |
| `inline_proof_with_the_token_needs_no_lookup` | `InlineWithCapability` with a matching id and subject verifies with no lookup configured; a different id is `ProofCapabilityUnknown`; a different subject is `ProofSignerNotSubject`. |
| `forged_proof_is_not_stored` | A proof with a bad signature for a held capability and its subject key: `ProofSignature`; store length is 0. |
| `full_handle_store_fails_closed_without_evicting` | Capacity 2 with two live handles: the third presentation is `ProofStoreUnavailable`; both earlier handles still verify. |
| `per_key_quota_fails_closed` | 64 live handles for one key: the next for that key is `ProofStoreUnavailable`; another key is accepted. |
| `expired_handles_make_room` | Full store, clock advanced 61 seconds: a new presentation succeeds. |
| `store_holds_only_the_hash_of_a_handle` | No stored key equals the 32 handle bytes (compare with the fixed `Rng` output). |

`crates/platform/chio-http-core/src/authority/tests.rs`:

| Test | Asserts |
|---|---|
| `proof_required_capability_is_allowed_with_its_subjects_proof` | Grant with `dpop_required: Some(true)`, proof by the subject naming the capability id: verdict allow. Once inline, once through a handle. |
| `proof_required_capability_is_denied_without_a_proof` | Deny, reason contains "requires a proof of possession". |
| `proof_required_capability_is_denied_with_another_keys_proof` | A valid proof by a key that is not the subject: deny. |
| `proof_naming_another_capability_is_denied` | Deny, reason contains "names another capability". |
| `mtls_alone_does_not_satisfy_a_proof_required_capability` | `MtlsPeer` source only: deny. |

`crates/protocol/chio-tower/tests/axum_integration.rs`:

| Test | Asserts |
|---|---|
| `proof_handle_verifies_the_caller` | Present, then request with the handle: allowed; the upstream handler sees neither `x-chio-proof-handle` nor a request to `/v1/proofs/present`. |
| `proof_present_refuses_a_forged_proof` | Random base64url text: `401` `chio_caller_proof_refused`. |
| `replayed_request_is_401` | The identical request with the same handle twice: second is `401`; upstream called once. |
| `two_proof_handle_headers_are_401` | |
| `a_signature_in_a_header_is_never_read` | A valid proof string in `x-chio-proof` and no handle: the caller is unverified and a proof-required capability is denied. |
| `identity_headers_and_body_fields_never_verify` | `x-chio-verified: true`, `x-chio-subject-key`, a JSON body with `"verified": true`: caller stays unverified and a proof-required capability is denied. |
| `proof_authority_route_returns_the_configured_value` | `200` with the five members and `proof_handle_ttl_secs: 60`; `404` when none is configured. |
| `proof_present_body_limit` | A body over `MAX_PROOF_PRESENT_BODY_BYTES`: `413`; nothing stored. |

`crates/products/chio-api-protect/src/proxy/tests/caller_identity.rs`:

| Test | Asserts |
|---|---|
| `sidecar_verifies_an_inline_proof` | Envelope with `caller_proof` signed for the envelope's method, path, query and `body_hash`: allowed for a proof-required capability. |
| `sidecar_verifies_a_forwarded_handle` | `POST /chio/proofs/present` with the evaluate credential, then an envelope with `caller_proof_handle`: allowed. |
| `sidecar_refuses_an_envelope_with_both_carriers` | `401`. |
| `sidecar_proof_routes_need_the_evaluate_credential` | No credential and the control token: both refused, as a8h defines for evaluate-class routes; nothing stored. |
| `sidecar_ignores_envelope_verified_flag_and_source` | Envelope `caller` with `"verified": true` and a `verified_source` object, no proof: proof-required capability denied. |
| `sidecar_refuses_a_proof_for_another_request` | Proof signed for `/a`, envelope says `/b`: `401`. |
| `sidecar_refuses_a_replayed_proof_and_a_replayed_handle` | Same envelope twice, for each carrier: second `401`. |
| `proxy_proof_routes_are_not_forwarded_upstream` | The upstream test server records no request to `/v1/proofs/`. |
| `approval_submit_requires_the_subjects_proof` | With the evaluate credential and no handle: `401`, nothing stored. |
| `approval_submit_refuses_another_keys_proof` | A handle for a valid proof by a key that is not `capability.subject`, `requested_by` set to the subject: `401`. |
| `approval_submit_refuses_a_proof_for_another_body` | Proof signed over a different body digest: `401`. |
| `approval_submit_accepts_the_subjects_proof` | `201` with an approval id. |
| `approval_submit_needs_the_capability_presented_first` | Proof presentation for a capability this sidecar has not been shown: `401`; after `POST /chio/capabilities/present` the same flow succeeds. |
| `replica_warning_text` | `replica_proof_warning`: `None` for 1 replica; `None` with no replay authority; the full text for 3 replicas and no client CA; the handle-only text for 3 replicas with a client CA. |
| `zero_declared_replicas_is_a_config_error` | Startup refuses. |

Two tests need a listener that requests client certificates, which only a8i-1b provides: `proxy_proof_and_mtls_yield_both` (proxy listener, client certificate and a handle: the source is `MtlsPeerAndSubjectProof`) and `sidecar_never_reports_an_mtls_source` (sidecar listener with a client CA, a client certificate on the middleware's connection: the source is `SubjectProof`). Whichever of a8i-1b and a8i-2 lands second adds them; a8i-1b's card lists them too. Every test in the tables above sets up its capability in the test lookup first, unless it tests the gate.

## 8. Acceptance evidence

Run from the arc repo root on the build host.

1. `cargo check --workspace --all-targets` must end with `Finished`.
2. ```
   cargo test -p chio-http-core --lib caller_proof
   cargo test -p chio-http-core --lib proof_handle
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
4. One verifier: `git grep -nE 'verify_wrapped\(' HEAD -- crates/platform/chio-http-core/src crates/protocol/chio-tower/src crates/products/chio-api-protect/src` must print exactly one line, in `caller_proof.rs`.
5. No signature header: `git grep -n '"x-chio-proof"' HEAD -- crates/platform/chio-http-core/src crates/protocol/chio-tower/src crates/products/chio-api-protect/src` must print nothing (the tower test that sends the header lives under `tests/`).
6. Nothing is logged: `git grep -nE '(warn|info|debug|error|trace)!\(.*(caller_proof|proof_handle|encoded)' HEAD -- crates/platform/chio-http-core/src crates/protocol/chio-tower/src crates/products/chio-api-protect/src` must print nothing.
7. The handle comes from OS entropy: `git grep -n 'OsEntropyRng' HEAD -- crates/platform/chio-http-core/src/authority.rs crates/platform/chio-http-core/src/proof_handle.rs` must print at least one line, and `git grep -nE 'rand::|thread_rng|getrandom' HEAD -- crates/platform/chio-http-core/src/proof_handle.rs` must print nothing.
8. `python3 scripts/check-negative-assertions.py`, `python3 scripts/check-architecture-docs.py`, `python3 -I scripts/check-pq-bans.py --mode report` (with the arguments CI passes) must exit 0, with no new entry for these crates. The schema checks CI runs over `spec/schemas/chio-http/v1/` must pass with the three new files.

## 9. Unverified

- **[U]** `DpopNonceStore::new(capacity, ttl)` and `check_and_insert_through` take the system clock; the tests need a controllable one through `with_clock` (`dpop.rs:289` [V], signature not read).
- **[U]** `DpopReplayAuthority` construction in tests: `chio_kernel::dpop::test_authority()` is `pub(crate)` (`dpop.rs:558` [V]); build one with `DpopReplayAuthorityInput` (fields at `dpop/authority.rs:31-37` [V]).
- **[U]** `crate::input::decode` enforces a byte limit and rejects unknown fields for `DpopProof` (it is `deny_unknown_fields` [V]).
- **[U]** `chio_core_types::rng::Rng` and `chio_kernel::rng::OsEntropyRng` are named from `a8a-capability-by-reference.md` and `a8c-entropy-misuse.md`, not read on `origin/main` for this card. If a8c is not merged, use what a8a uses.
- **[U]** The contents of `chio-http-request.schema.json` and how schemas in that folder are registered and checked. The file exists [V].
- **[U]** That `ChioEvaluator::builder` wraps an `HttpAuthorityBuilder` it can pass the replay authority to; only lines 80 to 115 of `evaluator.rs` were read.
- **[U]** How a8a reserves a path in `chio-tower` (helper or inline match). Follow it.
- **[U]** That a8a's registry can answer a lookup by capability id (its store is keyed by the hash of a handle; it needs a second index or a scan). Sent to the capability card author.
- **[U]** `transport.tls_client_ca` is the field name a8i-1b gives the listener's client CA in `ServerTransportConfig`; read a8i-1a's merged code.
- **Presentation is unauthenticated on direct listeners, bounded by the capability gate.** What remains: a party that holds real capabilities from a trusted issuer can take 64 slots per subject key. A full store still fails closed with `503`.
- **Known cost.** Every request that needs a subject proof is two round trips. Reported to the plan steward with the ruling's other consequences.
- **Capability id before resolution.** With a capability handle, the authority learns the capability only after a8a resolves it, so the proof's `capability_id` is checked after the signature, in `validate_capability_token`. Between the two steps the caller is "holder of key K", not "holder of capability C". a8a's `present` must compare `subject_key` with `capability.subject` itself (its card says it does).
- **[U]** Clock skew at restart: a client whose clock is behind the server's is refused for up to that lag after a restart, because of the start fence.

## Binding ruling applied (plan steward, 2026-12-12)

Lead ruling, which replaces "both present binds both": every capability presentation carries a subject proof, including from an mTLS caller, and when an mTLS peer is present a8a binds the handle to the certificate fingerprint only. Nothing in this card's types changes: `VerifiedCallerSource` keeps its three cases and `authenticate_caller` still attaches `MtlsPeerAndSubjectProof` when both are present; a8a decides what the handle binds to. Two lines changed: the presentation row of the route table (the proof is required there) and the replica note. On the two presentation routes a8a answers every refusal, including a proof failure from this card's code, with its own uniform `401` body `capability_presentation_refused`; this card's `chio_caller_proof_refused` body is unchanged on every other route, including `/v1/proofs/present`.
