# A8i-1: verified caller identity, the type and the mTLS peer source

Master plan: section 5.2 (a capability handle is "valid only on the authenticated session or mTLS identity that presented it"), section 6 item A8. Approved by the plan steward on 2026-12-11 as `a8i-verified-caller-identity`; split in two. Size M. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[D]** library docs, not compiled; **[U]** not verified (section 9).

This is card 1 of 2. It defines the type every consumer uses and delivers the first verified source (the mTLS peer certificate). `a8i-2-subject-proof.md` adds the second source (a per-request proof of possession) and the sidecar envelope. Order: a8i-1, then a8i-2. `a8a-capability-by-reference.md` can compile against a8i-1 alone.

## Interface for consumers (a8a, a8a-2, a8h)

Final. Defined in `chio_http_core`, re-exported at the crate root.

```rust
impl CallerIdentity {
    /// The only public constructor. The result has no verified source.
    pub fn unverified(subject: String, auth_method: AuthMethod) -> Self;
    /// True exactly when `verified_source()` is `Some`.
    pub fn verified(&self) -> bool;
    pub fn verified_source(&self) -> Option<&VerifiedCallerSource>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum VerifiedCallerSource {
    MtlsPeer { fingerprint: MtlsPeerFingerprint },
    SubjectProof { subject_key: ProvenSubjectKey },
    MtlsPeerAndSubjectProof { fingerprint: MtlsPeerFingerprint, subject_key: ProvenSubjectKey },
}

/// SHA-256 of the DER client certificate the TLS stack verified. Serializes as 64 lowercase hex.
pub struct MtlsPeerFingerprint(/* private */);
impl MtlsPeerFingerprint { pub fn as_bytes(&self) -> &[u8; 32]; pub fn to_hex(&self) -> String; }

/// A key the caller proved possession of on this request (a8i-2). Serializes as the key.
pub struct ProvenSubjectKey(/* private */);
impl ProvenSubjectKey { pub fn key(&self) -> &chio_core_types::crypto::PublicKey; }

impl HttpAuthority {
    /// The only place a `CallerIdentity` gains a verified source. Call it once per request.
    pub fn authenticate_caller(
        &self,
        caller: CallerIdentity,
        evidence: CallerEvidence<'_>,
    ) -> Result<CallerIdentity, CallerAuthError>;
}
```

Rules a consumer can rely on:

- `VerifiedCallerSource`, `MtlsPeerFingerprint` and `ProvenSubjectKey` have no public constructor, no `Deserialize` and no `Default`. Code outside `chio-http-core` cannot build one. A bearer token, API key, cookie, header or request body never yields one, whatever a custom extractor does.
- `CallerIdentity` still implements `Deserialize`, but a deserialized value is always unverified: `verified` and `verified_source` are not read from input.
- Bind a handle to `canonical_json_bytes(caller.verified_source()?)`. The three cases serialize differently, so a one-source value never equals a both-sources value.
- Tests in other crates get a verified caller only through a real TLS handshake or a real proof. `chio-http-core` offers a helper behind its `test-util` feature (section 3).

## 1. Goal

On `origin/main` nothing sets a caller identity to verified: `chio_tower::extract_identity` returns `verified: false` in every branch (`crates/protocol/chio-tower/src/identity.rs:28, 51, 76` [V]), `caller_identity_from_headers` the same (`crates/products/chio-api-protect/src/evaluator.rs:517, 535` [V]), and `verified` is a public field anyone can set (`crates/platform/chio-http-core/src/identity.rs:56` [V]).

After this card: `verified` cannot be set from outside `chio-http-core`; a `chio-http-serve` listener can ask for client certificates; the SHA-256 of a verified client certificate travels from the TLS session to the request, never through a header; and `HttpAuthority::authenticate_caller` turns it into `VerifiedCallerSource::MtlsPeer`.

## 2. Branch

`pq/a8i-1`, from arc `main` after the TLS joint merge (a7c, a7d, a7e, a7f, a7h). It needs `chio-tls` (a7a) and the `chio-http-serve` listener as a7c leaves it. Solo merge, green PR.

## 3. Files and crates

### crates/security/chio-tls (one new file)

| Path | Change |
|---|---|
| `src/peer.rs` (new), `src/lib.rs` | See below; `pub mod peer; pub use peer::PeerCertificate;`. |
| `src/tests.rs` | Two tests, section 7. |
| `ARCHITECTURE.md` | One paragraph: the peer certificate value exists only for a completed handshake in which the server's verifier accepted a client certificate. |

```rust
/// The client certificate of a completed server-side handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerCertificate { sha256: [u8; 32] }

impl PeerCertificate {
    /// `None` while handshaking and when the peer presented no certificate.
    /// rustls exposes peer certificates only after its verifier accepted them.
    pub fn from_connection(connection: &rustls::CommonState) -> Option<Self>;
    pub fn sha256(&self) -> &[u8; 32];
}
```

`from_connection`: `None` if `connection.is_handshaking()`; else `connection.peer_certificates()?.first()` hashed with the crate's `leaf_sha256`. No other constructor, no `Default`, no serde.

### crates/protocol/chio-http-serve

| Path | Change |
|---|---|
| `src/transport.rs` | `ServerTransportConfig` gains `pub tls_client_ca: Option<PathBuf>`. `PreparedServerTransport::from_pem` gains a fourth parameter `client_ca: Option<&[u8]>` (PEM, at most 2 MiB, 1 to 16 certificates, else `TransportError::IdentityShape`); it passes `chio_tls::ClientAuth::Optional(roots)` when given and `ClientAuth::None` otherwise to the `chio_server` or `public_server` call a7c wrote. `validate`: `tls_client_ca` without `tls_cert` is the existing "incomplete TLS configuration" error. |
| same | New `#[derive(Clone, Default)] pub struct TlsPeerSlot(Arc<std::sync::OnceLock<Option<chio_tls::PeerCertificate>>>)` with `pub fn get(&self) -> Option<&chio_tls::PeerCertificate>` (flattens: unset and `None` both give `None`). `TransportIo` gains a field `peer: TlsPeerSlot`, created in `TransportListener::accept` (line 128 [V]). In `poll_stream`, in the `Ok(Ok(stream))` arm after a7c's `ensure_negotiated` call, set the slot to `chio_tls::PeerCertificate::from_connection(stream.get_ref().1)`. A plain connection never sets it. Add `pub fn tls_peer_slot(&self) -> TlsPeerSlot` on `TransportIo`. |
| `src/listener.rs` | `PermittedIo` gains `pub fn get_ref(&self) -> &Io`. New connect-info type next to `CappedPeerAddr` (line 92 [V]): `#[derive(Clone, Debug)] pub struct PeerConnection { pub addr: CappedPeerAddr, tls_peer: TlsPeerSlot }` with `pub fn tls_peer(&self) -> Option<&chio_tls::PeerCertificate>`, and `impl Connected<IncomingStream<'_, MaxConnListener<TransportListener>>> for PeerConnection` reading `stream.remote_addr()` and `stream.io().get_ref().tls_peer_slot()` [U]. `CappedPeerAddr` and its impl stay for the services that use it. |
| same | `pub async fn expose_tls_peer(request: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response`: if the request has `ConnectInfo<PeerConnection>` and its `tls_peer()` is `Some`, insert a clone of the `chio_tls::PeerCertificate` into the request extensions; always remove any `chio_tls::PeerCertificate` extension that was there before it runs. |
| `src/lib.rs` | Re-export `PeerConnection`, `TlsPeerSlot`, `expose_tls_peer`. |
| `src/transport_tests.rs` | Tests, section 7. |

The handshake is lazy (it completes inside the first read, lines 158 to 178 [V]), and connect info is built at accept time. That is why the value travels in a slot: hyper reads no request before the handshake has finished, so every handler sees the final value.

### crates/platform/chio-control-plane, crates/products/chio-cli

| Path | Change |
|---|---|
| `crates/platform/chio-control-plane/src/server_transport.rs` | `prepare` (lines 7 to 21 [V]): read `config.tls_client_ca` with the same bounded read as the certificate and pass it to `from_pem`. Struct literals in its tests gain `tls_client_ca: None`. |
| `crates/products/chio-cli/src/cli/types.rs` | `ServerTransportArgs` (as a7c leaves it): add `/// PEM bundle of the CA certificates that sign client certificates. Clients that present a certificate signed by one of them are identified by its SHA-256 fingerprint; clients without one are served as unverified.` `#[arg(long, value_name = "PEM", requires = "tls_cert")] tls_client_ca: Option<PathBuf>`, mapped into `ServerTransportConfig`. |
| `crates/products/chio-cli/src/main_tests_parsing.rs` | One parse test. |

### crates/platform/chio-http-core

| Path | Change |
|---|---|
| `Cargo.toml` | Add `chio-tls = { workspace = true }`. Add `test-util = []` under `[features]` if absent. |
| `src/identity.rs` | `CallerIdentity` (lines 43 to 65 [V]): `verified` becomes private with `#[serde(default, skip_deserializing)]`; add private `#[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")] verified_source: Option<VerifiedCallerSource>`. `subject`, `auth_method`, `tenant`, `agent_id` stay public. Add `unverified`, `verified()`, `verified_source()` and `pub(crate) fn with_source(mut self, source: VerifiedCallerSource) -> Self` (sets both private fields). `anonymous()` builds through `unverified`. The types of the interface block go in this file. `Serialize` for `MtlsPeerFingerprint` writes the hex string; `ProvenSubjectKey` serializes as its inner `PublicKey`. An unverified identity serializes to the same bytes as today (same fields, `verified: false`, no `verified_source` member), so `identity_hash` of every existing caller is unchanged. |
| `src/caller_auth.rs` (new) | `CallerEvidence`, `CallerAuthError`, and `HttpAuthority::authenticate_caller`. See below. |
| `src/lib.rs` | `mod caller_auth;` and re-export `CallerEvidence`, `CallerAuthError`, `VerifiedCallerSource`, `MtlsPeerFingerprint`, `ProvenSubjectKey` next to the existing `CallerIdentity` re-export. |
| `src/request.rs`, `src/authority.rs`, `src/authority/tests.rs`, tests in `src/identity.rs` | Every `CallerIdentity { .. }` literal becomes `CallerIdentity::unverified(..)` followed by assignments to `tenant` or `agent_id` where the literal set them. Tests that wrote `verified: true` (lines 109, 127, 145, 199, 208 of `identity.rs` [V]) drop it; `mtls_certificate_serde_roundtrip` (line 138) now asserts `!back.verified()`: a deserialized identity is never verified. |

`caller_auth.rs`:

```rust
/// What the transport observed about the caller. Built by the adapter, never from headers.
#[derive(Clone, Copy, Default)]
#[non_exhaustive]
pub struct CallerEvidence<'a> {
    pub tls_peer: Option<&'a chio_tls::PeerCertificate>,
}
impl<'a> CallerEvidence<'a> {
    pub fn none() -> Self;
    pub fn from_tls_peer(peer: Option<&'a chio_tls::PeerCertificate>) -> Self;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CallerAuthError {
    #[error("caller is already authenticated")]
    AlreadyAuthenticated,
}
```

`authenticate_caller`: if `caller.verified_source()` is already `Some`, return `AlreadyAuthenticated` (a source is attached once). With `tls_peer: Some(p)` return `caller.with_source(VerifiedCallerSource::MtlsPeer { fingerprint: MtlsPeerFingerprint(*p.sha256()) })`. With no evidence return the caller unchanged. `subject` and `auth_method` are not rewritten: they describe what the caller presented; the source says what was verified. `#[non_exhaustive]` on both types lets a8i-2 add fields and variants without touching callers.

`test-util` feature only: `pub fn verified_mtls_caller_for_tests(subject: &str, fingerprint: [u8; 32]) -> CallerIdentity` in `caller_auth.rs` under `#[cfg(any(test, feature = "test-util"))]`. No production crate enables `test-util` (acceptance step 6 checks).

### Other Rust crates that build a `CallerIdentity`

29 struct literals outside `chio-http-core` [V, count per crate]: `crates/protocol/chio-tower` (4), `crates/products/chio-api-protect` (4), `crates/protocol/chio-envoy-ext-authz` (6), `crates/protocol/chio-bedrock-converse-adapter` (6), `crates/tooling/chio-conformance` (2), and the rest in tests. Each becomes `CallerIdentity::unverified(..)`. Find them with `git grep -n 'CallerIdentity {' HEAD -- crates`. Two need a decision, made here:

- `crates/protocol/chio-envoy-ext-authz/src/translate.rs:307` [V] sets `verified: true` from what Envoy reports. Envoy's statement arrives in a request body, so it is unverified under this card; the test assertion at line 581 [V] flips to `!call.caller.verified()`. Its own field `verified: bool` at line 37 [V] (Envoy's claim) stays as data.
- Reads of `.verified` (four sites [V]) become `.verified()`.

### crates/protocol/chio-tower

| Path | Change |
|---|---|
| `Cargo.toml` | Add `chio-tls = { workspace = true }`. |
| `src/identity.rs` | Three literals to `CallerIdentity::unverified`. The extractor type `fn(&http::HeaderMap) -> CallerIdentity` (line 6 [V]) is unchanged: an extractor sees headers only and can only return an unverified identity. |
| `src/evaluator.rs` | Add `pub fn authenticate_caller(&self, caller: CallerIdentity, evidence: chio_http_core::CallerEvidence<'_>) -> Result<CallerIdentity, chio_http_core::CallerAuthError>` on the evaluator type that owns `authority` (line 201 [V]), delegating to it. |
| `src/service.rs` | Line 98 [V]: after `identity_fn(&headers)`, `let caller = evaluator.authenticate_caller(caller, CallerEvidence::from_tls_peer(req.extensions().get::<chio_tls::PeerCertificate>()))`; on `Err` answer `401` with an empty body and no upstream call. A host that serves through `chio-http-serve` adds `axum::middleware::from_fn(chio_http_serve::expose_tls_peer)` outside the Chio layer; a host that terminates TLS elsewhere has no mTLS source. |
| `README.md` | That paragraph, plus: an identity from a header is never verified. |

### crates/products/chio-api-protect

| Path | Change |
|---|---|
| `src/proxy/state.rs` | Line 795 [V]: `into_make_service_with_connect_info::<chio_http_serve::PeerConnection>()`. |
| `src/proxy/router.rs` | `proxy_handler` (line 150 [V]): read `request.extensions().get::<ConnectInfo<PeerConnection>>()` before the request is consumed and pass `tls_peer()` down to the evaluator call. |
| `src/evaluator.rs` | `evaluate_with_execution_nonce` (line 340 [V]) and the public function that wraps it gain a parameter `evidence: CallerEvidence<'_>`; line 355 becomes `let caller = self.authority.authenticate_caller(caller_identity_from_headers(headers), evidence).map_err(ProtectError::from)?`. `caller_identity_from_headers` (line 508 [V]): two literals to `unverified`. Tests in this file pass `CallerEvidence::none()`. |
| `src/error.rs` | A `ProtectError` variant for `CallerAuthError`, answered `401` `{"error":"chio_caller_unauthenticated"}`. |
| sidecar handlers | No change here. In sidecar mode the envelope's `caller` deserializes as unverified, and the sidecar cannot see a certificate that the application server terminated. a8i-2 gives sidecar mode its only source. |

### Spec and docs

| Path | Change |
|---|---|
| `spec/schemas/chio-http/v1/caller-identity.schema.json` | `verified` is described as output only, ignored on input; add the optional `verified_source` object with its three cases. If the file forbids additional properties, add the property; do not loosen the rule. |
| `spec/HTTP-SUBSTRATE.md` | New subsection "Caller identity": the two sources, that a header or body never verifies, the fingerprint definition (SHA-256 of the DER leaf certificate, lowercase hex), and what each deployment shape can know (proxy and tower over `chio-http-serve`: mTLS; sidecar: none until a8i-2). |
| `docs/security/http-transport.md` | `--tls-client-ca`. |

## 4. Plan corrections that apply

- Plan steward requirements for this card: fail closed (no verified source means unverified, never a default); an identity asserted in a header or body is never marked verified; the type must not be constructible from a bearer token, API key or cookie.
- Section 12 `ws4-transport-identity.md` row: pins are SHA-256.
- Section 5.4: client certificates on a `chio` profile listener are ML-DSA-87 leaves from `chio-pki` (`LeafUsage` for clients, a7b); on a `public` listener they come from an operator or public CA.
- Section 6: before the cutover. No `KeyId` here.

## 5. Dependencies and overlaps

**Must merge first:** a7a, a7b, and the joint merge that carries a7c. **Then:** a8i-2, a8a, a8a-2.

| File | Other card | Owner |
|---|---|---|
| `crates/protocol/chio-http-serve/src/transport.rs`, `transport_tests.rs` | a7c rewrites `from_pem` and `poll_stream` | a7c first; a8i-1 adds the fourth parameter and the slot. |
| `crates/products/chio-cli/src/cli/types.rs`, `main_tests_parsing.rs` | a7b, a7c, a7h | a8i-1 owns `tls_client_ca`. |
| `crates/platform/chio-http-core/src/identity.rs`, `lib.rs` | a8a reads the interface | a8i-1 owns the type. |
| `crates/platform/chio-http-core/src/authority.rs` | a8a (`present_capability`, `resolve_capability_handle`), a8g, a8i-2 | a8i-1 changes only `CallerIdentity` literals there. |
| `crates/protocol/chio-tower/src/service.rs`, `evaluator.rs`, `identity.rs` | a8a (presentation route, deletes the query fallback at `evaluator.rs:331`) | Different lines; a8i-1 first. |
| `crates/products/chio-api-protect/src/evaluator.rs`, `proxy/router.rs`, `proxy/state.rs` | a8h (route groups), a8a-2 (present handler) | a8h first if open; a8i-1 owns the `evidence` parameter. |
| `spec/HTTP-SUBSTRATE.md` | a8a (6.1), a8h | Separate subsections. |
| `crates/security/chio-tls/*` | a7a (final) | a8i-1 adds one file. |

## 6. Must not change

- The wire form and `identity_hash` of an unverified `CallerIdentity`.
- `IdentityExtractor`'s type and the header precedence in `extract_identity`.
- Listener behaviour without `--tls-client-ca`: no client certificate is requested.
- A client that presents a certificate the CA set does not sign fails the handshake (rustls default for an optional verifier [D]); it is not downgraded to unverified.
- `chio-mcp-remote`'s `TransportIdentity` and its trusted-proxy headers (`crates/protocol/chio-mcp-remote/src/transport_identity.rs` [V]): a separate mechanism for the MCP edge, not a `CallerIdentity` source. See section 9.

## 7. Tests

| File | Test | Asserts |
|---|---|---|
| `crates/security/chio-tls/src/tests.rs` | `peer_certificate_is_the_sha256_of_the_verified_client_leaf` | After a handshake with `ClientAuth::Required` and a `chio_pki` client fixture, `PeerCertificate::from_connection(server)` equals `leaf_sha256(client leaf)`. |
| same | `peer_certificate_is_none_without_a_client_certificate_and_while_handshaking` | `ClientAuth::Optional`, anonymous client: `None`; a fresh `ServerConnection`: `None`. |
| `crates/protocol/chio-http-serve/src/transport_tests.rs` | `mtls_peer_reaches_the_handler_through_connect_info` | Listener with a client CA; a client with a certificate gets back (from a test handler that reads `ConnectInfo<PeerConnection>`) the hex of its own leaf SHA-256. |
| same | `anonymous_tls_client_has_no_peer` | Same listener, no client certificate: handler sees `None`. |
| same | `client_certificate_from_another_ca_fails_the_handshake` | The request errors; the handler is never called. |
| same | `expose_tls_peer_removes_a_forged_extension` | An inner layer that inserts a `PeerCertificate` extension before `expose_tls_peer` on a plain connection: the handler sees none. |
| same | `client_ca_without_a_certificate_is_refused` | `validate` returns the incomplete-configuration error. |
| `crates/platform/chio-http-core/src/identity.rs` | `deserialized_identity_is_never_verified` | JSON with `"verified": true` and a `"verified_source"` object deserializes to `verified() == false`, `verified_source() == None`. |
| same | `unverified_identity_bytes_and_hash_are_unchanged` | Canonical JSON of `unverified("bearer:abc", Bearer{..})` equals a literal string written in the test (the `origin/main` form). |
| same | `verified_source_cases_serialize_differently` | The three cases give three different canonical byte strings; `MtlsPeer` contains the 64-hex fingerprint. |
| `crates/platform/chio-http-core/src/caller_auth.rs` | `no_evidence_leaves_the_caller_unverified` | Bearer caller, `CallerEvidence::none()`: unverified. |
| same | `tls_peer_evidence_yields_mtls_peer` | Evidence from a real handshake (dev-dependency on `chio-pki` fixtures): `MtlsPeer` with that fingerprint; `subject` and `auth_method` unchanged. |
| same | `a_source_is_attached_once` | A second `authenticate_caller` on the result: `Err(CallerAuthError::AlreadyAuthenticated)`. |
| `crates/protocol/chio-tower/tests/axum_integration.rs` | `forged_identity_headers_do_not_verify` | Requests carrying `x-chio-mtls-thumbprint`, `x-forwarded-client-cert`, `x-ssl-client-sha256` and a bearer token over plain HTTP: the receipt's caller is unverified (a test extension or handler reads the caller hash and compares with the unverified form). |
| same | `mtls_client_is_verified_through_chio_http_serve` | Served through `chio-http-serve` with a client CA and `expose_tls_peer`: caller hash equals the hash of the identity with `MtlsPeer { fingerprint }`. |
| `crates/products/chio-api-protect/src/proxy/tests/` (new file `caller_identity.rs`) | `proxy_mtls_caller_is_verified`, `proxy_header_claims_are_unverified` | The same two cases through the proxy listener. |
| `crates/protocol/chio-envoy-ext-authz/src/translate.rs` | existing test near line 581 | Asserts `!call.caller.verified()`. |
| `crates/products/chio-cli/src/main_tests_parsing.rs` | `tls_client_ca_requires_tls_cert` | Parse error without `--tls-cert`; parses with it. |

Bare `assert!(x.is_err())` is forbidden where the crate is listed in the negative-assertion gate; match the variant.

## 8. Acceptance evidence

Run from the arc repo root on the build host.

1. `cargo check --workspace --all-targets` must end with `Finished`.
2. ```
   cargo test -p chio-tls peer_certificate
   cargo test -p chio-http-serve
   cargo test -p chio-http-core --lib identity
   cargo test -p chio-http-core --lib caller_auth
   cargo test -p chio-tower
   cargo test -p chio-api-protect --lib caller_identity
   cargo test -p chio-envoy-ext-authz
   cargo test -p chio-cli --lib tls_client_ca_requires_tls_cert
   ```
   Each must end with `test result: ok`, `0 failed`.
3. No literal construction and no public flag remain:
   ```
   git grep -nE 'CallerIdentity \{' HEAD -- crates ':!crates/platform/chio-http-core/src/identity.rs'
   git grep -nE 'verified: (true|false)' HEAD -- crates/protocol/chio-tower/src crates/products/chio-api-protect/src crates/platform/chio-http-core/src
   ```
   Both must print nothing.
4. The source types cannot be built or read from input:
   ```
   git grep -nE 'Deserialize' HEAD -- crates/platform/chio-http-core/src/caller_auth.rs
   git grep -nE 'pub fn (new|from_hex|from_bytes)' HEAD -- crates/platform/chio-http-core/src/caller_auth.rs
   ```
   Both must print nothing, and in `identity.rs` neither `VerifiedCallerSource`, `MtlsPeerFingerprint` nor `ProvenSubjectKey` has a `Deserialize` derive (reviewer reads the three definitions).
5. A header never reaches the fingerprint: `git grep -nE 'x-chio-mtls|x-forwarded-client-cert|x-ssl-client' HEAD -- crates/platform/chio-http-core/src crates/protocol/chio-tower/src crates/protocol/chio-http-serve/src` must print only test lines.
6. `git grep -nE 'chio-http-core *=.*test-util' HEAD -- crates` must print only lines under `[dev-dependencies]` tables (reviewer checks each hit).
7. `python3 scripts/check-negative-assertions.py`, `python3 scripts/check-architecture-docs.py`, `python3 -I scripts/check-tls-constructors.py --mode report` (with the arguments CI passes) must exit 0.

## 9. Unverified

- **[U]** axum 0.8 `IncomingStream::io()` and `remote_addr()` names, and that `Connected` can be implemented for the concrete `MaxConnListener<TransportListener>`.
- **[U]** rustls `CommonState::peer_certificates()` is `Some` on the server only after the client verifier accepted the chain [D].
- **[U]** `chio-http-core` may depend on `chio-tls` under `scripts/check-workspace-layering.sh`. If refused, move `PeerCertificate` behind a re-export the script allows; do not make its constructor take raw bytes.
- **[U]** The exact name of the evaluator type in `chio-tower/src/evaluator.rs` and of the public wrapper around `evaluate_with_execution_nonce` in `chio-api-protect`; both were read by line, not by name.
- **[U]** SDK-side `CallerIdentity` types (`sdks/typescript`, `sdks/go/chio-go-http`, `sdks/jvm`, `sdks/cpp`) send a `verified` member [V, literal counts]. The sidecar now ignores it. The SDK cards (a8a-3x) should stop sending it; nothing here breaks if they do not.
- **[U]** `router.rs:396` builds a caller for the revoked-capability receipt from headers only. Its identity hash is the unverified form even for an mTLS caller. Left as is; say so in the PR.
- **Envoy.** `chio-envoy-ext-authz` loses its only `verified: true`. An Envoy deployment therefore has no verified source and cannot present capabilities (a8a) until it forwards a subject proof (a8i-2). Reported to the plan steward: if Envoy-attested mTLS must count, it needs its own authenticated channel and its own card.
- **MCP edge.** `chio-mcp-remote` trusts mTLS thumbprints from a proxy header under a shared secret and peer allowlist (`transport_identity.rs:83-110` [V]). That is a header-asserted identity. It is outside `CallerIdentity` and outside this card, and it contradicts the rule this card sets for the HTTP path. Reported to the plan steward.
- **Trust in the client CA.** Any certificate the configured CA signs is a verified caller; its fingerprint, not its name, is the identity. Revoking one client means reissuing the CA bundle or waiting out the 7-day leaf (a7b); there is no revocation list.
