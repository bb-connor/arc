# A8i-1a: verified caller identity, the type

Master plan: section 5.2 (a capability handle is "valid only on the authenticated session or mTLS identity that presented it"), section 6 item A8. Approved by the plan steward on 2026-12-11 as `a8i-verified-caller-identity`. The first card was cut at the crate boundary by ruling of 2026-12-11, so that the capability chain does not wait for the TLS joint merge. Size M. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[D]** library docs, not compiled; **[U]** not verified (section 9).

The a8i cards, in order:

| Card | Holds | Needs on `main` |
|---|---|---|
| `a8i-1a-verified-caller-type.md` (this card) | The type, `authenticate_caller`, every `CallerIdentity` construction site, the adapter call sites | a7a |
| `a8i-1b-mtls-listener-wiring.md` | The listener that produces an mTLS peer: `chio-http-serve`, control plane, CLI flag | rides in the TLS joint merge with a7c |
| `a8i-2-subject-proof.md` | The proof of possession, proof handles, the sidecar envelope | a8i-1a, a8h |

Chain to `main` (ruled): a7a, a8i-1a, a8h, a8i-2, a8a, then the a8a joint merge. Nothing in that chain waits for a8i-1b.

**What exists after this card and before a8i-1b.** The `MtlsPeer` source exists as a type and `authenticate_caller` turns a `chio_tls::PeerCertificate` into it, but no listener in the tree produces a `PeerCertificate` yet. Every caller in a running process is therefore unverified until a8i-2 (proof) or a8i-1b (mTLS) lands. That is fail closed, and a8i-2 and a8a compile and run their tests against this card alone: where they need an mTLS caller in a test they use the `test-util` helpers below.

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

After this card: `verified` cannot be set from outside `chio-http-core`; the source types cannot be built or deserialized by anyone else; `HttpAuthority::authenticate_caller` is the one place a caller gains a source; and the tower layer and the proxy call it once per request.

## 2. Branch

`pq/a8i-1a`, from arc `main` after a7a (it needs the `chio-tls` crate). Solo merge, green PR.

## 3. Files and crates

### crates/security/chio-tls (one new file)

| Path | Change |
|---|---|
| `src/peer.rs` (new), `src/lib.rs` | See below; `pub mod peer; pub use peer::PeerCertificate;`. |
| `src/tests.rs` | Two tests, section 7. |
| `Cargo.toml` | Add `[features]` with `test-util = []`. The pushed a7a has no features table (`pq/a7a` at `491833054b` [V]). |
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

`from_connection`: `None` if `connection.is_handshaking()`; else `connection.peer_certificates()?.first()` hashed with the crate's `leaf_sha256`. No `Default`, no serde. One more constructor exists for tests only: `#[cfg(any(test, feature = "test-util"))] pub fn for_tests(sha256: [u8; 32]) -> Self`. Crates name the feature only under `[dev-dependencies]` (acceptance step 6). It is needed because this card merges before `chio-pki` (a7b) and before any listener can produce a value.

### crates/platform/chio-http-core

| Path | Change |
|---|---|
| `Cargo.toml` | Add `chio-tls = { workspace = true }`. Add `test-util = []` under `[features]` if absent. Under `[dev-dependencies]`: `chio-tls = { workspace = true, features = ["test-util"] }`. |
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

23 struct literals outside `chio-http-core` [V, count per crate]: `crates/protocol/chio-tower` (4), `crates/products/chio-api-protect` (4), `crates/protocol/chio-bedrock-converse-adapter` (6), `crates/tooling/chio-conformance` (2), and the rest in tests. Each becomes `CallerIdentity::unverified(..)`. Find them with `git grep -n 'CallerIdentity {' HEAD -- crates`. Two need a decision, made here:

- `crates/protocol/chio-envoy-ext-authz` is not edited by this card. It has its own `CallerIdentity { subject, auth_method, verified }` (`src/translate.rs:27-37` [V]) and does not depend on `chio-http-core` (`Cargo.toml` [V]), so its literals are another type. `a8a-5-envoy-ext-authz-capability-header.md` owns every edit to that crate; its `verified` is Envoy's claim, and an implementer maps it to `CallerIdentity::unverified(..)`.
- Reads of `.verified` (four sites [V]) become `.verified()`.

### crates/protocol/chio-tower

| Path | Change |
|---|---|
| `Cargo.toml` | Add `chio-tls = { workspace = true }`. |
| `src/identity.rs` | Three literals to `CallerIdentity::unverified`. The extractor type `fn(&http::HeaderMap) -> CallerIdentity` (line 6 [V]) is unchanged: an extractor sees headers only and can only return an unverified identity. |
| `src/evaluator.rs` | Add `pub fn authenticate_caller(&self, caller: CallerIdentity, evidence: chio_http_core::CallerEvidence<'_>) -> Result<CallerIdentity, chio_http_core::CallerAuthError>` on the evaluator type that owns `authority` (line 201 [V]), delegating to it. |
| `src/service.rs` | Line 98 [V]: after `identity_fn(&headers)`, `let caller = evaluator.authenticate_caller(caller, CallerEvidence::from_tls_peer(req.extensions().get::<chio_tls::PeerCertificate>()))`; on `Err` answer `401` with an empty body and no upstream call. The layer reads a request extension of a type only `chio-tls` can build; nothing in the tree inserts one until a8i-1b. |
| `README.md` | An identity from a header is never verified. (a8i-1b adds how a host gets the mTLS source.) |

### crates/products/chio-api-protect

| Path | Change |
|---|---|
| `src/evaluator.rs` | `evaluate_with_execution_nonce` (line 340 [V]) and the public function that wraps it gain a parameter `evidence: CallerEvidence<'_>`; line 355 becomes `let caller = self.authority.authenticate_caller(caller_identity_from_headers(headers), evidence).map_err(ProtectError::from)?`. `caller_identity_from_headers` (line 508 [V]): two literals to `unverified`. |
| `src/proxy/router.rs` | `proxy_handler` (line 150 [V]) passes `CallerEvidence::none()`. a8i-1b replaces that argument with the connection's peer. Tests pass `CallerEvidence::none()`. |
| `src/error.rs` | A `ProtectError` variant for `CallerAuthError`, answered `401` `{"error":"chio_caller_unauthenticated"}`. |
| sidecar handlers | No change. In sidecar mode the envelope's `caller` deserializes as unverified. a8i-2 gives sidecar mode its only source. |

### Spec and docs

| Path | Change |
|---|---|
| `spec/schemas/chio-http/v1/caller-identity.schema.json` | `verified` is described as output only, ignored on input; add the optional `verified_source` object with its three cases. If the file forbids additional properties, add the property; do not loosen the rule. |
| `spec/HTTP-SUBSTRATE.md` | New subsection "Caller identity": the two sources, that a header or body never verifies, the fingerprint definition (SHA-256 of the DER leaf certificate, lowercase hex), and that until a listener or a proof supplies evidence every caller is unverified. |

## 4. Plan corrections that apply

- Plan steward requirements: fail closed (no verified source means unverified, never a default); an identity asserted in a header or body is never marked verified; the type must not be constructible from a bearer token, API key or cookie.
- Ruling 2026-12-11: the card is cut at the crate boundary; this half needs only a7a.
- Section 12 `ws4-transport-identity.md` row: pins are SHA-256.
- Section 6: before the cutover. No `KeyId` here.

## 5. Dependencies and overlaps

**Must merge first:** a7a. **Then:** a8h, a8i-2, a8a, a8a-2. a8i-1b rebases on this card inside `pq/a7-joint`.

| File | Other card | Owner |
|---|---|---|
| `crates/security/chio-tls/*` | a7a (final), a8i-1b (none) | a8i-1a adds `src/peer.rs` and the feature. |
| `crates/platform/chio-http-core/src/identity.rs`, `lib.rs` | a8a reads the interface | a8i-1a owns the type. |
| `crates/platform/chio-http-core/src/authority.rs` | a8a (`present_capability`, `resolve_capability_handle`), a8g, a8i-2 | a8i-1a changes only `CallerIdentity` literals there. |
| `crates/protocol/chio-tower/src/service.rs`, `evaluator.rs`, `identity.rs` | a8a (presentation route, deletes the query fallback at `evaluator.rs:331`), a8i-2 | Different lines; a8i-1a first. |
| `crates/products/chio-api-protect/src/evaluator.rs`, `proxy/router.rs` | a8h (route groups), a8a-2 (present handler), a8i-1b (the evidence argument), a7c (inside the joint merge) | a8i-1a owns the `evidence` parameter. The joint merge rebases on it. |
| `spec/HTTP-SUBSTRATE.md` | a8a (6.1), a8h, a8i-1b, a8i-2 | Same subsection for the a8i cards; a8i-1a creates it. |
| `crates/protocol/chio-envoy-ext-authz/*` | `a8a-5-envoy-ext-authz-capability-header.md` | Not touched here. |

## 6. Must not change

- The wire form and `identity_hash` of an unverified `CallerIdentity`.
- `IdentityExtractor`'s type and the header precedence in `extract_identity`.
- Any listener: this card adds no TLS option and requests no client certificate.
- `chio-mcp-remote`'s `TransportIdentity` (`crates/protocol/chio-mcp-remote/src/transport_identity.rs` [V]): a separate mechanism for the MCP edge (`a8k-mcp-proxy-thumbprint-option.md`).

## 7. Tests

| File | Test | Asserts |
|---|---|---|
| `crates/security/chio-tls/src/tests.rs` | `peer_certificate_is_the_sha256_of_the_verified_client_leaf` | After an in-memory handshake with `ClientAuth::Required`, using a7a's test helpers `ml_dsa_root_and_leaf` and `handshake` in `src/tests/support.rs` (`pq/a7a` at `491833054b` [V]), `PeerCertificate::from_connection(server)` equals `leaf_sha256(client leaf)`. |
| same | `peer_certificate_is_none_without_a_client_certificate_and_while_handshaking` | `ClientAuth::Optional`, anonymous client: `None`; a fresh `ServerConnection`: `None`. |
| `crates/platform/chio-http-core/src/identity.rs` | `deserialized_identity_is_never_verified` | JSON with `"verified": true` and a `"verified_source"` object deserializes to `verified() == false`, `verified_source() == None`. |
| same | `unverified_identity_bytes_and_hash_are_unchanged` | Canonical JSON of `unverified("bearer:abc", Bearer{..})` equals a literal string written in the test (the `origin/main` form). |
| same | `verified_source_cases_serialize_differently` | The three cases give three different canonical byte strings; `MtlsPeer` contains the 64-hex fingerprint. |
| `crates/platform/chio-http-core/src/caller_auth.rs` | `no_evidence_leaves_the_caller_unverified` | Bearer caller, `CallerEvidence::none()`: unverified. |
| same | `tls_peer_evidence_yields_mtls_peer` | Evidence from `chio_tls::PeerCertificate::for_tests([7; 32])`: `MtlsPeer` with that fingerprint; `subject` and `auth_method` unchanged. (The same assertion over a real handshake is in a8i-1b.) |
| same | `a_source_is_attached_once` | A second `authenticate_caller` on the result: `Err(CallerAuthError::AlreadyAuthenticated)`. |
| `crates/protocol/chio-tower/tests/axum_integration.rs` | `forged_identity_headers_do_not_verify` | Requests carrying `x-chio-mtls-thumbprint`, `x-forwarded-client-cert`, `x-ssl-client-sha256` and a bearer token over plain HTTP: the receipt's caller is unverified (a test extension or handler reads the caller hash and compares with the unverified form). |
| same | `peer_certificate_extension_verifies_the_caller` | A test layer outside the Chio layer inserts `PeerCertificate::for_tests(..)` into the request extensions: caller hash equals the hash of the identity with `MtlsPeer { fingerprint }`. This proves the layer reads the extension and nothing else. |
| `crates/products/chio-api-protect/src/proxy/tests/` (new file `caller_identity.rs`) | `proxy_header_claims_are_unverified` | The forged-header case through the proxy listener. |

**Tests of the mTLS path that live in a8i-1b, not here:** every `chio-http-serve` transport test, `mtls_client_is_verified_through_chio_http_serve` (tower), `proxy_mtls_caller_is_verified` (api-protect), the real-handshake form of `tls_peer_evidence_yields_mtls_peer`, and the CLI parse test.

Bare `assert!(x.is_err())` is forbidden where the crate is listed in the negative-assertion gate; match the variant.

## 8. Acceptance evidence

**Static review only.** W4C checked `690dd70224` on `ab644b4f7a`. All eleven named tests are defined. Three direct `test-util` selections occur in dev dependencies under resolver 2. Require actual feature graph and runtime checks below. At this pin the root lock lacks direct `chio-tls` edges for `chio-http-core` and `chio-tower`. The CLI Docker lock lacks that edge for `chio-http-core`. W4D owns joint reconciliation. The tower adapter reads the extension. The proxy passes no evidence until `56ba39865e`, which takes the accepted stream peer at `transport.rs:244` and routes evidence at `proxy/router.rs:232`. The revoked receipt at line 402 still uses headers only. Require A8I-1b and A7I checks before landing.

Run from the arc repo root on the build host.

1. `cargo check --workspace --all-targets` must end with `Finished`.
2. ```
   cargo test -p chio-tls peer_certificate
   cargo test -p chio-http-core --lib identity
   cargo test -p chio-http-core --lib caller_auth
   cargo test -p chio-tower
   cargo test -p chio-api-protect --lib caller_identity
   ```
   Each must end with `test result: ok`, `0 failed`.
3. No literal construction and no public flag remain:
   ```
   git grep -nE 'CallerIdentity \{' HEAD -- crates ':!crates/platform/chio-http-core/src/identity.rs' ':!crates/protocol/chio-envoy-ext-authz'
   git grep -nE 'verified: (true|false)' HEAD -- crates/protocol/chio-tower/src crates/products/chio-api-protect/src crates/platform/chio-http-core/src
   ```
   Both must print nothing.
4. The source types cannot be built or read from input:
   ```
   git grep -nE 'Deserialize' HEAD -- crates/platform/chio-http-core/src/caller_auth.rs
   git grep -nE 'pub fn (new|from_hex|from_bytes)' HEAD -- crates/platform/chio-http-core/src/caller_auth.rs
   ```
   Both must print nothing, and in `identity.rs` neither `VerifiedCallerSource`, `MtlsPeerFingerprint` nor `ProvenSubjectKey` has a `Deserialize` derive (reviewer reads the three definitions).
5. A header never reaches the fingerprint: `git grep -nE 'x-chio-mtls|x-forwarded-client-cert|x-ssl-client' HEAD -- crates/platform/chio-http-core/src crates/protocol/chio-tower/src` must print only test lines.
6. The test constructors stay in tests: `git grep -nE 'chio-(http-core|tls) *=.*test-util' HEAD -- crates` must print only lines under `[dev-dependencies]` tables (reviewer checks each hit), and `git grep -n 'for_tests(' HEAD -- crates/security/chio-tls/src/peer.rs` must show the `cfg(any(test, feature = "test-util"))` attribute on the line above.
7. `python3 scripts/check-negative-assertions.py`, `python3 scripts/check-architecture-docs.py`, `python3 -I scripts/check-tls-constructors.py --mode report` (with the arguments CI passes) must exit 0.
8. No production build contains the test constructors. They are the only way around the type, so this is checked on the dependency graph and not only by reading manifests:
   ```
   cargo tree --workspace -e normal,build -e features | grep -E 'chio-(tls|http-core) feature "test-util"'
   cargo tree -p chio-cli -e normal,build -e features | grep -E 'chio-(tls|http-core) feature "test-util"'
   cargo tree -p chio-api-protect -e normal,build -e features | grep -E 'chio-(tls|http-core) feature "test-util"'
   ```
   Each must print nothing (`grep` exits 1). The first line covers every binary in the workspace, because it leaves out dev edges for all members; the other two name the shipped crates so the PR shows them. This holds because the workspace uses `resolver = "2"` (root `Cargo.toml:2` [V]): a feature named only by a dev-dependency is not unified into normal builds. Add `git grep -n '^resolver' HEAD -- Cargo.toml`, which must print `Cargo.toml:2:resolver = "2"`. If that line ever says anything else, stop: the helpers must then move to a separate dev-only crate.

**PR text must state:** the revoked-capability receipt built at `crates/products/chio-api-protect/src/proxy/router.rs:396` [V] hashes the unverified form of the caller, even when the caller is verified; this card leaves it so.

## 9. Unverified

- **[U]** The text `cargo tree -e features` prints for a feature line (`chio-tls feature "test-util"`) is from cargo's documented format, not from a run. Before relying on step 8, run the same command once with `-e features` only (dev edges included) and confirm the `grep` matches the dev-dependency line; if the format differs, fix the pattern, not the step.
- **[U]** rustls `CommonState::peer_certificates()` is `Some` on the server only after the client verifier accepted the chain [D].
- **[U]** a7a was read on the local branch `pq/a7a` at `491833054b`, not on `main`. `ChioTrust`, `ClientAuth::{None, Optional, Required}`, `Identity::new` and `leaf_sha256` exist there as this card assumes. Whether `handshake` in `src/tests/support.rs` can take a server built with `ClientAuth::Required` and a client identity without change was not checked line by line.
- **[U]** `chio-http-core` may depend on `chio-tls` under `scripts/check-workspace-layering.sh`. If refused, move `PeerCertificate` behind a re-export the script allows; do not give it a public constructor from raw bytes.
- **[U]** The exact name of the evaluator type in `chio-tower/src/evaluator.rs` and of the public wrapper around `evaluate_with_execution_nonce` in `chio-api-protect`; both were read by line, not by name.
- **[U]** SDK-side `CallerIdentity` types (`sdks/typescript`, `sdks/go/chio-go-http`, `sdks/jvm`, `sdks/cpp`) send a `verified` member [V, literal counts]. The sidecar now ignores it. The SDK cards (a8a-3x) should stop sending it; nothing here breaks if they do not.
- **[U]** `router.rs:396` builds a caller for the revoked-capability receipt from headers only. Its identity hash is the unverified form even for a verified caller. Left as is; say so in the PR.
- **Envoy (ruled 2026-12-11: accepted).** This card does not touch `chio-envoy-ext-authz`. An Envoy deployment has no verified source, because Envoy's statement about the peer arrives in a request body; it cannot present capabilities (a8a) until it forwards a subject proof (a8i-2). `a8a-5-envoy-ext-authz-capability-header.md` documents this in that crate. The two cards share no file.
