# A8b: local OAuth access tokens become opaque 32-byte handles

Master plan: section 5.2 ("OAuth access tokens are opaque 32-byte handles bound to the grant's `cnf` and checked on every lookup. The store holds claims, not a JWS signed and verified by the same process."), section 6 item A8, section 12 `ws4-transport-identity.md` row (out: introspection, stored JWS). Size M. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[U]** not verified (section 9).

All paths below are under `crates/protocol/chio-mcp-remote/src/remote_mcp/` unless they start with `crates/` or `docs/`.

## 1. Goal

The embedded authorization server of the MCP edge (turned on today by `--auth-server-seed-file`; by `--auth-local-server` after this card) stops signing Ed25519 JWTs. An access token is 32 random bytes; the server keeps the claims in memory under the SHA-256 of those bytes; the edge resolves a presented token by lookup and checks the grant's sender constraint (`cnf`) on every lookup. The JWKS route, the JWT signer and the local verification key go away. This removes one classical signature from the product without waiting for the cutover.

Today [V]: `oauth/local_server.rs:635-665` builds a claims object and calls `sign_jwt(&self.signing_key, &claims)`; `oauth/helpers.rs:17-38` signs it as `EdDSA`; `http_service_auth.rs:504-517` verifies it with `JwtVerificationKeySource::Static(<same key>)`; `oauth/local_server.rs:554-569` verifies it again for token exchange; `oauth/local_server.rs:667-678` publishes the key at `/oauth/jwks.json`.

## 2. Branch

`pq/a8b`, from arc `main` after `a8c-entropy-misuse.md` merges (ruled by the plan steward; A8c edits `oauth/helpers.rs` and `oauth/local_server.rs` first). Solo merge, green PR.

## 3. Files and crates

One crate changes, `crates/protocol/chio-mcp-remote`, plus one CLI test file and one doc. No manifest changes: the crate already depends on `chio-kernel` (`Cargo.toml:26` [V]).

### New file: `oauth/token_store.rs`

Declare it where the other `oauth/*` files are declared (`oauth.rs`, 15 lines [V]).

```rust
/// Length of an access token handle in bytes.
pub(super) const ACCESS_TOKEN_BYTES: usize = 32;
/// Live access tokens one edge process holds. Issuance refuses past this.
pub(super) const MAX_LIVE_ACCESS_TOKENS: usize = 65_536;

/// The claims of one issued access token. Never serialized, never signed.
#[derive(Clone, Debug)]
pub(super) struct StoredAccessToken {
    pub(super) deadline: AuthorityDeadline,
    /// Unix seconds, the `exp` claim.
    pub(super) expires_at: u64,
    /// The claim object the JWT used to carry: iss, sub, aud, scope, client_id, resource,
    /// iat, exp, jti, and the optional authorization_details, chio_transaction_context, cnf.
    pub(super) claims: serde_json::Map<String, Value>,
    pub(super) sender_constraint: Option<ChioSenderConstraintClaims>,
}

/// In-memory map from SHA-256(handle bytes) to the stored claims. Cloning shares the map.
#[derive(Clone, Default)]
pub(super) struct LocalTokenStore {
    entries: Arc<StdMutex<HashMap<[u8; 32], StoredAccessToken>>>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum TokenLookupError {
    #[error("access token is not a local handle")]
    Malformed,
    #[error("access token is unknown")]
    Unknown,
    #[error("access token expired")]
    Expired,
    #[error(transparent)]
    Sender(#[from] SenderConstraintError),
    #[error(transparent)]
    Clock(#[from] ClockError),
}

impl LocalTokenStore {
    /// Draw a handle, store `token` under its digest and return the handle text
    /// (43 characters, base64url without padding).
    pub(super) fn issue(
        &self,
        reading: chio_security_types::clock::ClockReading,
        token: StoredAccessToken,
    ) -> Result<String, Response>;

    /// Resolve a presented token. Checks, in order: shape, presence, deadline and `exp`,
    /// then the sender constraint against `sender`. There is no way to read claims
    /// without the sender check.
    pub(super) fn lookup(
        &self,
        clock: &RemoteClock,
        presented: &str,
        sender: SenderRequest<'_>,
    ) -> Result<StoredAccessToken, TokenLookupError>;

    #[cfg(test)]
    pub(super) fn len(&self) -> usize;
}
```

Rules:

- `issue`: `let mut bytes = [0u8; ACCESS_TOKEN_BYTES]; chio_kernel::rng::OsEntropyRng.fill_bytes(&mut bytes)` (import `chio_core::rng::Rng`; A8c uses the same call in this crate). A failed draw returns `oauth_token_error(StatusCode::SERVICE_UNAVAILABLE, OAuthError::ServerError, "entropy unavailable")` and stores nothing. Before inserting, drop entries whose deadline is expired and refuse with `oauth_token_error(StatusCode::SERVICE_UNAVAILABLE, OAuthError::TemporarilyUnavailable, "access token capacity exhausted")` at `MAX_LIVE_ACCESS_TOKENS`, the same way `reserve_capacity` does for codes (`oauth/local_server.rs:29-54` [V]; that helper is keyed by `String`, so write the same loop here rather than changing it). Key is `chio_core::sha256(&bytes)` as `[u8; 32]`. If the key is already present, return the `ServerError` response (never overwrite). A poisoned lock is `clock::rejection(ClockError::Unavailable)`, as the code store does.
- `lookup`: decode `presented` with `URL_SAFE_NO_PAD`; anything that is not exactly 43 characters decoding to 32 bytes is `Malformed` (so a JWT, with its two dots, is refused before any map access). Hash, fetch a clone under the lock, release the lock. `Unknown` when absent. `Expired` when `deadline.remaining(reading)` is `Err(ClockError::Expired)` or `reading.unix_millis().as_secs() >= expires_at`; remove the entry in that case. Other clock errors propagate. Last, `sender_constraint::validate_sender_constraint(token.sender_constraint.as_ref(), sender)?`.
- The map compares 32-byte digests of a secret the caller must already hold in full; no constant-time comparison of the handle itself is needed because the handle is never stored.
- The store is never written to disk and has no `Serialize` implementation.

### `session_core.rs`

- `LocalAuthorizationServer` (line 913 [V]): delete `signing_key: Keypair`; add `tokens: LocalTokenStore`.
- `RemoteAuthMode` (line 826 [V]): add `LocalHandle { verifier: Arc<LocalHandleVerifier> }`; add it to the `Debug` impl; add `fn local_tokens(&self) -> Option<LocalTokenStore>` returning the store for that variant and `None` otherwise.
- New struct next to `JwtBearerVerifier` (line 868 [V]):
  ```rust
  #[derive(Clone)]
  struct LocalHandleVerifier {
      clock: RemoteClock,
      tokens: LocalTokenStore,
      issuer: Option<String>,
      audience: Option<String>,
      required_scopes: Vec<String>,
      provider_profile: JwtProviderProfile,
      enterprise_provider_registry: Option<EnterpriseProviderRegistryFile>,
  }
  ```
- Delete `const LOCAL_JWKS_PATH` (line 100 [V]).

### `http_service_auth.rs`

- `build_remote_auth_mode`, lines 504 to 517 [V]: the local-server branch (`if config.auth_local_server`) returns `RemoteAuthMode::LocalHandle { verifier: Arc::new(LocalHandleVerifier { clock, tokens: LocalTokenStore::default(), issuer: Some(expected_bearer_issuer(config, local_addr, None)?), audience: config.auth_jwt_audience.clone(), required_scopes: config.auth_scopes.clone(), provider_profile, enterprise_provider_registry }) }`. It no longer calls `load_or_create_authority_keypair`. (The function is also called at lines 278 and 315 [V] only to test for `StaticBearer`; the throwaway store those calls create is harmless.)
- `build_local_auth_server` (line 696 [V]) gains a third parameter `tokens: Option<LocalTokenStore>`. With `auth_local_server` and `None` it returns `CliError::cli_other_error("local authorization server requires the local handle auth mode".to_string())`. It no longer loads the keypair; `tokens` fills the new field.
- `build_authorization_server_metadata`, line 331 [V]: delete the `"jwks_uri"` entry from the local document. Add nothing in its place: no `introspection_endpoint`.

### `http_service.rs`

- Line 76 [V]: `build_local_auth_server(&config, local_addr, auth_mode.local_tokens())?` (`auth_mode` is built at line 51 [V], before this line).
- Line 150 [V]: delete the `LOCAL_JWKS_PATH` route. Lines 1011 to 1019 [V]: delete `handle_local_jwks`.

### `oauth/local_server.rs`

- `sign_access_token` (lines 635 to 665 [V]) becomes `fn issue_access_token(&self, input: SignedAccessTokenInput<'_>) -> Result<String, Response>` (rename the input struct `AccessTokenInput`): build the same `claims` object as today (same keys, same values, `jti` from `generate_authorization_code()?` in the form A8c leaves it), read the clock once (`self.clock.read()`), build `AuthorityDeadline::for_timeout_ms(reading, self.access_token_ttl_secs * 1000)` with the checked multiply used at lines 243 to 248 [V], and call `self.tokens.issue(reading, StoredAccessToken { deadline, expires_at, claims, sender_constraint })`. `sender_constraint` is the input's, filtered for non-empty exactly as line 658 to 661 [V] does.
- `issue_token_response` (line 614 [V]): unchanged except for the call name. The response still says `"token_type": "Bearer"`.
- `validate_subject_token` (lines 554 to 612 [V]) takes the sender: `fn validate_subject_token(&self, token: &str, sender: SenderRequest<'_>) -> Result<JwtClaims, Response>`. Body: `self.tokens.lookup(&self.clock, token, sender)`, mapping `Malformed` and `Unknown` to `invalid_grant` "subject token is not a live local access token", `Expired` to `invalid_grant` "subject token expired", `Sender(e)` to the same response the block at lines 530 to 539 [V] builds (with the error in the response extensions), `Clock(e)` to `clock::rejection(e)`. Then `serde_json::from_value::<JwtClaims>(Value::Object(stored.claims))` (a failure is a `ServerError`), the issuer comparison at line 570 [V], and the `authorization_details` and `chio_transaction_context` checks of lines 591 to 610 [V] unchanged. Delete the signature check (lines 555 to 569 [V]) and the `exp` presence and expiry checks (lines 577 to 590 [V]; the store did them).
- `exchange_subject_token` (line 466 [V]): call `self.validate_subject_token(subject_token, headers)?` at line 502; delete the separate sender check at lines 530 to 539 (it ran inside the lookup).
- Delete `jwks` (lines 667 to 678 [V]).

### `oauth/helpers.rs`

Delete `sign_jwt` (lines 17 to 38 [V]) and `jwk_key_id` (lines 40 to 43 [V]); both have no other production caller [V]. Test helpers named `sign_jwt` in `hosted_tests/support.rs:130` and `tests/bearer_verifier.rs:586` are separate functions for third-party JWT fixtures and stay.

### `oauth/bearer_auth.rs`

- Split `JwtBearerVerifier::authenticate_token` (lines 405 to 597 [V]) after the signature check. Lines 429 to 596 move, unchanged, into
  ```rust
  struct ClaimChecks<'a> {
      clock: &'a RemoteClock,
      issuer: Option<&'a str>,
      audience: Option<&'a str>,
      required_scopes: &'a [String],
      provider_profile: JwtProviderProfile,
      enterprise_provider_registry: Option<&'a EnterpriseProviderRegistryFile>,
  }
  fn session_from_claims(
      checks: ClaimChecks<'_>,
      token: &str,
      claims: JwtClaims,
      headers: SenderRequest<'_>,
      origin: Option<String>,
      protected_resource_metadata: Option<&ProtectedResourceMetadata>,
  ) -> Result<SessionAuthContext, Response>;
  ```
  with `self.` replaced by `checks.`. `JwtBearerVerifier::authenticate_token` keeps its signature and calls it. No construction site of `JwtBearerVerifier` changes.
- New `impl LocalHandleVerifier { pub(super) fn authenticate_token<'a>(&self, token: &str, headers: impl Into<SenderRequest<'a>>, origin: Option<String>, protected_resource_metadata: Option<&ProtectedResourceMetadata>) -> Result<SessionAuthContext, Response> }`: `self.tokens.lookup(&self.clock, token, headers)`; `Malformed`, `Unknown` and `Expired` all answer `unauthorized_bearer_response("missing or invalid bearer token", protected_resource_metadata)` (one message, so a caller cannot tell an expired handle from a wrong one); `Sender(e)` answers as lines 524 to 529 [V] do; `Clock(e)` is `clock::rejection(e)`. Then deserialize the claims into `JwtClaims` and call `session_from_claims`. `token_fingerprint` stays `sha256_hex(token.as_bytes())`.
- `authenticate_session_request` (line 35 [V]): add the `LocalHandle` arm. `remote_auth_mode_label` (line 69 [V]): `LocalHandle` is `"local_handle"`.

### `session_resume.rs`

Lines 354 to 374 [V]: the local-server branch (`else if config.auth_local_server`) of the auth contract fingerprint sets `mode: "local_handle"`. Set `verification_key_identity: None` and delete the `authority_public_key_from_seed_file` call in this branch: no key verifies local tokens any more.

### `root_exchange/kinds/local_as.rs`

The re-exchange path verified the subject token as an `EdDSA` JWS under the local key (lines 252 to 296 [V]). It now receives a token the store already resolved.

- `LocalAuthorizationServer<'a>` (line 53 [V]): delete the `key` field. `issuer` stays.
- Delete `local_key` (lines 252 to 262) and the `CompactJws`, `VerifyingKey`, `Jwk`, `JwsAlgorithm`, `PublicKey` imports that only it and `verify_token` used.
- New public type, built the way `RedeemedCode` is (constructor `pub(crate)`, fields private, read-only accessors; copy its two `compile_fail` doc tests at lines 78 to 103 [V] with the new name):
  ```rust
  /// A local access token the token store resolved for the presenting sender.
  pub struct ResolvedLocalToken { /* claims, token_digest, sender_constraint */ }
  impl ResolvedLocalToken {
      pub(crate) fn from_store(
          presented: &str,
          claims: serde_json::Map<String, Value>,
          sender_constraint: Option<ChioSenderConstraintClaims>,
      ) -> Self; // token_digest = Sha256Digest::from_hash(sha256(presented.as_bytes()))
  }
  ```
- `verify_reexchange` takes `subject_token: &ResolvedLocalToken` in place of `&str`. `verify_token` keeps every check after the signature (issuer, `exp`, `iat`, `iat < exp`, `jti`, `sub`) on the stored claims, and still runs `super::sender::check_constraint(token.sender_constraint.as_ref(), sender.0)`.
- Module comment, line 19 [V]: replace "A local access token verifies against the local authorization server's Ed25519 key." with "A local access token is an opaque handle; the token store resolves it and checks its sender constraint before this module sees its claims."

No production code calls `verify_issue` or `verify_reexchange` today [V, search of `src/` outside tests]; the change is to the module and its tests.

### Tests that change

| File | Change |
|---|---|
| `tests.rs` | `test_local_authorization_server` (line 450 [V]): drop `signing_key`, add `tokens: LocalTokenStore::default()`. |
| `tests/local_as_redemption.rs` | `access_token_claims` (line 34 [V]) reads the claims with `server.tokens.lookup(&server.clock, token, (&empty_header_map()).into())` (pass the bound sender in `sender_bound_redemption_carries_the_bound_cnf`). The two `local_as::LocalAuthorizationServer { key, issuer }` literals (lines 52, 108 [V]) lose `key`. |
| `tests/bearer_verifier.rs` | Delete `local_authorization_server_rejects_subject_token_without_exp` (line 900 [V]): it signs a subject token without `exp` under the server key, which cannot exist once tokens are not signed (#2054). |
| `tests/local_authorization.rs`, `tests/clock_custody.rs`, `hosted_tests/auth_flows.rs` | Wherever a test decodes the access token as a JWT (`decode_jwt_payload` at `hosted_tests/auth_flows.rs:169, 324` [V]; others by the compiler or by failing), read the claims through the store as above. Assertions on claim values stay. |
| `hosted_tests/auth_config.rs` | Any assertion that the local metadata has `jwks_uri` flips to asserting it is absent [U]. |
| `root_exchange/tests/kinds.rs` | `local_server` (line 244 [V]) loses its parameter and `key`; `local_token(claims)` (line 257 [V]) returns `ResolvedLocalToken::from_store("local-handle", claims_object, cnf_from_claims)`; `local_keypair` (line 240) is deleted. In `local_token_refusals` (line 1026 [V]) delete the `RootExchangeError::SignatureInvalid` row at lines 1036 to 1041 (#2054: there is no signature) and any row that tampers with the JWS header or algorithm; keep the issuer, expiry and claim rows. `local_token_confirmation_is_read_strictly` (line 882 [V]) tests parsing `cnf` out of JWT claims: keep the cases by building the constraint with the same parser before `from_store`; delete a case only if it has no meaning without a serialized token, citing #2054. The other `local_*` tests (lines 1167 to 1659 [V]) change only through the helpers. |
| `crates/products/chio-cli/tests/mcp_auth_server.rs` | Delete `decode_jwt_payload` (line 407 [V]). At lines 671, 740, 1124 [V] replace payload assertions with: the token is 43 characters of base64url with no `.`; the token response's `scope` and `expires_in` have the expected values; the MCP request with the token succeeds (already asserted nearby). At line 977 [V] (`cnf` absent after a refused DPoP constraint) drop the payload assertion; the test already asserts the refusal. Any fetch of `/oauth/jwks.json` becomes an assertion of 404 [U]. |

### Docs

`docs/security/mcp-edge-authorization-audit.md`, the "Local authorization server" entry (line 18 [V]) and the section at line 110 [V]: access tokens are opaque handles held in process memory; a restart invalidates them; there is no JWKS and no introspection endpoint; one edge process is one authorization server and one resource server.

### Unbound tokens (ruled 2026-12-11)

A grant with no sender constraint (`cnf`) yields a plain bearer handle. That is refused unless the operator turns it on, and even then only on a loopback listener.

| Path | Change |
|---|---|
| `session_core.rs` | `RemoteServeHttpConfig` gains `pub auth_allow_unbound_local_tokens: bool` (default `false`; add it to the test config builders at `tests.rs:248`, `hosted_tests/support.rs:629` [V] and the other literals the compiler names). `LocalAuthorizationServer` gains `allow_unbound_tokens: bool`. |
| `http_service_auth.rs` | `build_local_auth_server`: `allow_unbound_tokens = config.auth_allow_unbound_local_tokens && local_addr.ip().is_loopback()`. New `pub(super) fn unbound_local_token_warning(config: &RemoteServeHttpConfig, local_addr: SocketAddr) -> Option<String>`: `None` when the flag is off; with the flag on a loopback listener, `"--auth-allow-unbound-local-tokens is on: local access tokens without a sender constraint are plain bearer secrets"`; with the flag on any other listener, `"--auth-allow-unbound-local-tokens is ignored on a non-loopback listener: unbound local tokens are refused"`. |
| `http_service.rs` | After line 76 [V]: `if let Some(text) = unbound_local_token_warning(&config, local_addr) { tracing::warn!("{text}"); }`. |
| `oauth/local_server.rs` | In `approve_authorization`, after the sender constraint is built from the request (before the code is stored, line 237 [V]): when it is absent or empty and `!self.allow_unbound_tokens`, return `redirect_oauth_error`-style `invalid_request` with description "a sender constraint is required" (use the error path the function already uses for a bad request after the redirect URI is validated). In `issue_access_token`: the same condition returns `oauth_token_error(StatusCode::BAD_REQUEST, OAuthError::InvalidRequest, "a sender constraint is required")` and stores nothing; this covers token exchange. |
| `crates/products/chio-cli/src/cli/types/runtime.rs`, `src/cli/dispatch/api_mcp.rs`, `src/cli/runtime.rs` | New flag next to `auth_local_server` (the flag that replaces line 846 [V], below): `/// Allow local access tokens with no sender constraint. Loopback listeners only; a warning is logged.` `#[arg(long, requires = "auth_local_server")] auth_allow_unbound_local_tokens: bool`, threaded to the config the way `identity_federation_seed_file` is (`api_mcp.rs:137, 181`, `runtime.rs:1266, 1350` [V]). |
| existing tests | `test_local_authorization_server` (`tests.rs:450` [V]) sets `allow_unbound_tokens: true` so the existing flow tests keep their meaning. `crates/products/chio-cli/tests/mcp_auth_server.rs`: `spawn_http_server_with_local_auth_and_proxy` (line 168 [V]) passes `--auth-allow-unbound-local-tokens` (the test server listens on loopback). |

### The switch: `--auth-local-server` replaces `--auth-server-seed-file` (ruled 2026-12-11)

After this card the local server holds no key, so an option that names a key file is a leftover. It is replaced, not kept beside the new one: the old flag and the old config field are deleted and an invocation that passes the old flag fails in the argument parser.

| Path | Change |
|---|---|
| `crates/products/chio-cli/src/cli/types/runtime.rs:844-846` [V] | Replace with `/// Run the embedded authorization server. It issues opaque access tokens held in this process's memory.` `#[arg(long)] auth_local_server: bool`. |
| `crates/products/chio-cli/src/cli/dispatch/api_mcp.rs:136, 180` [V], `src/cli/runtime.rs:1265, 1349` [V] | The parameter becomes `auth_local_server: bool` and fills the config field of the same name. |
| `crates/protocol/chio-mcp-remote/src/remote_mcp/session_core.rs:199` [V] | `pub auth_server_seed_path: Option<PathBuf>` becomes `pub auth_local_server: bool`. |
| `http_service_auth.rs:459, 467, 504, 623, 700` [V] | Each `config.auth_server_seed_path.is_some()` / `.is_none()` / `if let Some(seed_path)` becomes a test of `config.auth_local_server`. No path is read anywhere. |
| `http_service_auth.rs:471, 579, 652, 703` [V] | The four operator messages name `--auth-local-server` where they name `--auth-server-seed-file`. |
| `session_identity.rs:356`, `session_resume.rs:354` [V] | Same replacement. |
| `tests.rs:247, 1531, 1710`, `hosted_tests/support.rs:629` [V] | `auth_local_server: false`. |
| `hosted_tests/support.rs:792-794`, `hosted_tests/auth_config.rs:15, 134, 146`, `tests/local_authorization.rs:76, 190` [V] | Set `config.auth_local_server = true` (or `false` where the line sets `None`); delete the seed path variables that become unused. `auth_config.rs:87, 139`: the expected refusal texts name the new flag. |
| `crates/products/chio-cli/tests/mcp_auth_server.rs:180, 221-222` [V] | Pass `--auth-local-server`; delete the seed path. |
| `docs/security/mcp-edge-authorization-audit.md:18, 110` [V] | Name the new flag; say the server has no signing key. |

### Replicas and restarts (ruled 2026-12-11: accepted, documented)

Handles live in the memory of the process that issued them. A restart invalidates every local access token, and two edge processes behind one name do not accept each other's tokens. `docs/security/mcp-edge-authorization-audit.md` states both in the local authorization server section, with the consequence: run one edge process per local authorization server, or use an external identity provider.

## 4. Plan corrections that apply

- Section 5.2, quoted at the top.
- Section 12, `ws4-transport-identity.md` row: no introspection endpoint and no stored JWS. The WS4 file's older design (an introspection route, a stored signed token) is void.
- Section 6: before the cutover. No `KeyId`, no `chio-pq-1` signature in this card. Removing a signer needs none.
- A8c ruling: handles are drawn from `chio_kernel::rng::OsEntropyRng`, never from a key generator.

## 5. Dependencies and overlaps

**Must merge first:** `a8c-entropy-misuse.md`.

| File | Other card | Owner |
|---|---|---|
| `oauth/helpers.rs`, `oauth/local_server.rs` | A8c (`generate_authorization_code`, `issue_consent_nonce`) | A8c first; a8b rebases and keeps A8c's functions as they are. |
| `session_core.rs`, `http_service.rs`, `http_service_auth.rs` | a7c touches listener construction in `chio-control-plane::server_transport`, not these files | No overlap expected [U]. |
| `root_exchange/kinds/local_as.rs` | A2 (route signers) lists root-exchange signing sites [U] | a8b removes a verification, adds no signer. If A2 touches this file, A2 merges first. |
| `crates/products/chio-cli/tests/mcp_auth_server.rs` | a7c (if it changes how the test server is spawned with TLS) | a7c owns transport arguments; a8b owns token assertions. |
| `session_identity.rs` | `a8f-federation-derivation-secret.md` | Not touched here. a8f fixes the derivation at line 688; it reads the `--identity-federation-seed-file` file, not the auth server seed. |

## 6. Must not change

- The authorization code flow: consent nonce, PKCE S256, redirect URI and client checks, single-use codes, `RedeemedCode`, and the token response shape (`access_token`, `token_type`, `expires_in`, `scope`, `issued_token_type`, `grant_type`).
- `sender_constraint.rs`. The DPoP refusal stays: a `chio_sender_key` constraint or a presented DPoP header is refused.
- `JwtBearerVerifier` and `IntrospectionBearerVerifier` for third-party identity providers (`--auth-jwt-*`, `--auth-introspection-url`). "No introspection" means the local server offers none; the client for an external provider's introspection endpoint is a boundary and stays.
- Error bodies and status codes of the bearer path for third-party JWTs (lines 429 to 596 move without edits).
- `--identity-federation-seed-file` and everything that reads it (a8f).
- No persistence of tokens, no refresh tokens (`offline_access` stays refused, `http_service_auth.rs:494-502` [V]).

## 7. Tests

New tests, in a new file `tests/local_token_store.rs` (declare it where `tests/local_authorization.rs` is declared):

| Test | Asserts |
|---|---|
| `handle_is_43_base64url_characters_and_not_a_jwt` | An issued `access_token` decodes to 32 bytes and contains no `.`. |
| `two_tokens_for_the_same_grant_inputs_differ` | Two issues with identical claims return different handles and `len() == 2`. |
| `lookup_returns_the_stored_claims` | `iss`, `sub`, `aud`, `scope`, `client_id`, `resource`, `iat`, `exp`, `jti` equal what issuance was given. |
| `unknown_handle_is_refused` | 32 other random bytes: `TokenLookupError::Unknown`. |
| `a_jwt_is_refused_as_malformed` | A three-part dotted string, a 42-character and a 44-character string: `Malformed`. |
| `expired_handle_is_refused_and_removed` | Past the deadline (drive the clock the way `tests/clock_custody.rs` does): `Expired`, then `len() == 0`. |
| `sender_bound_handle_is_checked_on_every_lookup` | A token with an mTLS thumbprint constraint: lookup with the matching transport identity succeeds twice; lookup with none, and with another thumbprint, is `Sender(SenderConstraintError::MtlsBinding)` each time, and the entry is still present afterwards. |
| `presented_dpop_header_refuses_lookup` | Any lookup with a DPoP header: `Sender(SenderConstraintError::DpopUnavailable)`. |
| `capacity_is_bounded` | With the map filled to `MAX_LIVE_ACCESS_TOKENS` (insert directly in the test), `issue` returns 503 and stores nothing. |
| `token_exchange_resolves_the_subject_handle_and_issues_a_new_one` | `exchange_subject_token` with a live handle returns a different handle whose stored `sub`, `client_id` and `cnf` equal the subject's. |
| `token_exchange_refuses_a_handle_from_another_server` | A handle from a second `LocalAuthorizationServer` value: 400 `invalid_grant`. |
| `token_exchange_refuses_the_wrong_sender` | Sender-bound subject handle, no transport identity: 400 `invalid_grant` with `SenderConstraintError` in the response extensions. |

In `hosted_tests/auth_flows.rs`:

| Test | Asserts |
|---|---|
| `local_handle_authenticates_an_mcp_session` | Full flow against the router: code, token, then an MCP request with the handle is accepted and the admin auth label is `"local_handle"`. |
| `eddsa_jwt_with_the_old_local_key_shape_is_refused` | A JWT signed by any Ed25519 key with the local issuer is answered 401 "missing or invalid bearer token" when the edge runs with `--auth-local-server`. |
| `old_seed_file_flag_is_gone` | In `crates/products/chio-cli/src/main_tests_surfaces.rs` (or where the `serve-http` argument tests live): parsing `mcp serve-http .. --auth-server-seed-file x` fails with clap's unknown-argument error; `--auth-local-server` parses. |
| `unbound_grant_is_refused_by_default` | Server with `allow_unbound_tokens: false`: an authorization request with no sender constraint is answered `invalid_request` "a sender constraint is required"; no code is stored. A token exchange of an unbound subject handle (inserted directly in the test) is `400` and stores nothing. |
| `unbound_grant_is_accepted_with_the_flag_on_loopback` | `build_local_auth_server` with the flag and `127.0.0.1:0`: the flow completes and the handle resolves with no transport identity. |
| `unbound_grant_is_refused_with_the_flag_on_a_non_loopback_listener` | The flag with `192.0.2.1:8443` as `local_addr`: `allow_unbound_tokens` is `false` and the request is refused as in the first test. |
| `unbound_token_warning_is_emitted` | `unbound_local_token_warning` is `None` without the flag, and `Some` with the two texts above for loopback and non-loopback. With a `tracing` test subscriber (use the one the crate's tests already use if there is one; otherwise `tracing::subscriber::with_default` and a small collecting layer written in the test), starting the service with the flag records one `WARN` event containing the text. |
| `sender_bound_grant_needs_no_flag` | Flag off, mTLS-bound request: the flow completes. |
| `local_jwks_route_is_gone` | `GET /oauth/jwks.json` is 404 and the authorization server metadata has no `jwks_uri` and no `introspection_endpoint`. |

Deleted: `local_authorization_server_rejects_subject_token_without_exp` and the `SignatureInvalid` row of `local_token_refusals` (#2054), as listed in section 3.

The crate forbids bare `assert!(x.is_err())`; match the variant.

## 8. Acceptance evidence

Run from the arc repo root on the build host.

1. `cargo check -p chio-mcp-remote -p chio-cli --all-targets` must end with `Finished`.
2. ```
   cargo test -p chio-mcp-remote --lib local_token_store
   cargo test -p chio-mcp-remote --lib local_authorization
   cargo test -p chio-mcp-remote --lib local_as
   cargo test -p chio-mcp-remote --lib root_exchange
   cargo test -p chio-mcp-remote --lib hosted_tests
   cargo test -p chio-mcp-remote --doc local_as
   cargo test -p chio-cli --test mcp_auth_server
   ```
   Each must end with `test result: ok`, `0 failed`.
3. The signer and the key are gone:
   ```
   git grep -nE 'fn sign_jwt|fn jwk_key_id|LOCAL_JWKS_PATH|handle_local_jwks|signing_key' HEAD -- crates/protocol/chio-mcp-remote/src/remote_mcp/oauth crates/protocol/chio-mcp-remote/src/remote_mcp/http_service.rs crates/protocol/chio-mcp-remote/src/remote_mcp/http_service_auth.rs crates/protocol/chio-mcp-remote/src/remote_mcp/session_core.rs
   git grep -nE 'JwsSigningInput' HEAD -- crates/protocol/chio-mcp-remote/src/remote_mcp/oauth
   git grep -nE 'VerifyingKey|CompactJws|EdDSA' HEAD -- crates/protocol/chio-mcp-remote/src/remote_mcp/root_exchange/kinds/local_as.rs
   ```
   All three must print nothing.
4. Nothing serializes or persists the store: `git grep -nE 'Serialize|sqlite|std::fs' HEAD -- crates/protocol/chio-mcp-remote/src/remote_mcp/oauth/token_store.rs` must print nothing.
5. The handle comes from OS entropy: `git grep -n 'OsEntropyRng' HEAD -- crates/protocol/chio-mcp-remote/src/remote_mcp/oauth/token_store.rs` must print one line, and `git grep -n 'Keypair' HEAD -- crates/protocol/chio-mcp-remote/src/remote_mcp/oauth/token_store.rs` must print nothing.
6. `python3 scripts/check-negative-assertions.py` (with the arguments CI passes) must exit 0, and `python3 -I scripts/check-pq-bans.py --mode report` (from A5) must report no new entry under `crates/protocol/chio-mcp-remote`.

7. Flag removal: `git grep -n -e auth-server-seed-file -e auth_server_seed HEAD -- crates docs examples scripts sdks deploy` must print exactly one line, the argument string inside the test `old_seed_file_flag_is_gone`, and `cargo test -p chio-cli old_seed_file_flag_is_gone` must end with `test result: ok`.

## 9. Unverified

- **[U]** Test files other than those read (`tests/local_authorization.rs`, `tests/clock_custody.rs`, `hosted_tests/auth_config.rs`, `crates/products/chio-cli/tests/mcp_serve_http.rs`) may decode a local access token or fetch the local JWKS. They were found by pattern only. The rule in section 3 covers them: read claims through the store, or assert behaviour.
- **[U]** The SDKs (`sdks/go/chio-go/auth`, `sdks/python/chio-py/src/chio/auth.py`, `sdks/cpp/chio-cpp/src/auth.cpp`) were searched for JWT parsing of the access token and showed none; the C++ SDK reads `jwks_uri` from metadata as an optional string (`auth.cpp:75` [V]). Not compiled or run. If an SDK conformance fixture requires `jwks_uri`, that fixture changes in this branch and the card owner is told.
- **[U]** Whether any A2 or wave card lists `oauth/helpers.rs:36` (`ExemptFormat::JwsSigningInput`) as a signer to route. This card deletes that site; A5's signer allowlist would then show it as `stale`, which is expected and is not regenerated here.
- **[U]** `chio_core::rng::Rng` is the path of the entropy trait through this crate's `chio-core` alias (`Cargo.toml:22` [V]); A8c's card gives `chio_core_types::rng::Rng`.
- **[U]** `SenderRequest<'_>` is `Copy` (inferred from `PresentedSender` deriving `Copy` around it, `local_as.rs:62-63` [V]).
- **[U]** How `approve_authorization` reports an error after the redirect URI is validated (redirect with `error=` or a direct response); lines 197 to 236 were read only in part. Use the path the neighbouring checks use.
- **[U]** Whether the crate has a `tracing` capture helper for tests.
- **Seed derivation (ruled: needs a named owner).** `session_identity.rs:680-696` is fixed by `a8f-federation-derivation-secret.md` (branch `pq/a8f`, pre-cutover, wave A8, owner WS4). It is not in this card: the file it reads is the one named by `--identity-federation-seed-file`, not the auth server seed, and the fix with its tests is over 50 lines.
- **[U]** Other callers of the old flag outside the folders searched (`crates/protocol/chio-mcp-remote/src`, `crates/products/chio-cli/src` and `tests`, `docs/reference`, `docs/security`). Before the PR, run `git grep -n -e auth-server-seed-file -e auth_server_seed HEAD -- crates docs examples scripts sdks deploy` and change every line it prints; acceptance repeats it.
- **[U]** Persisted session records carry the auth contract fingerprint; changing its `mode` string from `"jwt_bearer"` to `"local_handle"` makes sessions persisted before this change fail to resume. No compatibility path is added (house rule).

## Found by the worker (2026-12-12), accepted by the plan steward

- `crates/tooling/chio-conformance/src/runner.rs` passed `--auth-server-seed-file` and was outside the card's searched folders. It now passes `--auth-local-server --auth-allow-unbound-local-tokens` (loopback listener). The flag must appear nowhere else outside tests.
- `session_identity.rs:356` reads the renamed field; one line changes there, outside a8f's derivation.
- The store reads the clock and checks the deadline under its lock, because `AuthorityDeadline::remaining` refuses an older reading; a reading taken before the lock gives spurious 503 answers under concurrency.
- `LocalTokenStore::resolve` (lookup plus `from_store`) is the one production reader.
- The repeated-`cnf` payload test case is deleted (no serialized token exists); three strict-parser cases replace it.
