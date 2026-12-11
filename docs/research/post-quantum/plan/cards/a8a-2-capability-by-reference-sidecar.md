# A8a-2: capability by reference, `chio-api-protect` proxy and sidecar

Card 2 of 4 for master plan item A8 "capability-by-reference transport". Order: `a8a-capability-by-reference.md`, then this card, then `a8a-3-capability-by-reference-sdks.md`.

## 1. Goal

`chio-api-protect` resolves capability handles through the `chio-http-core` registry from card 1, in both proxy mode and sidecar mode. It serves `POST /v1/capabilities/present` for proxied callers and `POST /chio/capabilities/present` for SDK middleware that presents on behalf of an authenticated caller. No path in the crate reads a capability from a query parameter or accepts token JSON in `X-Chio-Capability`.

## 2. Branch

`pq/a8a-2`, from `main` after `pq/a8a` has merged.

## 3. Files and crates

All paths checked on arc `origin/main` at `2949907fc5`. Line numbers are from that commit.

### `chio-api-protect` (`crates/products/chio-api-protect`)

**`src/evaluator.rs`.**

- `RequestEvaluator` (line 51) gains `capability_handles: Arc<chio_http_core::CapabilityHandleRegistry>`, built with `CapabilityHandleRegistry::in_memory()` wherever `RequestEvaluator` is constructed in this file. Add:

  ```rust
  pub fn present_capability(
      &self,
      caller: &CallerIdentity,
      token_json: &str,
  ) -> Result<chio_http_core::PresentedCapabilityHandle, chio_http_core::CapabilityPresentError>;

  /// `Ok(None)`: no handle presented. `Ok(Some(token))`: resolved.
  /// `Err(_)`: a handle was presented and did not resolve; the caller must deny.
  pub(crate) fn resolve_presented_handle(
      &self,
      caller: &CallerIdentity,
      handle: Option<&str>,
  ) -> Result<Option<Arc<str>>, chio_http_core::CapabilityPresentError>;
  ```

  Both delegate to `self.authority.present_capability` and `self.authority.resolve_capability_handle`.

- Delete `extract_presented_capability` (lines 434-440) including the `chio_capability` lookup at line 439. Replace with `fn extract_capability_handle(headers: &HashMap<String, String>) -> Option<&str>` that returns `header_value(headers, chio_http_core::CAPABILITY_HANDLE_HEADER)`.
- `evaluate_with_execution_nonce` (line 340): compute `caller` first (already done at the line `let caller = caller_identity_from_headers(headers);`), resolve the handle with `resolve_presented_handle(&caller, extract_capability_handle(headers))`, and pass the token as `presented_capability`. On `Err(CapabilityPresentError::Handle(_))` pass `Some(UNRESOLVED_CAPABILITY_HANDLE)`, a new `pub(crate) const UNRESOLVED_CAPABILITY_HANDLE: &str = "unresolved capability handle";` in this file, so the authority signs a deny receipt. On `Err(Clock(_))` or `Err(Revocation(_))` return `ProtectError` (add a variant `CapabilityPresent(String)` in `src/error.rs` with `From<CapabilityPresentError>`).
- `evaluate_chio_request` (line 384): the parameter `presented_capability: Option<&str>` is renamed `presented_handle: Option<&str>`. The value comes from the transport header of the `/chio/evaluate` call or, when that is absent, from `extract_capability_handle(&headers)` on the `headers` map inside the `ChioHttpRequest`. The `query` map is no longer consulted. Resolve against the `caller` field of the `ChioHttpRequest`, with the same error mapping as above.

**`src/proxy/http.rs`.**

- `forwarded_query_string` (line 32): delete the `.filter(|(key, _)| key != "chio_capability")` at line 35. The function no longer special-cases any key.
- `extract_presented_capability_from_maps` (line 107): drop the `query` parameter and the `chio_capability` lookup at line 113. Rename to `extract_capability_handle_from_maps(headers)`.
- `extract_transport_capability` (line 158): drop the `query` parameter and the lookup at line 166. Rename to `extract_transport_capability_handle(headers)`.
- `presented_capability_id` (line 120) keeps its signature and now receives resolved token JSON only.
- `should_forward_request_header` (line 126) keeps `"x-chio-capability"` in `LOCAL_HEADERS`: a handle is never forwarded upstream.

**`src/proxy/router.rs`.**

- Register two routes next to `/v1/capabilities/mint` (line 70):

  ```rust
  .route(chio_http_core::CAPABILITY_PRESENT_PATH, post(capability_present_handler))
  .route("/chio/capabilities/present", post(sidecar_capability_present_handler))
  ```

  `/chio/capabilities/present` is reachable only with the sidecar control credential. Its handler calls `require_sidecar_control_request(&request, state.sidecar_control_token.as_deref())` (`src/proxy/control.rs:118-140`) as its first statement and returns that function's response on failure, exactly as `sidecar_mint_handler` does at `src/proxy/sidecar.rs:210`. With no token configured the function refuses every caller, so the endpoint fails closed. `/v1/capabilities/present` is a caller-facing route and gets no control credential; it binds to the caller's own verified identity instead.

  **Do not copy `/chio/evaluate`.** On `origin/main` `/chio/evaluate` is registered on the outer router at line 61, outside all three `require_sidecar_control_middleware` layers, and `sidecar_evaluate_handler` (`src/proxy/sidecar.rs:3-71`) makes no control check. Any local process can call it. That is reported to the plan steward as a finding and is not changed by this card.

- `find_revoked_capability_id`, `revoked_proxy_response` (line 382) and `revoked_sidecar_evaluate_response` (line 484) run on the resolved token. Each call site resolves the handle first with `state.evaluator.resolve_presented_handle`; a handle that does not resolve skips the revocation pre-check and falls through to the evaluator, which denies with a signed receipt.
- Suggestion text at line 258 becomes `"present the capability at POST /v1/capabilities/present and send the returned handle in the X-Chio-Capability header"`.

**New file `src/proxy/capability_present.rs`**, declared in `src/proxy.rs`:

```rust
/// Proxy mode. Body: capability token JSON. Caller: this request's own headers.
pub(crate) async fn capability_present_handler(
    State(state): State<Arc<ProxyState>>,
    request: Request<Body>,
) -> Response;

/// Sidecar mode. Body: `SidecarCapabilityPresentRequest`.
pub(crate) async fn sidecar_capability_present_handler(
    State(state): State<Arc<ProxyState>>,
    request: Request<Body>,
) -> Response;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SidecarCapabilityPresentRequest {
    /// The caller the SDK middleware authenticated.
    pub caller: chio_http_core::CallerIdentity,
    /// Capability token JSON, as a string.
    pub capability: String,
}
```

Identity rule, both handlers: a handle is bound only to a verified source of the caller (card 1: the mTLS peer certificate, or a proof of possession under `capability.subject`, both supplied by `a8i-verified-caller-identity`). Proxy mode builds the caller from the connection and the request; with no verified source the answer is `401`. Sidecar mode accepts the envelope `caller` only because the request carries the control credential (`a8h-sidecar-evaluate-auth.md`): the SDK middleware states which source it verified. An envelope caller with no verified source is `401`. How a proof of possession that the middleware received is passed to the sidecar for verification is defined by a8i; this card passes the caller through and verifies nothing itself.

Both read at most `chio_http_core::MAX_PRESENTED_CAPABILITY_BYTES` (sidecar mode: plus 4,096 bytes for the envelope) with `axum::body::to_bytes`, decode with `input::decode_arguments`, and answer with the status table of card 1 section 3 (`405` is produced by axum's method routing). Response headers: `content-type: application/json`, `cache-control: no-store`. The handle and the token are never logged.

**`src/proxy/sidecar.rs`.** `sidecar_evaluate_handler` (line 3): replace `extract_transport_capability(&parts.headers, &transport_query)` at line 9 with `extract_transport_capability_handle(&parts.headers)`, delete the now unused `transport_query`, and pass the handle to `evaluate_chio_request`. The revocation pre-check at line 31 receives the resolved token.

**`src/error.rs`.** Add `CapabilityPresent(String)` to `ProtectError`.

**`README.md` and `ARCHITECTURE.md`** of the crate, if they describe capability transport: replace with the presentation flow. (See Unverified.)

### Spec and docs

- `spec/OPENAPI-INTEGRATION.md` lines 298-299 and 373: replace "via the `X-Chio-Capability` HTTP header or the `chio_capability` query parameter" and the suggestion string with the presentation flow.
- `spec/HTTP-SUBSTRATE.md`: add to subsection 6.1 (created by card 1) the sidecar endpoint `POST /chio/capabilities/present`, its request body and the rule that it sits behind the sidecar control credential.
- `docs/sdk/PLATFORM.md` lines 66, 410 and 460: same replacement.

## 4. Plan corrections that apply

- Section 5.2, "Capability over HTTP": random bound handle; a content hash never authorises; no query-parameter transport.
- Section 12, row `ws5-sdks-spec-vectors.md`: "`X-Chio-Capability` carries a bound random handle, not a content hash."
- Section 5.2 also says DPoP proofs travel in the request body. The execution nonce header (`CHIO_EXECUTION_NONCE_HEADER`, read in `src/proxy/http.rs` `extract_execution_nonce_from_maps`) carries a signed object and has the same size problem. `a8g-execution-nonce-by-reference.md` deletes that header transport.

## 5. Dependencies and overlaps

- `a8h-sidecar-evaluate-auth.md` and `a8i-verified-caller-identity` (WS4) must merge first.
- `a8a-capability-by-reference.md` must merge first (it adds `CapabilityHandleRegistry`, `CAPABILITY_PRESENT_PATH`, `HttpAuthority::present_capability`).
- `a8a-3-capability-by-reference-sdks.md` must merge after this card; the SDK middleware call `/chio/capabilities/present`.
- `spec/HTTP-SUBSTRATE.md` subsection 6.1: card 1 creates it, this card appends the sidecar paragraph, card 3 does not touch it.
- `crates/products/chio-api-protect/src/proxy/router.rs` and `src/evaluator.rs` are also edited by the suite cutover cards. This card owns only the capability transport lines named above.
- `crates/protocol/chio-envoy-ext-authz` uses a different header, `x-chio-capability-token`, that carries a capability id (`src/translate.rs:183`). It is not part of this card.

## 6. Must not change

- `/chio/evaluate`, `/chio/verify`, `/v1/capabilities/mint`, `/v1/capabilities`, `/v1/capabilities/release`, the validate and attenuate routes, and every receipt route: paths, bodies and responses stay.
- `ChioHttpRequest` (`crates/platform/chio-http-core/src/request.rs`): no field added or removed. The `capability_id` field keeps its meaning as a hint checked against the resolved token.
- Token validation, revocation checks and receipts on every evaluation.
- `MAX_BODY_BYTES` in `src/proxy/input.rs` and the header filter list apart from what is stated.
- No schema, generated file, vector, manifest or baseline changes.

## 7. Tests

Add in `crates/products/chio-api-protect/src/proxy/tests.rs` (or a new `src/proxy/tests/capability_present.rs` module declared beside `inbound_authority.rs`):

- `proxy_present_returns_handle_and_post_with_handle_is_allowed`
- `proxy_denies_raw_token_in_capability_header`
- `proxy_denies_content_hash_in_capability_header`
- `proxy_denies_handle_from_another_credential`
- `proxy_present_requires_authenticated_caller`
- `proxy_present_rejects_untrusted_issuer`
- `proxy_forwards_chio_capability_query_parameter_untouched`
- `proxy_never_forwards_capability_handle_upstream`
- `sidecar_present_refuses_request_without_control_credential`
- `sidecar_present_refuses_wrong_control_credential`
- `sidecar_present_refuses_every_caller_when_no_control_token_is_configured`
- `sidecar_present_refuses_envelope_caller_with_no_verified_source`
- `proxy_present_refuses_caller_with_no_verified_source`
- `proxy_present_succeeds_with_mtls_source`
- `proxy_present_succeeds_with_subject_proof_source`
- `sidecar_evaluate_with_handle_and_a_different_envelope_source_is_denied`
- `sidecar_present_binds_handle_to_envelope_caller`
- `sidecar_evaluate_resolves_handle_from_transport_header`
- `sidecar_evaluate_resolves_handle_from_request_headers_map`
- `sidecar_evaluate_denies_handle_for_a_different_caller`
- `sidecar_evaluate_ignores_chio_capability_in_request_query`
- `sidecar_present_rejects_unknown_envelope_fields`

Rewrite in place to present first and send a handle: `sidecar_evaluate_validates_transport_capability_header` (`tests.rs:1128`), `proxy_handler_denies_invalid_capability_tokens` (`tests.rs:1025`), `sidecar_evaluate_tool_call_denies_revoked_capability` (`tests.rs:3268`), `inbound_authority_unknown_routes_refuse_even_a_valid_capability` (`tests/inbound_authority.rs:63`), and every other test in `src/proxy/tests.rs`, `src/proxy/tests/inbound_authority.rs` and `src/evaluator/capability_diagnostics_tests.rs` that sets `x-chio-capability` to token JSON (the three files hold 12, 3 and 1 uses of the header or query name). Update the expected suggestion string at `tests.rs:859`.

Delete. Neither is a guarded `regression_*.rs` file; the issue is cited for the record:

- `crates/products/chio-api-protect/src/proxy/tests.rs` `forwarded_query_string_strips_chio_capability` #2054
- `crates/products/chio-api-protect/src/proxy/tests.rs` `proxy_handler_strips_query_capability_before_forwarding_upstream` #2054

## 8. Acceptance evidence

```
cargo check -p chio-api-protect --all-targets
cargo test -p chio-api-protect
cargo clippy -p chio-api-protect --all-targets -- -D warnings
```
Exit 0; tests print `test result: ok` with 0 failed.

```
git grep -n 'query.get("chio_capability")' -- crates/products/chio-api-protect
git grep -nE 'extract_presented_capability_from_maps|extract_transport_capability\(' -- crates/products/chio-api-protect
git grep -n 'chio_capability query parameter' -- crates/products/chio-api-protect spec docs/sdk/PLATFORM.md
```
Each prints nothing.

```
git grep -n 'capabilities/present' -- crates/products/chio-api-protect/src/proxy/router.rs
```
Prints two route lines.

## 9. Unverified

- The construction sites of `RequestEvaluator` and the full body of `proxy_handler` (`router.rs:150-366`) were not read line by line; the card names the functions that touch the capability, found by `git grep` for their names.
- **The a8i interface.** `a8i-verified-caller-identity` was not written when this card was. On `origin/main` `caller_identity_from_headers` in `src/evaluator.rs` sets `verified: false` on every identity (lines 517 and 535), so proxy mode cannot present until a8i lands. Which function a8i changes in this crate, and how the sidecar envelope carries a proof of possession, were not known. If a8i leaves the sidecar envelope with a bare `verified` flag and no source, stop and ask the plan steward.
- Whether the crate's `README.md` or `ARCHITECTURE.md` mention the capability header (no hit for the header name in a search of `crates/products/chio-api-protect` other than source and tests).
- The execution nonce header transport is deleted by `a8g-execution-nonce-by-reference.md`, not by this card.
- `docs/protocols/AGENT-FRAMEWORK-INTEGRATION.md:253` uses `chio_capability` as a Python attribute name, not the query parameter; left alone.
