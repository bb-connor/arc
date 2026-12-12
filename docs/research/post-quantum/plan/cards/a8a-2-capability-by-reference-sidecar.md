# A8a-2: capability by reference, `chio-api-protect` proxy and sidecar

Card 2 of 4 for master plan item A8 "capability-by-reference transport". Order: `a8a-capability-by-reference.md`, then this card, then `a8a-3-capability-by-reference-sdks.md`.

## 1. Goal

`chio-api-protect` resolves capability handles through the `chio-http-core` registry from card 1, in both proxy mode and sidecar mode. It serves `POST /v1/capabilities/present` for proxied callers and `POST /chio/capabilities/present` for SDK middleware that presents on behalf of an authenticated caller. No path in the crate reads a capability from a query parameter or accepts token JSON in `X-Chio-Capability`.

## 2. Branch

`pq/a8a-2`, the first branch stacked on `pq/a8a-joint` (see section 5). It does not merge to `main` on its own.

## 3. Files and crates

All paths checked on arc `origin/main` at `2949907fc5`. Line numbers are from that commit.

### `chio-api-protect` (`crates/products/chio-api-protect`)

**`src/evaluator.rs`.**

- `RequestEvaluator` (line 51) gains `capability_handles: Arc<chio_http_core::CapabilityHandleRegistry>`, built with `CapabilityHandleRegistry::in_memory()` wherever `RequestEvaluator` is constructed in this file. Add:
- The same registry is handed to the authority where `RequestEvaluator` builds its `HttpAuthority`: `HttpAuthorityBuilder::presented_capabilities(registry.clone())` on a builder path, `HttpAuthority::with_presented_capabilities(registry.clone())` (a8i-2) otherwise. Without it a8i-2 refuses every proof presentation, so no proxied request that uses a subject proof can succeed.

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

  `/chio/capabilities/present` is an evaluate-class route (`a8h-sidecar-evaluate-auth.md`). The party that calls it in every deployment shape found is the SDK middleware inside the protected application, relaying a token an agent posted to it; that middleware holds the evaluate credential and never the control token. Register the route inside the `evaluate_routes` group that a8h adds to `src/proxy/router.rs`, so `require_sidecar_evaluate_middleware` runs before the handler. The handler makes no credential check of its own. The credential alone does not let a caller mint a handle: the caller's verified source (card 1) is also required.


- `find_revoked_capability_id`, `revoked_proxy_response` (line 382) and `revoked_sidecar_evaluate_response` (line 484) run on the resolved token. Each call site resolves the handle first with `state.evaluator.resolve_presented_handle`; a handle that does not resolve skips the revocation pre-check and falls through to the evaluator, which denies with a signed receipt.
- Suggestion text at line 258 becomes `"present the capability at POST /v1/capabilities/present and send the returned handle in the X-Chio-Capability header"`.

**New file `src/proxy/capability_present.rs`**, declared in `src/proxy.rs`:

```rust
/// Proxy mode. Body: `chio_http_core::CapabilityPresentationRequest` (the envelope of card 1).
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
    /// The presentation body the agent posted to the application, as a string:
    /// the exact bytes of its `{"capability": "...", "caller_proof": "..."}`
    /// envelope (card 1). The proof, when there is one, is inside it.
    pub presentation: String,
}
```

Identity rule, both handlers: a handle is bound only to a verified source of the caller (card 1). Each handler runs card 1's three steps in order ("Presentation is three steps"): `check_capability_presentation` on the agent's body, then `authenticate_caller` exactly once with `ProofCarrier::InlineWithCapability` built from the checked value, then `present_capability`. There is no proof handle on these routes (a8i-2): an `x-chio-proof-handle` header or body member is not read.

- Proxy mode (`POST /v1/capabilities/present`): the body is card 1's envelope. Evidence in step 2 is the connection's TLS peer and the inline proof from the body. A request with a query string is `400`.
- Sidecar mode (`POST /chio/capabilities/present`): step 1 runs on the bytes of `presentation`, which is the agent's whole body, so the sidecar reads `capability` and `caller_proof` out of the same bytes a direct listener would and computes the same digest (SHA-256 of the UTF-8 bytes of the `capability` string). The envelope `caller` is always unverified on input. Evidence in step 2 is no TLS peer and the inline proof. The SDK relay (cards 3a to 3d) refuses a presentation request that has a query string and passes the body through unchanged. `SubjectProof` is the only source in sidecar mode; a deployment whose callers use only mTLS at the application server cannot present through a sidecar.
- One refusal for three causes, in both handlers (ruled 2026-12-12, card 1's table): a token that fails validation, a proof that fails and a caller with no verified source all answer `401` with the one body `{"error":"capability_presentation_refused"}` and the same headers. Neither handler passes through a8i-2's `chio_caller_proof_refused` body or answers `403` for a rejected token. The cause goes to the log only.
- `ChioHttpRequest.caller_proof` on `/chio/evaluate` is added and verified by a8i-2; this card does not touch it.

Both read at most `chio_http_core::MAX_PRESENTED_CAPABILITY_BYTES` (sidecar mode: `2 * MAX_PRESENTED_CAPABILITY_BYTES + 32 * 1024`, because JSON string escaping of the embedded body can nearly double it; the embedded `presentation` itself is still held to `MAX_PRESENTED_CAPABILITY_BYTES` by card 1's decode) with `axum::body::to_bytes`, decode with `input::decode_arguments`, and answer with the status table of card 1 section 3 (`405` is produced by axum's method routing). Response headers: `content-type: application/json`, `cache-control: no-store`. The handle and the token are never logged.

**`src/proxy/sidecar.rs`.** `sidecar_evaluate_handler` (line 3): replace `extract_transport_capability(&parts.headers, &transport_query)` at line 9 with `extract_transport_capability_handle(&parts.headers)`, delete the now unused `transport_query`, and pass the handle to `evaluate_chio_request`. The revocation pre-check at line 31 receives the resolved token.

**`src/error.rs`.** Add `CapabilityPresent(String)` to `ProtectError`.

**Handle lifetime.** Add `pub capability_handle_ttl_secs: Option<u64>` to the config struct in `src/proxy/config.rs` beside `sidecar_control_token` (line 42): `None` means 900; a value outside 30 to 900 stops the sidecar at startup with `ProtectError::Config` (the error from `CapabilityHandleRegistry::new`, card 1). `crates/products/chio-cli/src/cli/runtime.rs` reads it from `CHIO_CAPABILITY_HANDLE_TTL_SECS` where it reads `CHIO_SIDECAR_CONTROL_TOKEN` (lines 506 and 611); a value that does not parse as an integer is a startup error. Tests: `startup_refuses_capability_handle_ttl_outside_30_to_900`, `handle_lifetime_follows_configured_value`.

**`README.md` and `ARCHITECTURE.md`** of the crate, if they describe capability transport: replace with the presentation flow. (See Unverified.)

### Spec and docs

- `spec/OPENAPI-INTEGRATION.md` lines 298-299 and 373: replace "via the `X-Chio-Capability` HTTP header or the `chio_capability` query parameter" and the suggestion string with the presentation flow.
- `spec/HTTP-SUBSTRATE.md`: add to subsection 6.1 (created by card 1) the sidecar endpoint `POST /chio/capabilities/present`, its request body and the rule that it is an evaluate-class route and needs the caller's verified source as well.
- `docs/sdk/PLATFORM.md` lines 66, 410 and 460: same replacement.

## 4. Plan corrections that apply

- Section 5.2, "Capability over HTTP": random bound handle; a content hash never authorises; no query-parameter transport.
- Section 12, row `ws5-sdks-spec-vectors.md`: "`X-Chio-Capability` carries a bound random handle, not a content hash."
- Section 5.2 also says DPoP proofs travel in the request body. The execution nonce header (`CHIO_EXECUTION_NONCE_HEADER`, read in `src/proxy/http.rs` `extract_execution_nonce_from_maps`) carries a signed object and has the same size problem. `a8g-execution-nonce-by-reference.md` deletes that header transport.

## 5. Dependencies and overlaps

- **Dependency chain (as ruled, from a8i-2 section 5).** To `main` in this order: a7a, `a8i-1a-verified-caller-type.md`, `a8h-sidecar-evaluate-auth.md`, `a8i-2-subject-proof.md`, then `a8a-capability-by-reference.md`, alone. `a8i-1b-mtls-listener-wiring.md` gives listeners the mTLS source and follows the TLS joint merge (a7c, a7d, a7e, a7f, a7h); a8a does not wait for it, and until it lands the only source a deployment can use is the subject proof. Then `pq/a8a-joint` (a8a-2, a8a-6, a8a-3a to 3d) branches from `main` and merges as one. `a8a-5-envoy-ext-authz-capability-header.md` merges alone any time after a8a. `a8a-4-capability-lambda-extension.md` has no dependency.
- **Joint merge (ruled 2026-12-11).** `a8a-2` and the four `a8a-3` cards land in one merge. Each is written and reviewed on its own branch (`pq/a8a-2`, `pq/a8a-3a` to `pq/a8a-3d`), stacked on the joint branch `pq/a8a-joint`, which branches from `main` after `pq/a8h`, the a8i branch and `pq/a8a` have merged. Only the joint branch merges to `main`, and only when every language suite named in the five cards is green on it. The reason: once `a8a-2` lands the sidecar and the direct proxy accept only handles, so every SDK, driver and example that still sends a token fails until its `a8a-3` card lands.
- `a8h-sidecar-evaluate-auth.md`, `a8i-1a-verified-caller-type.md` and `a8i-2-subject-proof.md` (WS4) must merge first.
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
- `sidecar_present_refuses_request_without_evaluate_credential`
- `sidecar_present_refuses_control_token`
- `sidecar_present_refuses_every_caller_when_no_evaluate_token_is_configured`
- `sidecar_present_accepts_evaluate_credential_with_verified_source`
- `sidecar_present_binds_subject_proof_from_the_inline_proof`
- `sidecar_present_ignores_a_proof_handle`
- `sidecar_present_checks_the_token_before_the_proof` (untrusted issuer: refused, proof nonce not spent)
- `present_refusals_are_indistinguishable_in_both_handlers` (for `/v1/capabilities/present` and `/chio/capabilities/present`: rejected token, failed proof and no source each give `401` with byte-identical bodies and the same headers)
- `sidecar_present_refuses_unknown_member_in_sidecar_body` (`caller_proof` or `caller_proof_handle` beside `presentation`: `400`)
- `presented_capability_makes_its_subject_known_to_proof_presentation` (`POST /chio/proofs/present` for the capability id: refused before presentation, `201` after)
- `sidecar_present_ignores_verified_fields_in_envelope_caller`
- `sidecar_present_refuses_proof_bound_to_another_path`
- `sidecar_present_refuses_proof_when_presentation_bytes_differ`
- `sidecar_present_refuses_replayed_proof`
- `proxy_present_with_mtls_and_proof_binds_the_certificate_only` (lead ruling 2026-12-12: the handle then resolves on a later request from the same peer with or without a proof, and is unknown on another peer and on a request with a proof and no peer)
- `proxy_present_with_mtls_and_no_proof_is_refused` (the uniform `401`)
- `proxy_present_with_a_proof_by_a_key_that_is_not_the_subject_is_refused`
- `proxy_handle_bound_to_certificate_a_is_unknown_on_certificate_b`
- `sidecar_present_refuses_envelope_caller_with_no_verified_source`
- `proxy_present_refuses_caller_with_no_verified_source`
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

- **Proof carrier.** Taken from a8i-2 as final on 2026-12-11 ("A capability comes first" and the "Sidecar-native routes" table): inline proof in the agent's body on both presentation routes, no handle form.
- The construction sites of `RequestEvaluator` and the full body of `proxy_handler` (`router.rs:150-366`) were not read line by line; the card names the functions that touch the capability, found by `git grep` for their names.
- The a8i cards were read at their consumer interface blocks and section 3 of a8i-2; they were not on `origin/main` when this card was written. How a8i-2 names its evidence constructor (`CallerEvidence::new(tls_peer, proof, request)` in its section 3) is as written there.
- `SidecarCapabilityPresentRequest.presentation` must be byte-identical to the body the agent posted, or the proof's `body_sha256` will not match. A JSON string round trip preserves the bytes only if the relay does not re-encode the token; cards 3a to 3d say so, and `sidecar_present_refuses_proof_when_presentation_bytes_differ` checks it here.
- Whether the crate's `README.md` or `ARCHITECTURE.md` mention the capability header (no hit for the header name in a search of `crates/products/chio-api-protect` other than source and tests).
- The execution nonce header transport is deleted by `a8g-execution-nonce-by-reference.md`, not by this card.
- `docs/protocols/AGENT-FRAMEWORK-INTEGRATION.md:253` uses `chio_capability` as a Python attribute name, not the query parameter; left alone.

## Binding ruling applied (plan steward, 2026-12-12)

Lead ruling, which replaces "both present binds both" (card 1, section 3, "Binding"): every presentation in both handlers carries a subject proof whose key equals `capability.subject`; a caller with only an mTLS peer cannot present. When the presenting request has an mTLS peer the handle binds to the certificate fingerprint only, otherwise to the subject key. The sidecar handlers call card 1's `for_presentation` and `for_use` and add no binding logic of their own. `proxy_present_succeeds_with_mtls_source` (mTLS with no proof) is deleted, because that presentation is now refused; `proxy_present_with_mtls_and_proof_binds_both` is replaced by the four proxy tests above. In sidecar mode the envelope caller's source is what a8i-2 verified for the agent; the same two rules apply to it.
