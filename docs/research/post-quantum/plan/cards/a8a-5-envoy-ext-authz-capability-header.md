# A8a-5: Envoy ext-authz capability header carries a handle

## 1. Goal

The Envoy ext-authz adapter accepts a capability only as a `caph1.` handle, in a header named `x-chio-capability-handle`. Any other value is refused before the kernel trait is called. The header value is never the caller's identity. The protocol doc and the Istio example stop telling clients to send a capability token in a header. Nothing here depends on ML-DSA.

## 2. Branch

`pq/a8a-5`, from `main` after `pq/a8a` has merged. It merges alone (see section 5).

## 3. Files and crates

All paths and line numbers checked on arc `origin/main` at `2949907fc5`.

Current behaviour, stated once: `crates/protocol/chio-envoy-ext-authz/src/translate.rs` copies the value of `x-chio-capability-token` unparsed into `ToolCallRequest.capability_id` (line 183) and into the caller as `subject` and `AuthMethod::Capability` with `verified: false` (lines 278-285). `docs/protocols/ENVOY-EXT-AUTHZ-INTEGRATION.md` (lines 208-218) and `examples/istio-ext-authz` tell clients to put the capability token there.

**Header name.** Renamed from `x-chio-capability-token` to `x-chio-capability-handle`. Reason: the word "token" in the name is what led the doc and the example to send a token. The old name is not read; a request that carries it is refused (below), so a client that was not updated fails loudly.

### `crates/protocol/chio-envoy-ext-authz/src/translate.rs`

- Add:

  ```rust
  /// Request header that carries a capability handle.
  pub const CAPABILITY_HANDLE_HEADER: &str = "x-chio-capability-handle";
  /// Former header name. A request that carries it is refused.
  const REMOVED_CAPABILITY_TOKEN_HEADER: &str = "x-chio-capability-token";
  /// Wire form of a capability handle: this prefix then 64 lowercase hex characters.
  /// Mirrors `chio_http_core::CAPABILITY_HANDLE_LABEL`; this crate does not depend on chio-http-core.
  const CAPABILITY_HANDLE_PREFIX: &str = "caph1.";
  const CAPABILITY_HANDLE_WIRE_LEN: usize = 70;

  /// Returns the handle unchanged when it is well formed.
  fn parse_capability_handle(value: &str) -> Result<String, TranslateError>;
  ```

  `parse_capability_handle` accepts exactly 70 characters: the prefix, then 64 characters from `0-9a-f`. No trimming, no case folding. Anything else is `TranslateError::InvalidCapabilityHandle`.

- `ToolCallRequest` (line 71): replace the field `capability_id: Option<String>` (lines 111-112) with

  ```rust
  /// Capability handle from `x-chio-capability-handle`, well formed but not resolved.
  /// It is not an identity and not an authorisation. See [`crate::EnvoyKernel`].
  pub capability_handle: Option<String>,
  ```

- `check_request_to_tool_call` (line 183): before building the request, return `Err(TranslateError::RemovedCapabilityTokenHeader)` if the request has the old header (any letter case). Then `let capability_handle = header_value(&http.headers, CAPABILITY_HANDLE_HEADER).map(|v| parse_capability_handle(&v)).transpose()?;`. An empty value is malformed.

- `AuthMethod` (line 42): delete the `Capability { capability_id }` variant (lines 50-54).

- `extract_caller_identity` (line 273): delete the capability branch (lines 278-286) and the first step of the doc comment (lines 269-272 become two steps). The caller is the bearer hash (`verified: false`), or the Envoy peer principal (`verified: true`, an assertion by Envoy), or anonymous. A capability handle never changes the caller.

- `CallerIdentity.subject` doc (line 28) and `verified` doc (lines 34-37): add one sentence each: a subject with `verified: false` is a label for logs and policy hints and must not be treated as an identity; and `verified: true` here is Envoy's claim about the peer, carried in a request body, not a Chio verified source. An implementer maps this local type to `chio_http_core::CallerIdentity::unverified(..)` in every case. The `verified: true` at line 307 stays as data (a8i-1 section 3 says the same).

- `collect_policy_headers` (line 255): `STRIP_HEADERS` becomes `["authorization", CAPABILITY_HANDLE_HEADER, REMOVED_CAPABILITY_TOKEN_HEADER]`.

- Unit tests in the file's `mod tests`: replace `translate_capability_header_takes_precedence_over_bearer` (line 548) as listed in section 7.

### `crates/protocol/chio-envoy-ext-authz/src/error.rs`

Add to `TranslateError` (line 8):

```rust
/// `x-chio-capability-handle` was present and not a well-formed handle.
#[error("capability handle header is malformed")]
InvalidCapabilityHandle,

/// The removed `x-chio-capability-token` header was present.
#[error("x-chio-capability-token is not supported; send a handle in x-chio-capability-handle")]
RemovedCapabilityTokenHeader,
```

Neither message contains the header value. `ChioExtAuthzService::check` already answers any `TranslateError` with `fail_closed_response()` without calling the kernel (`src/service.rs:56-62`); no change there.

### `crates/protocol/chio-envoy-ext-authz/src/service.rs`

Extend the doc comment on `EnvoyKernel` (lines 18-22) and on `evaluate` (lines 24-26). Text to carry: `ToolCallRequest.capability_handle` is an unresolved handle. An implementation must resolve it with `chio_http_core::HttpAuthority::resolve_capability_handle` (the registry from card `a8a`), passing the caller's verified source, and must deny when it does not resolve. The registry enforces the binding to the presenter; the handle alone authorises nothing. An implementation must never use the handle, or `caller.subject` when `caller.verified` is false, as an identity.

There is no implementation of `EnvoyKernel` in this repository (only the sample in `README.md:18` and `src/lib.rs:28`, and the mock in `tests/translate.rs:50`). So no test in the repository can show the resolution. The tests show that a well-formed handle arrives unchanged and that nothing else arrives.

### `crates/protocol/chio-envoy-ext-authz/README.md`, `ARCHITECTURE.md`, `src/lib.rs`

- `README.md` line 30 and `ARCHITECTURE.md` lines 32-33, 40-43 and 52: identity precedence is bearer hash, then Envoy `source.principal`, then anonymous. The capability handle is not an identity; it is passed to the kernel implementation, which must resolve it. Replace the sentence at `ARCHITECTURE.md:43` ("Capability identifiers remain present in request identity fields").
- `src/lib.rs` crate docs (sample at line 28): if the sample reads `capability_id`, use `capability_handle`.

### `docs/protocols/ENVOY-EXT-AUTHZ-INTEGRATION.md`

- Lines 111, 345, 431 (header allow-lists): `x-chio-capability-handle`.
- Line 152 (mapping table): `request.http.headers["x-chio-capability-handle"]` maps to `capability_handle`, "capability handle (`caph1.` plus 64 hex), resolved by the kernel implementation".
- Lines 206-218, section 3.4: rename to "Capability handle". New text: a capability token never travels in a header. The client presents the token at `POST /v1/capabilities/present` of the Chio deployment and sends the returned handle in `x-chio-capability-handle`. The adapter refuses a value that is not a well-formed handle, and refuses the old header name. `Authorization: Bearer` is not a capability transport; a bearer value is hashed and used only as an unverified caller label. Delete the three-step list that treats a bearer value as a capability token, and the sentence about forwarding "a hash of the token".
- Line 897 (code sketch): `capability_handle: ...get("x-chio-capability-handle")...`.

### `examples/istio-ext-authz`

- `01-meshconfig-patch.yaml` line 56: `x-chio-capability-handle`.
- `02-authorization-policy.yaml` lines 50 and 93: `request.headers[x-chio-capability-handle]`. Rewrite the comment above line 93 and the rule it introduces (lines 88-96): a bearer token is not a capability; the rule covers requests with no capability handle.
- `03-demo-workload.yaml` line 12: comment names the new header.
- `test-harness.sh`: the variable becomes `CAPABILITY_HANDLE="${CHIO_DEMO_CAPABILITY_HANDLE:-caph1.0000000000000000000000000000000000000000000000000000000000000000}"` (line 28; the header comment at line 10 follows). Line 97 sends `-H "x-chio-capability-handle: ${CAPABILITY_HANDLE}"`. Delete line 98 (`authorization: Bearer ${CAPABILITY_TOKEN}`).
- `README.md` lines 43, 141, 147, 167: the reader first presents the token (`curl --data-binary @~/.chio/demo.token <chio-url>/v1/capabilities/present`), exports `CHIO_DEMO_CAPABILITY_HANDLE` from the `handle` field of the answer, and sends that. State that the handle is bound to the presenter's verified source and expires.

## 4. Plan corrections that apply

- Master plan section 5.2, "Capability over HTTP": the header carries a bound random handle; a content hash or an id never authorises; a token does not travel in a header.
- Ruling of 2026-12-11: this header is inside the capability-by-reference rule; the value is never the caller subject; malformed values are refused before the kernel trait is called.
- House rules: no backward compatibility (the old header name is refused, not aliased), fail closed.

## 5. Dependencies and overlaps

- **Dependency chain.** a7a and a7b, then the TLS joint merge (a7c, a7d, a7e, a7f, a7h), then `a8i-1-verified-caller-mtls.md` (it extends the listener a7c rewrites), then `a8i-2-subject-proof.md`. `a8a-capability-by-reference.md` compiles against a8i-1 alone but its proof tests need a8i-2, so it merges after a8i-2, alone. `a8h-sidecar-evaluate-auth.md` is independent and already released. Then `pq/a8a-joint` (a8a-2, a8a-3a to 3d) branches from `main` and merges as one. `a8a-5-envoy-ext-authz-capability-header.md` merges alone any time after a8a. `a8a-4-capability-lambda-extension.md` has no dependency.
- `a8a-capability-by-reference.md` must merge first: it defines the `caph1.` wire form and `HttpAuthority::resolve_capability_handle`, which the trait documentation names.
- `a8i-1-verified-caller-mtls.md` and `a8i-2-subject-proof.md` must merge first for the same reason: the trait documentation refers to the verified source it defines. This crate does not import that type; it keeps its own small `CallerIdentity` (`translate.rs:27`) by design (`translate.rs:4-6`).
- **Merges alone, after a8a.** It shares no file with `a8a-2` or the four `a8a-3` cards, so it is not part of the `pq/a8a-joint` merge. (`a8a-3d` lists `examples/istio-ext-authz/**` and this doc as not edited.)
- **`translate.rs` and a8i-1.** `a8i-1-verified-caller-mtls.md` lists this crate among the places where `chio_http_core::CallerIdentity` literals become `CallerIdentity::unverified(..)` and where a test asserts `!call.caller.verified()`. That does not apply: this crate defines its own `CallerIdentity` (`translate.rs:27`) with a public `verified` field and has no `chio-http-core` dependency (`Cargo.toml` `[dependencies]`: tonic, prost, prost-types, tokio, async-trait, thiserror, tracing, sha2, hex). This card owns every edit to `translate.rs`; a8i-1 makes none. The order between the two does not matter.
- An Envoy deployment has no verified source after a8i (Envoy's peer claim does not count), so it cannot present or use a capability until it forwards a subject proof. This card does not add that; it is reported in a8i-1 section 9.
- `docs/protocols/ENVOY-EXT-AUTHZ-INTEGRATION.md` may be edited again by the WS5 spec rewrite card; this card owns the capability lines only.

## 6. Must not change

- The crate's dependency list: it does not gain `chio-http-core` or `chio-kernel`.
- `EnvoyKernel::evaluate`'s signature, `Verdict`, the response mapping and `fail_closed_response`.
- Bearer handling (hash only, `verified: false`), the Envoy peer principal path, `x-chio-session-id`, request id selection, body binding.
- The proto files and `build.rs`.

## 7. Tests

In `crates/protocol/chio-envoy-ext-authz/src/translate.rs` (`mod tests`):

- Delete `translate_capability_header_takes_precedence_over_bearer` (line 548) #2054. It asserts that the header value becomes the caller identity. Not a guarded `regression_*.rs` file; the issue is cited for the record.
- `well_formed_capability_handle_is_passed_through_unchanged`
- `capability_handle_does_not_change_caller_identity` (handle plus bearer: caller is the bearer hash; handle alone: caller is anonymous; handle plus Envoy principal: caller is the principal)
- `capability_handle_with_wrong_prefix_is_refused`
- `capability_handle_with_wrong_length_is_refused` (69 and 71 characters)
- `capability_handle_with_non_hex_character_is_refused`
- `capability_handle_with_uppercase_hex_is_refused`
- `empty_capability_handle_is_refused`
- `capability_token_json_in_handle_header_is_refused`
- `sha256_hex_content_hash_in_handle_header_is_refused` (64 hex with no prefix; master plan section 8 negative vector)
- `removed_capability_token_header_is_refused`
- `removed_capability_token_header_is_refused_in_any_letter_case`
- `capability_handle_header_is_stripped_from_policy_headers`
- `request_without_capability_handle_has_none`

In `crates/protocol/chio-envoy-ext-authz/tests/translate.rs` (uses `MockKernel`, line 50, and `make_check`, line 112):

- `mock_kernel_receives_well_formed_handle_unchanged`
- `malformed_capability_handle_fails_closed_without_kernel_call` (modelled on `missing_attributes_fails_closed_without_kernel_call`, line 336)
- `removed_capability_token_header_fails_closed_without_kernel_call`

## 8. Acceptance evidence

```
cargo check -p chio-envoy-ext-authz --all-targets
cargo test -p chio-envoy-ext-authz
cargo clippy -p chio-envoy-ext-authz --all-targets -- -D warnings
```
Exit 0; tests print `test result: ok` with 0 failed.

```
git grep -n 'x-chio-capability-token' -- crates/protocol/chio-envoy-ext-authz docs/protocols/ENVOY-EXT-AUTHZ-INTEGRATION.md examples/istio-ext-authz
```
Prints only: the `REMOVED_CAPABILITY_TOKEN_HEADER` constant, the error message in `src/error.rs`, the tests that send the old header, and the doc and README sentences that say it is refused.

```
git grep -n 'capability_id\|AuthMethod::Capability' -- crates/protocol/chio-envoy-ext-authz
git grep -n 'Bearer ${CAPABILITY' -- examples/istio-ext-authz
```
Each prints nothing.

## 9. Unverified

- No `EnvoyKernel` implementation exists in the repository, so resolution of the handle and enforcement of its binding cannot be tested here. A deployment that implements the trait without resolving the handle gets no authorisation from it; the trait documentation is the only control this card can add.
- Which service the Istio example runs as its ext-authz provider, and whether that deployment serves `POST /v1/capabilities/present`, was not read. The README text in section 3 assumes it does. If it does not, the example states that presentation happens at the Chio deployment in front of the kernel and keeps the dummy default handle; tell the plan steward.
- `README.md:18` and `src/lib.rs:28` samples were not read beyond the line that names `EnvoyKernel`.
- `examples/istio-ext-authz/02-authorization-policy.yaml` was read at lines 46-53 and 90-96 only.
- Other mentions of the old header, not edited by this card because they are research or dated planning records: `docs/research/nvidia/**` (a spike whose middleware reads a token from `x-chio-capability-token`, `spike/middleware/chio_mw.py:231`), `docs/reviews/2026-10-01-execution-review-product-cli-provider-readers.md`, and four files under `docs/superpowers`. Whether the nvidia spike should be changed or archived is a question for the plan steward.
