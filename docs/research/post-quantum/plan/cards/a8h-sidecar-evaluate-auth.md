# A8h: two sidecar credentials, one class per route

## 1. Goal

The `chio-api-protect` sidecar has two credentials. The **evaluate credential** authorises asking for a decision and checking a receipt; SDK code may hold it. The **control token** authorises minting, releasing, reconciling and deciding approvals; only the trusted tool server and operators hold it, and no agent-side SDK is given it. Every sidecar route accepts exactly one class. A route whose credential is not configured refuses. This is a Phase A fix on main; it does not depend on ML-DSA.

## 2. Branch

`pq/a8h`, from `main`. One card (ruled 2026-12-11: the approvals routes are already behind the control token on `origin/main`, so there is no separate first card).

## 3. Files and crates

All paths and line numbers checked on arc `origin/main` at `2949907fc5`.

### Route map

| Route | Handler | Class today | Class after |
|---|---|---|---|
| `POST /chio/evaluate` | `sidecar_evaluate_handler` (`src/proxy/sidecar.rs:3`) | none | evaluate |
| `POST /chio/verify` | `sidecar_verify_handler` (`sidecar.rs:73`) | none | evaluate |
| `POST /v1/evaluate/advisory` | `sidecar_evaluate_tool_call_handler` (`sidecar.rs:1059`) | none | evaluate |
| `POST /v1/evaluate` | `mediated::sidecar_evaluate_tool_call_mediated_handler` (`src/proxy/mediated.rs:259`) | none (a control token must be configured, `mediated.rs:335-345`; none is presented) | evaluate, presented |
| `POST /v1/receipts/verify` | `sidecar_verify_receipt_handler` (`sidecar.rs:930`) | none | evaluate |
| `POST /approvals/submit` | `submit_approval_handler` (`src/proxy/approval.rs:188`) | control | evaluate |
| `GET /approvals/pending`, `GET /approvals/{id}` | `approval.rs:3`, `approval.rs:13` | control | control |
| `POST /approvals/{id}/respond`, `/approvals/{id}/operator-respond`, `/approvals/batch/respond` | `approval.rs:23`, `297`, `50` | control | control |
| `/approvals/threshold/proposals...` (four routes, `src/proxy/router.rs:17-32`) | `approval.rs:80-143` | control | control |
| `/v1/capabilities/mint`, `/v1/capabilities`, `/v1/capabilities/release`, `/v1/capabilities/validate`, `/v1/capabilities/attenuate`, `POST /v1/receipts` | `sidecar.rs:205, 511, 303, 664`, `src/proxy/attenuation.rs:3`, `sidecar.rs:363` | control | control |
| `/v1/reconcile`, `/v1/caller/start`, `/v1/caller/report` | `router.rs:42-49` | control | control |
| `/chio/emergency-stop`, `/chio/emergency-resume`, `/chio/emergency-status`, `/metrics` | `router.rs:51-57, 115-121` | control | control |
| `/chio/live`, `/chio/health` | `sidecar.rs:106, 125` | none | none |
| catch-all proxy route | `proxy_handler` (`router.rs:150`) | caller-facing | caller-facing |

Forward reference only, nothing to build: once `a8i-verified-caller-identity` lands, `/approvals/{id}/respond` may also take a verified approver identity. Until then it is control token only. It also keeps its existing checks (approver in the configured roster, signed approval token checked against the pending request).

### `chio-api-protect` (`crates/products/chio-api-protect`)

**`src/proxy/config.rs`.** Add beside `sidecar_control_token` (line 42):

```rust
/// Bearer token required on evaluate-class sidecar routes, including loopback.
/// Missing or blank configuration makes those routes refuse every request.
/// Same alphabet and length rule as `sidecar_control_token`. Must differ from it.
pub sidecar_evaluate_token: Option<String>,
```

Redact it in the hand-written `Debug` impl the way line 104-105 redacts the control token. Rewrite the doc comment on `sidecar_control_token` (lines 35-41): it is the operator and tool-server credential and is never given to agent-side code.

**`src/proxy/control.rs`.**

- `validate_sidecar_control_token` (line 38) is joined by:

  ```rust
  /// Validates both credentials and refuses equal values.
  pub(crate) fn validate_sidecar_credentials(
      control: Option<&str>,
      evaluate: Option<&str>,
  ) -> Result<(), InvalidSidecarCredentials>;

  #[derive(Debug, thiserror::Error)]
  pub(crate) enum InvalidSidecarCredentials {
      #[error("sidecar control token must be a bearer token of at most 512 bytes")]
      Control,
      #[error("sidecar evaluate token must be a bearer token of at most 512 bytes")]
      Evaluate,
      #[error("sidecar control token and sidecar evaluate token must be different values")]
      Equal,
  }
  ```

  Both values go through `ControlCredential::from_config` (line 18; trim, RFC 6750 alphabet, 512 bytes). `Equal` is returned when both are configured and the trimmed values are the same bytes. Delete `validate_sidecar_control_token` and `InvalidControlCredential`'s use at the call site; the error messages never contain a token.

- Add, as twins of `require_sidecar_control_request` (line 131) and `require_sidecar_control_middleware` (line 118):

  ```rust
  pub(crate) fn require_sidecar_evaluate_request(
      request: &Request<Body>,
      expected_bearer_token: Option<&str>,
  ) -> Result<(), Response>;

  pub(crate) async fn require_sidecar_evaluate_middleware(
      State(state): State<Arc<ProxyState>>,
      request: Request<Body>,
      next: Next,
  ) -> Response;
  ```

  `require_sidecar_evaluate_request` uses `sidecar_control_bearer_token_matches` (line 147; constant-time, exactly one `Authorization` header, whole-value compare) against the evaluate token. `None` or no match is `403` with body `{"error":"chio_sidecar_evaluate_forbidden","message":"evaluate credential required"}`. It logs one `warn!` line with no credential in it.

- Because the two configured values differ, a control token sent to an evaluate-class route does not match and is refused, and the reverse. No code path accepts either.

- `check_proxy_control_credential` (line 80) becomes `check_proxy_reserved_credentials(headers, control, evaluate)`: the catch-all proxy route rejects a request whose headers contain the bytes of either credential, with the existing `ReservedCredential` answer. Update the caller at `router.rs:155`.

**`src/proxy/state.rs`.** Add `pub(crate) sidecar_evaluate_token: Option<String>` to `ProxyState` beside `sidecar_control_token` (line 175) and set it from config at line 731. Replace the validation at lines 390-391 with `validate_sidecar_credentials(self.config.sidecar_control_token.as_deref(), self.config.sidecar_evaluate_token.as_deref()).map_err(|error| ProtectError::Config(error.to_string()))?`, so equal or malformed credentials stop the sidecar before it listens. Set the new field in every `ProtectConfig` and `ProxyState` literal in the crate (the test literals are the ones that set `sidecar_control_token`: `git grep -n 'sidecar_control_token:' -- crates/products/chio-api-protect crates/tooling/chio-conformance/tests/ssrf_external_guard_api_protect_dispatch.rs`).

**`src/proxy/router.rs`.**

- New group, built like `reconcile_routes` (lines 42-49):

  ```rust
  let evaluate_routes = Router::new()
      .route("/chio/evaluate", post(sidecar_evaluate_handler))
      .route("/chio/verify", post(sidecar_verify_handler))
      .route("/v1/evaluate/advisory", post(sidecar_evaluate_tool_call_handler))
      .route("/v1/evaluate", post(mediated::sidecar_evaluate_tool_call_mediated_handler))
      .route("/v1/receipts/verify", post(sidecar_verify_receipt_handler))
      .route("/approvals/submit", post(submit_approval_handler))
      .route_layer(middleware::from_fn_with_state(
          Arc::clone(&state),
          require_sidecar_evaluate_middleware,
      ));
  ```

- Remove those six `.route(..)` lines from where they are today (lines 6, 61, 62, 93, 99-102, 103-106) and add `.merge(evaluate_routes)` beside `.merge(approval_routes)` (line 68). The middleware runs before any handler reads a body.

**`src/proxy/mediated.rs`.** The check at lines 335-345 (a control token must be configured so a hold can be settled) stays. The handler now runs only for a request that presented the evaluate credential.

**`crates/products/chio-cli/src/cli/runtime.rs`.** At lines 506-510 and 611-615 the control token is read from `CHIO_SIDECAR_CONTROL_TOKEN` (fallback `CHIO_API_PROTECT_CONTROL_TOKEN`). Add the same read for `CHIO_SIDECAR_EVALUATE_TOKEN`, with no fallback name, and pass it into the config at lines 530 and 640. Neither value is logged.

**Deploy manifests.** `deploy/cloud-run/service.yaml` (lines 9, 45, 128-131) and `deploy/ecs/task-definition.json` (lines 76-77) set `CHIO_SIDECAR_CONTROL_TOKEN` from a secret. Add `CHIO_SIDECAR_EVALUATE_TOKEN` from a second secret (`chio-sidecar-evaluate-token`).

**`README.md` (line 68 onward), `ARCHITECTURE.md`.** State the route map, the two sources (config keys `sidecar_control_token` and `sidecar_evaluate_token`; environment variables `CHIO_SIDECAR_CONTROL_TOKEN` and `CHIO_SIDECAR_EVALUATE_TOKEN`), that the values must differ, that an unconfigured class refuses, that neither is logged, and that the control token is never given to agent-side code.

### SDK sidecar clients

Each client gains one option for the **evaluate credential**. It has no default and no environment-variable fallback. When set, the client sends `Authorization: Bearer <token>` on every evaluate-class call it makes. When not set, those methods fail before any network call with an error that names the option. `/chio/health` stays uncredentialed. No client gains a control-token option in this card.

- **TypeScript, `sdks/typescript/packages/node-http/src/types.ts`**: add `sidecarEvaluateToken?: string | undefined;` to `ChioConfig`, beside `sidecarUrl` (line 204). **`src/sidecar-client.ts`**: `ChioSidecarClient` (line 55) stores it in its constructor (line 59); `evaluate` (line 68, `/chio/evaluate`) and the method that posts to `/chio/verify` (line 160) add the header and throw `new SidecarError("sidecar_evaluate_token_missing", ...)` before `fetch` when it is unset or empty. The express, fastify and elysia configs extend `ChioConfig` (`express/src/middleware.ts:29`, `fastify/src/plugin.ts:50`, `elysia/src/plugin.ts:34`) and need no edit.
- **TypeScript, `sdks/typescript/packages/ai-sdk/src/client.ts`**: the client that posts to `/chio/evaluate` (line 198) and `/chio/verify` (line 302) takes `sidecarEvaluateToken` in its options, same behaviour. `sdks/typescript/packages/chio-ai-sdk-middleware/src/runtime.ts` and `src/middleware.ts` pass it through where they call those routes.
- **Go, `sdks/go/chio-go-http/sidecar.go`**: `NewSidecarClient(baseURL string, timeoutSeconds int)` (line 23) becomes `NewSidecarClient(baseURL string, timeoutSeconds int, evaluateToken string) *SidecarClient`; `Evaluate` (line 51) and `VerifyReceipt` (line 134) set the header and return a `*SidecarError` before any request when it is empty. **`config.go`**: add `SidecarEvaluateToken string` to `Config` and `func WithSidecarEvaluateToken(token string) Option` beside `WithSidecarURL` (line 67). **`chio.go`**: `Protect` (line 30) passes it to `NewSidecarClient`.
- **Python, `sdks/python/chio-sdk-python/src/chio_sdk/client.py`**: `ChioClient.__init__` (line 323) gains keyword `evaluate_token: str | None = None` beside `control_token` (line 328). These methods send it and raise before the request when it is `None`: `evaluate_http_request` (line 783, `/chio/evaluate`), `verify_http_receipt` (477, `/chio/verify`), `evaluate_tool_call_advisory` (594, `/v1/evaluate/advisory`), `evaluate_tool_call_mediated` (636, `/v1/evaluate`), `verify_receipt` and `_verify_receipt_integrity` (460 and 446, `/v1/receipts/verify`), `submit_for_approval` (905, `/approvals/submit`, which sends the control token today through `_approval_headers`, line 969). `control_token` keeps its other uses (mint, approvals listing and responding, lines 394 and 970). Update the class docstring (lines 316-318) to describe both.
- **Python, `sdks/python/chio-asgi/src/chio_asgi/config.py`**: add `sidecar_evaluate_token: str | None = None` to `ChioASGIConfig` (line 9); `chio-asgi/src/chio_asgi/middleware.py` `_get_client` (line 78) passes `evaluate_token=self._config.sidecar_evaluate_token`. **`sdks/python/chio-django/src/chio_django/middleware.py`**: read `settings.CHIO_SIDECAR_EVALUATE_TOKEN` in `__init__` (line 98), default `None`, and send the header on the calls at lines 121 and 193; with no token the middleware answers as it does today when the sidecar cannot be reached.
- **.NET, `sdks/dotnet/ChioMiddleware/src/ChioSidecarClient.cs`**: the constructor (line 38) becomes `ChioSidecarClient(string? baseUrl = null, int timeoutSeconds = 5, string? evaluateToken = null)`; `EvaluateAsync` (line 56) and the method that posts to `/chio/verify` (line 126) set the header and throw `ChioSidecarException` before the request when it is null or empty. **`src/ChioMiddlewareExtensions.cs`**: add `public string? SidecarEvaluateToken { get; set; }` to `ChioMiddlewareOptions` (line 22) and pass it where `ChioProtectMiddleware` (line 51) builds the client.
- **JVM, `sdks/jvm/chio-sdk-jvm/src/main/kotlin/world/chio/sdk/ChioClient.kt`**: the constructor (line 29) gains a third parameter `private val sidecarEvaluateToken: String? = null`. The methods documented at lines 104 (`/v1/evaluate/advisory`), 150 (`/chio/evaluate`), 222 (`/v1/receipts/verify`) and 247 (`/chio/verify`) set the header and throw the client's existing exception type before the request when it is null or blank. **`sdks/jvm/chio-spring-boot/src/main/kotlin/world/chio/ChioFilter.kt`**: add `val sidecarEvaluateToken: String? = null` to `ChioFilterConfig` (line 58) and pass it at line 69. `ChioAutoConfiguration.kt` in the same folder binds it from configuration the way it binds `sidecarUrl`.
- **C++, `sdks/cpp/chio-cpp/include/chio/http_substrate.hpp`**: the `Evaluator` (line 48) constructor becomes `Evaluator(std::string sidecar_url, HttpTransportPtr transport, std::uint32_t timeout_ms = 5000, std::string sidecar_evaluate_token = "")`; **`src/http_substrate.cpp`**: `evaluate` (line 108) and `verify_receipt` (line 131) set the header and return an error `Result` before the transport call when it is empty. **`sdks/cpp/chio-drogon/include/chio/drogon.hpp`**: add `std::string sidecar_evaluate_token;` to `Options` (line 20); **`sdks/cpp/chio-drogon/src/drogon.cpp`** passes it to `Evaluator`.

### Conformance drivers and tests that call evaluate-class routes

Each configures an evaluate credential on the sidecar it starts and sends it:

- `crates/tooling/chio-conformance/verdict_matrix/drivers/dotnet/Program.cs`
- `crates/tooling/chio-conformance/verdict_matrix/drivers/jvm/src/main/kotlin/Driver.kt`
- `crates/tooling/chio-conformance/verdict_matrix/drivers/jvm/src/test/kotlin/DriverTest.kt`
- `crates/tooling/chio-conformance/verdict_matrix/drivers/k8s/main.go`
- `crates/tooling/chio-conformance/verdict_matrix/drivers/k8s/driver_test.go`
- `crates/tooling/chio-conformance/verdict_matrix/drivers/lambda/src/lib.rs`
- `crates/tooling/chio-conformance/verdict_matrix/tests/deployment_shape_smoke.rs`
- `sdks/typescript/packages/conformance/test/e2e/express-e2e.test.ts`
- `sdks/typescript/packages/conformance/test/e2e/fastify-e2e.test.ts`

### Docs and spec

One short paragraph each, where the routes are described: `spec/HTTP-SUBSTRATE.md`, `docs/sdk/PLATFORM.md`, `docs/sdk/GO.md`, `docs/sdk/PYTHON.md`, `docs/sdk/TYPESCRIPT.md`, `sdks/typescript/packages/ai-sdk/README.md`, `sdks/typescript/packages/chio-ai-sdk-middleware/README.md`, and the `ARCHITECTURE.md` of `examples/hello-chi`, `hello-django`, `hello-elysia`, `hello-express`, `hello-fastapi`, `hello-fastify`, `hello-spring-boot`, plus `examples/hello-fastapi/README.md`. Example apps that start a sidecar configure both credentials and give the middleware the evaluate credential only.

## 4. Plan corrections that apply

- Ruling of 2026-12-11: two credentials; every endpoint accepts exactly one class; an endpoint whose credential is not configured refuses; the two values must be distinct and the sidecar refuses to start if they are equal; SDK clients gain an evaluate-credential option and fail before any request when it is unset; neither credential is logged.
- Master plan section 5.2, "Capability over HTTP": a handle is valid only for the identity that presented it. In sidecar mode that identity arrives in the request body from the SDK middleware, so the sidecar must know the request comes from the middleware.
- House rules: fail closed; no backward compatibility (no opt-out flag, no "allow uncredentialed" mode, no route that accepts both classes).

## 5. Dependencies and overlaps

- No card must merge first.
- `a8a-2-capability-by-reference-sidecar.md` and `a8a-3-capability-by-reference-sdks.md` build on this card: the presentation route is evaluate class, and the SDK clients use the option added here. This card owns that option in every client file.
- `src/proxy/sidecar.rs`, `src/proxy/router.rs` and `src/proxy/state.rs` are also edited by a8a-2 (capability lines), and `src/proxy/router.rs` and `src/proxy/nonce_tests.rs` by `a8g-execution-nonce-by-reference.md`. Merge this card before a8a-2.
- The SDK client files are edited again by a8a-3 and by the wave 3 SDK cards.

## 6. Must not change

- Request and response bodies of every route, and every verdict or report an evaluate-class route returns for a credentialed request.
- `/chio/live` and `/chio/health`: no credential, so probes keep working.
- The checks inside the respond handlers (roster, signed approval token) and inside `submit_approval_handler` (`requested_by` equals the capability subject, revocation).
- `require_sidecar_control_request`, `require_sidecar_control_middleware`, `sidecar_control_bearer_token_matches`, and the class of every route marked "control" in both columns of the route map.
- The configuration key `sidecar_control_token`, the environment variables `CHIO_SIDECAR_CONTROL_TOKEN` and `CHIO_API_PROTECT_CONTROL_TOKEN`.

## 7. Tests

Existing tests that call one of the six evaluate-class routes send `Authorization: Bearer {TEST_EVALUATE_TOKEN}`. Add `pub(super) const TEST_EVALUATE_TOKEN: &str` beside `TEST_CONTROL_TOKEN` in `crates/products/chio-api-protect/src/proxy/tests/control_auth.rs` (line 7), with a different value, and configure it in the shared test state (`src/proxy/tests.rs:247`) and the other state builders (`src/proxy/nonce_tests.rs`, `src/proxy/mediated/tests.rs`, `src/proxy/tests/producer_numbers.rs`, `src/proxy/tests/receipt_evidence.rs`). Tests of `/approvals/submit` change from the control token to the evaluate token.

New file `crates/products/chio-api-protect/src/proxy/tests/credential_classes.rs`, declared in `src/proxy/tests.rs` the way `control_auth` is. For each evaluate-class route (`chio_evaluate`, `chio_verify`, `evaluate_advisory`, `evaluate_mediated`, `receipts_verify`, `approvals_submit`), four tests, named `<route>_accepts_evaluate_credential`, `<route>_refuses_control_token`, `<route>_refuses_no_credential`, `<route>_refuses_when_evaluate_token_is_not_configured`.

For each control-class route named in the ruling (`capabilities_mint`, `capabilities_release`, `reconcile`, `approvals_pending`, `approvals_get`, `approvals_respond`), four tests, named `<route>_accepts_control_token`, `<route>_refuses_evaluate_credential`, `<route>_refuses_no_credential`, `<route>_refuses_when_control_token_is_not_configured`. "Accepts" means the request passes the credential gate (the answer is not the gate's `403`); a later refusal by the handler for another reason is fine and the test asserts on the error code.

Also in that file:

- `evaluate_route_refuses_two_authorization_headers`
- `evaluate_route_refuses_before_reading_the_body`
- `evaluate_credential_is_not_copied_into_evaluated_headers`
- `health_and_live_need_no_credential`
- `proxy_route_rejects_request_carrying_the_evaluate_credential`
- `proxy_route_rejects_request_carrying_the_control_token`

In `src/proxy/control.rs` (`#[cfg(test)] mod tests`):

- `credentials_with_equal_values_are_refused`
- `credentials_equal_after_trimming_are_refused`
- `malformed_evaluate_token_is_refused`
- `only_one_credential_configured_is_valid`
- `invalid_credentials_error_text_contains_no_token`

In `src/proxy/state/tests/proxy_builder.rs`: `startup_refuses_equal_control_and_evaluate_tokens`.

Per SDK client test file (`sdks/typescript/packages/node-http/test/sidecar-client.test.ts`, `sdks/typescript/packages/ai-sdk/test/chio-tool.test.ts`, `sdks/go/chio-go-http/sidecar_test.go`, `sdks/python/chio-sdk-python/tests/test_client.py`, `sdks/jvm/chio-sdk-jvm/src/test/kotlin/world/chio/sdk/ChioClientHttpTest.kt`, `sdks/cpp/chio-cpp/tests/sdk_tests.cpp`, and a new `sdks/dotnet/ChioMiddleware/tests/ChioSidecarClientTests.cs`):

- `evaluate_sends_evaluate_credential`
- `verify_sends_evaluate_credential`
- `evaluate_fails_without_evaluate_token_before_any_request`
- `verify_fails_without_evaluate_token_before_any_request`
- `health_sends_no_credential`

Python adds `submit_for_approval_sends_evaluate_credential_not_control_token` and `mint_sends_control_token_not_evaluate_credential`.

No test is deleted.

## 8. Acceptance evidence

```
cargo check -p chio-api-protect --all-targets
cargo test -p chio-api-protect
cargo clippy -p chio-api-protect --all-targets -- -D warnings
cargo check -p chio-cli --all-targets
cargo test -p chio-conformance
```
Exit 0; tests print `test result: ok` with 0 failed.

```
git grep -n 'validate_sidecar_control_token\|check_proxy_control_credential' -- crates/products/chio-api-protect
```
Prints nothing.

```
git grep -c 'require_sidecar_evaluate_middleware' -- crates/products/chio-api-protect/src/proxy/router.rs
git grep -c 'CHIO_SIDECAR_EVALUATE_TOKEN' -- crates/products/chio-cli/src/cli/runtime.rs
```
Print `1` and `2`.

```
git grep -niE 'evaluate.?token' -- sdks/typescript/packages/node-http/src/sidecar-client.ts sdks/typescript/packages/ai-sdk/src/client.ts sdks/go/chio-go-http/sidecar.go sdks/python/chio-sdk-python/src/chio_sdk/client.py sdks/python/chio-django/src/chio_django/middleware.py sdks/dotnet/ChioMiddleware/src/ChioSidecarClient.cs sdks/jvm/chio-sdk-jvm/src/main/kotlin/world/chio/sdk/ChioClient.kt sdks/cpp/chio-cpp/src/http_substrate.cpp
```
Prints at least one line for each of the eight files.

```
git grep -niE 'control.?token' -- sdks/typescript/packages sdks/go/chio-go-http sdks/dotnet/ChioMiddleware/src sdks/cpp
```
Prints nothing: no agent-side or middleware SDK outside Python and the JVM client names the control token (see section 9 for those two).

SDK test commands:

```
(cd sdks/typescript/packages/node-http && npm test)
(cd sdks/typescript/packages/ai-sdk && npm test)
(cd sdks/go/chio-go-http && go test ./...)
(cd sdks/python/chio-sdk-python && uv run pytest)
(cd sdks/jvm && ./gradlew :chio-sdk-jvm:test :chio-spring-boot:test)
(cd sdks/dotnet/ChioMiddleware && dotnet test)
```
Each exits 0.

## 9. Unverified

- **`POST /approvals/submit` moves from the control token to the evaluate credential.** That is the ruling. It is a loosening for that one route: the handler checks that `requested_by` equals the capability's subject key by value, with no proof that the caller holds the key.
- **Who holds the evaluate credential.** The middleware packages run in the protected application. `sdks/typescript/packages/ai-sdk` and `chio-ai-sdk-middleware` run inside the agent application; by the ruling they may hold the evaluate credential. With it an agent can call every evaluate-class route directly, including `/chio/evaluate` with a `caller` it writes itself. The verified source from `a8i-verified-caller-identity` is what closes that, not this card.
- Whether the JVM `ChioClient` or any SDK other than Python calls a control-class route and so needs a control-token option was not checked beyond a search for the words "control token" in the client files (hits in `sdks/python/chio-sdk-python` only). The last `git grep` in section 8 will show it; if a non-Python client calls a control-class route, stop and ask the plan steward.
- `npm test` is `vitest run` in the node-http, ai-sdk, express, fastify and elysia `package.json` files; `sdks/jvm` has `gradlew` and `settings.gradle.kts`; the .NET test project is `sdks/dotnet/ChioMiddleware/tests/ChioMiddleware.Tests.csproj`. The `uv run pytest` and Gradle task names were not checked, and the C++ test command was not found.
- Constructors, config types and the lines that name the routes were read in each SDK file. Method bodies, each client's error type, `ChioAutoConfiguration.kt`, `sdks/cpp/chio-drogon/src/drogon.cpp` and the test helpers were not read.
- `verify_against` on the approval token (`crates/kernel/chio-kernel/src/approval.rs`, called from `resume_with_decision`, line 668) was not read.
- `sidecar_verify_receipt_handler` was read to line 1010 of `sidecar.rs`; no state change was seen in that part.
- The deploy manifests were read only at the lines that name the control token. Other manifests under `deploy/` and the example apps may start a sidecar without an evaluate credential; after this card such a sidecar refuses every evaluate-class route.
- `/chio/health` is described as dependency-aware (`router.rs` comment near line 63); what it discloses to an uncredentialed caller was not read.
- Whether `chio-cli` has other places that build a `ProtectConfig` besides `runtime.rs:530` and `640`.

## Card gaps found by the worker (2026-12-12), accepted by the plan steward

1. `chio-ai-sdk-middleware` (`runtime.ts`) calls `/chio/evaluate` and `/chio/verify` with its own fetch, so it has its own `sidecarEvaluateToken` option. A missing token throws on evaluate and denies on the verify fallback. It has no health method, so no health test there.
2. Python packages that call evaluate-class routes and were not listed: `chio-fastapi` (uses the `ChioClient` default), `chio-hermes` (reads `CHIO_SIDECAR_EVALUATE_TOKEN` in its agent runtime), `chio-langchain` and `chio-temporal` (new `sidecar_evaluate_token` option), and the `chio-streaming` flink example. `airflow`, `crewai`, `dagster`, `iac`, `llamaindex`, `prefect` and `ray` build `ChioClient(sidecar_url)` with no token and now fail closed unless a client is injected. Steward condition: each of those seven must have a documented and tested way to supply the credential; client injection counts only if its README shows it and one test per package covers it.
3. The verdict-matrix drivers (dotnet, jvm, k8s, lambda, typescript) reach an operator-supplied sidecar and read `CHIO_SIDECAR_EVALUATE_TOKEN` from their own environment; `manifest.toml` gains `requires_sidecar_evaluate_env`.
4. Spring binds the evaluate token only through the `chio.sidecar-evaluate-token` property, with no environment fallback in the library.
5. `deploy/azure/container-app.bicep` wires no credential, so its evaluate routes refuse every request after this card. Not changed here; a follow-up card wires both credentials in the deploy templates.
6. Line numbers in several SDK files were off by a few; the method and route mapping held.

## Added by lead ruling (2026-12-12)

`examples/internet-of-agents-incident-network/scenario/lib.sh` starts both sidecars and the coordinator with no credential. It is fixed in this card, not in a8h-2: otherwise six scenario scripts deny every governed call on main between the two merges. Evidence: one scenario script run end to end on the lane with a governed call allowed.

`Authorization` and a platform identity token (plan steward, 2026-12-12). State in the card's docs page and test it: on a route that requires a Chio credential, an `Authorization` bearer that is not the configured credential is refused with the gate's `403`, whatever it is, including a platform identity token. On a proxied application route the sidecar does not consume `Authorization`; it inspects request headers there only to reject a request that carries a sidecar credential (`check_proxy_reserved_credentials`). On Cloud Run with IAM invocation required, the platform token travels in `X-Serverless-Authorization` and the Chio credential keeps `Authorization` (deploy text in card a8h-2).
