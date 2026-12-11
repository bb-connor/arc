# A8h: sidecar evaluate and verify routes require the control credential

## 1. Goal

`POST /chio/evaluate` and `POST /chio/verify` on the `chio-api-protect` sidecar answer only a request that presents the sidecar control credential, and refuse every request when no credential is configured. Every SDK sidecar client can be given that credential and sends it on both calls. This is a Phase A fix on main; it does not depend on ML-DSA.

## 2. Branch

`pq/a8h`, from `main`.

## 3. Files and crates

All paths and line numbers checked on arc `origin/main` at `2949907fc5`.

Current behaviour, stated once: the two routes are registered on the outer router (`src/proxy/router.rs:61-62`) outside the `require_sidecar_control_middleware` layers, and their handlers do not call `require_sidecar_control_request`. Other control routes (`sidecar_mint_handler` at `src/proxy/sidecar.rs:210`, release, receipt submit, validate, attenuate) call it as their first statement.

### `chio-api-protect` (`crates/products/chio-api-protect`)

**`src/proxy/sidecar.rs`.**

- `sidecar_evaluate_handler` (line 3) and `sidecar_verify_handler` (line 73): add, as the first statement, the check the mint handler uses:

  ```rust
  if let Err(response) =
      require_sidecar_control_request(&request, state.sidecar_control_token.as_deref())
  {
      return response;
  }
  ```

  It runs before the body is read. `require_sidecar_control_request` (`src/proxy/control.rs:131`) already fails closed when the token is `None`, compares in constant time, rejects more than one `Authorization` header, and logs no credential. No change to `control.rs`.

- The credential is `Authorization: Bearer <sidecar control token>` on the sidecar call. It is not part of `ChioHttpRequest`, and it is never copied into the `headers` map of the request being evaluated.

**`src/proxy/tests.rs`, `src/proxy/nonce_tests.rs`, `src/proxy/tests/producer_numbers.rs`, `src/proxy/tests/receipt_evidence.rs`.** Every existing test that posts to `/chio/evaluate` or `/chio/verify` adds `Authorization: Bearer {TEST_CONTROL_TOKEN}` (the shared test state already configures it, `tests.rs:247`). New tests in section 7.

**`README.md`, `ARCHITECTURE.md`.** Where they describe the two routes, state that they need the control credential and that the sidecar refuses both when `sidecar_control_token` is not configured.

### SDK sidecar clients

Each client gains one option with no default. When set, the client sends `Authorization: Bearer <token>` on `/chio/evaluate` and `/chio/verify`. When not set, both methods fail before any network call with an error that names the option. `/chio/health` stays uncredentialed.

Client changes, with the shape each file has on `origin/main`:

- **TypeScript, `sdks/typescript/packages/node-http/src/types.ts`**: add `sidecarControlToken?: string | undefined;` to `ChioConfig`, beside `sidecarUrl` (line 204) and `timeoutMs` (line 226). **`src/sidecar-client.ts`**: `ChioSidecarClient` (line 55) stores `config.sidecarControlToken` in its constructor (line 59); `evaluate` (line 68) and the verify method (the one that posts to `/chio/verify`, line 160) add the header, and throw `new SidecarError("sidecar_control_token_missing", ...)` before `fetch` when the token is unset or empty. The express, fastify and elysia configs extend `ChioConfig` (`express/src/middleware.ts:29`, `fastify/src/plugin.ts:50`, `elysia/src/plugin.ts:34`), so they get the option with no edit.
- **TypeScript, `sdks/typescript/packages/ai-sdk/src/client.ts`**: the client that posts to `/chio/evaluate` (line 198) and `/chio/verify` (line 302) takes `sidecarControlToken` in its options and behaves the same way. `sdks/typescript/packages/chio-ai-sdk-middleware/src/runtime.ts` and `src/middleware.ts` pass the option through where they call the two routes.
- **Go, `sdks/go/chio-go-http/sidecar.go`**: `NewSidecarClient(baseURL string, timeoutSeconds int)` (line 23) becomes `NewSidecarClient(baseURL string, timeoutSeconds int, controlToken string) *SidecarClient`; `SidecarClient` (line 17) stores it; `Evaluate` (line 51) and `VerifyReceipt` (line 134) set the header and return a `*SidecarError` before any request when it is empty. **`config.go`**: add `SidecarControlToken string` to `Config` and `func WithSidecarControlToken(token string) Option` beside `WithSidecarURL` (line 67). **`chio.go`**: `Protect` (line 30) passes it to `NewSidecarClient`.
- **Python, `sdks/python/chio-sdk-python/src/chio_sdk/client.py`**: `ChioClient.__init__` already takes `control_token` (line 328). `evaluate_http_request` (line 783, posts at 824) and `verify_http_receipt` (line 477, posts at 480) send `Authorization: Bearer <control_token>` and raise the client's existing error type before the request when it is `None`. Rewrite the class docstring sentence at lines 316-318, which says the token is never sent on evaluation requests. **`sdks/python/chio-asgi/src/chio_asgi/config.py`**: add `sidecar_control_token: str | None = None` to `ChioASGIConfig` (line 9); **`chio-asgi/src/chio_asgi/middleware.py`** `_get_client` (line 78) passes `control_token=self._config.sidecar_control_token`. **`sdks/python/chio-django/src/chio_django/middleware.py`**: read `settings.CHIO_SIDECAR_CONTROL_TOKEN` in `__init__` (line 98) with default `None`, and send the header on the calls at lines 121 and 193; with no token the middleware answers as it does today when the sidecar cannot be reached.
- **.NET, `sdks/dotnet/ChioMiddleware/src/ChioSidecarClient.cs`**: the constructor (line 38) becomes `ChioSidecarClient(string? baseUrl = null, int timeoutSeconds = 5, string? controlToken = null)`; `EvaluateAsync` (line 56) and the method that posts to `/chio/verify` (line 126) set the header and throw `ChioSidecarException` before the request when it is null or empty. **`src/ChioMiddlewareExtensions.cs`**: add `public string? SidecarControlToken { get; set; }` to `ChioMiddlewareOptions` (line 22) and pass it where `ChioProtectMiddleware` (line 51) builds the client.
- **JVM, `sdks/jvm/chio-sdk-jvm/src/main/kotlin/world/chio/sdk/ChioClient.kt`**: the constructor (line 29) gains a third parameter `private val sidecarControlToken: String? = null`; the methods documented at lines 150 (`POST /chio/evaluate`) and 247 (`POST /chio/verify`) set the header and throw the client's existing exception type before the request when it is null or blank. **`sdks/jvm/chio-spring-boot/src/main/kotlin/world/chio/ChioFilter.kt`**: add `val sidecarControlToken: String? = null` to `ChioFilterConfig` (line 58) and pass it at line 69. `ChioAutoConfiguration.kt` in the same folder binds it from the property the file uses for `sidecarUrl`.
- **C++, `sdks/cpp/chio-cpp/include/chio/http_substrate.hpp`**: `Evaluator` (line 48) constructor becomes `Evaluator(std::string sidecar_url, HttpTransportPtr transport, std::uint32_t timeout_ms = 5000, std::string sidecar_control_token = "")`; **`src/http_substrate.cpp`**: `evaluate` (line 108) and `verify_receipt` (line 131) set the header and return an error `Result` before the transport call when it is empty. **`sdks/cpp/chio-drogon/include/chio/drogon.hpp`**: add `std::string sidecar_control_token;` to `Options` (line 20); **`sdks/cpp/chio-drogon/src/drogon.cpp`** passes it to `Evaluator`.

No client reads the token from an environment variable in this card. The Python docstring at `client.py:316-318` records that keeping the control token off evaluation calls was deliberate; this card reverses that by ruling of 2026-12-11 (see section 9).

### Conformance drivers and tests that call the two routes

Each sends the control token it configures on the sidecar it starts:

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

One sentence each, where the route is described: `spec/HTTP-SUBSTRATE.md`, `docs/sdk/PLATFORM.md`, `docs/sdk/GO.md`, `docs/sdk/PYTHON.md`, `docs/sdk/TYPESCRIPT.md`, `sdks/typescript/packages/ai-sdk/README.md`, `sdks/typescript/packages/chio-ai-sdk-middleware/README.md`, and the `ARCHITECTURE.md` of `examples/hello-chi`, `hello-django`, `hello-elysia`, `hello-express`, `hello-fastapi`, `hello-fastify`, `hello-spring-boot`, plus `examples/hello-fastapi/README.md`. Example apps that start a sidecar configure a control token and pass it to the middleware.

## 4. Plan corrections that apply

- Section 5.2, "Capability over HTTP": a handle is valid only for the identity that presented it. In sidecar mode that identity arrives in the request body from the SDK middleware, so the sidecar must know the request comes from the middleware. This card supplies that.
- House rule: fail closed. No token configured means both routes refuse, not that they open.
- House rule: no backward compatibility. There is no opt-out flag and no "allow uncredentialed" mode.

## 5. Dependencies and overlaps

- No card must merge first.
- `a8a-2-capability-by-reference-sidecar.md` builds on this card: its `/chio/capabilities/present` uses the same check. `a8a-3-capability-by-reference-sdks.md` uses the client option added here and no longer adds its own; this card owns that option in every client file.
- `crates/products/chio-api-protect/src/proxy/sidecar.rs` is also edited by a8a-2 (`sidecar_evaluate_handler`, capability lines only). This card owns the two control checks; merge this card first.
- The SDK client files are edited again by a8a-3 and by the wave 3 SDK cards.

## 6. Must not change

- Request and response bodies of both routes, and every verdict they return for a credentialed request.
- `/chio/live` and `/chio/health`: no credential, so probes keep working.
- The catch-all proxy route: it is caller-facing and keeps `check_proxy_control_credential`, which rejects a request that carries the control token.
- `require_sidecar_control_request`, `ControlCredential` and the configuration key `sidecar_control_token`.
- The routes listed in section 9 as not covered.

## 7. Tests

Add in `crates/products/chio-api-protect/src/proxy/tests.rs`, for each of the two routes (names shown for evaluate; repeat with `verify`):

- `sidecar_evaluate_refuses_request_without_control_credential`
- `sidecar_evaluate_refuses_wrong_control_credential`
- `sidecar_evaluate_refuses_two_authorization_headers`
- `sidecar_evaluate_refuses_every_request_when_no_control_token_is_configured`
- `sidecar_evaluate_accepts_correct_control_credential`
- `sidecar_evaluate_refuses_before_reading_the_body` (a body over the size cap with no credential gets the credential refusal, not a body error)
- `sidecar_evaluate_does_not_copy_control_credential_into_evaluated_headers`

Add `sidecar_health_and_live_need_no_control_credential`.

Per SDK client test file (`sdks/typescript/packages/node-http/test/sidecar-client.test.ts`, `sdks/typescript/packages/ai-sdk/test/chio-tool.test.ts`, `sdks/go/chio-go-http/sidecar_test.go`, `sdks/python/chio-sdk-python/tests/test_client.py`, `sdks/jvm/chio-sdk-jvm/src/test/kotlin/world/chio/sdk/ChioClientHttpTest.kt`, `sdks/cpp/chio-cpp/tests/sdk_tests.cpp`, and the .NET test project under `sdks/dotnet/ChioMiddleware/tests`):

- `evaluate_sends_control_credential`
- `verify_sends_control_credential`
- `evaluate_fails_without_control_token_before_any_request`
- `verify_fails_without_control_token_before_any_request`
- `health_sends_no_credential`

No test is deleted.

## 8. Acceptance evidence

```
cargo check -p chio-api-protect --all-targets
cargo test -p chio-api-protect
cargo clippy -p chio-api-protect --all-targets -- -D warnings
```
Exit 0; tests print `test result: ok` with 0 failed.

```
cargo test -p chio-conformance
```
Exits 0.

```
git grep -c 'require_sidecar_control_request' -- crates/products/chio-api-protect/src/proxy/sidecar.rs
```
Prints `7` (five on `origin/main`, plus the two added).

```
git grep -niE 'control.?token' -- sdks/typescript/packages/node-http/src/sidecar-client.ts sdks/typescript/packages/ai-sdk/src/client.ts sdks/go/chio-go-http/sidecar.go sdks/python/chio-django/src/chio_django/middleware.py sdks/dotnet/ChioMiddleware/src/ChioSidecarClient.cs sdks/jvm/chio-sdk-jvm/src/main/kotlin/world/chio/sdk/ChioClient.kt sdks/cpp/chio-cpp/src/http_substrate.cpp
```
Prints at least one line for each of the seven files.

SDK test commands are each package's existing entry point (see Unverified):

```
(cd sdks/typescript/packages/node-http && npm test)   # vitest run --no-file-parallelism
(cd sdks/typescript/packages/ai-sdk && npm test)
(cd sdks/go/chio-go-http && go test ./...)
(cd sdks/python/chio-sdk-python && uv run pytest)
(cd sdks/jvm && ./gradlew :chio-sdk-jvm:test :chio-spring-boot:test)
(cd sdks/dotnet/ChioMiddleware && dotnet test)
```
Each exits 0.

## 9. Unverified

- **Routes on the outer router with no control check that this card does not cover.** They need a ruling, because their callers may be the controlled agent, which must not hold the control token (the comment at `src/proxy/router.rs:39-42` says settling is done "never by the controlled agent that called `/v1/evaluate`" and that only the trusted tool server presents the token):
  - `POST /v1/evaluate/advisory` (`sidecar_evaluate_tool_call_handler`, `sidecar.rs:1059`). The plan steward's ruling put it in scope. It is left out here until confirmed: if the agent-side SDK calls it, requiring the control token gives the agent the credential that also gates mint, release and reconcile. If the ruling stands, the change is the same three lines and the same seven tests.
  - `POST /v1/evaluate` (`mediated::sidecar_evaluate_tool_call_mediated_handler`, `mediated.rs:259`). It requires a control token to be configured (`mediated.rs:335-339`) but does not require the caller to present it.
  - `POST /v1/receipts/verify` (`sidecar_verify_receipt_handler`, `sidecar.rs:930`).
  - The approval submit and read routes outside the layered group (`/approvals/submit`, `/approvals/pending`, `/approvals/{id}`, `/approvals/{id}/respond`) were not traced to their handlers.
- Who calls `/chio/evaluate` in each deployment. The middleware packages run in the protected application, which is the trusted side. `sdks/typescript/packages/ai-sdk` and `chio-ai-sdk-middleware` run inside the agent application; giving that process the control token is the deployer's decision and the docs must say so.
- Constructors, config types and the lines that name the two routes were read in each SDK file. Method bodies, each client's error type for a failure before the request, and the test helpers were not read.
- `ChioAutoConfiguration.kt` and `sdks/cpp/chio-drogon/src/drogon.cpp` were not read.
- `npm test` is `vitest run` in the node-http, ai-sdk, express, fastify and elysia `package.json` files; the .NET test project is `sdks/dotnet/ChioMiddleware/tests/ChioMiddleware.Tests.csproj`; `sdks/jvm` has `gradlew` and `settings.gradle.kts`. The `uv run pytest` and Gradle task names were not checked, and the C++ test command was not found.
- Whether any deployment manifest under `deploy/` or `examples/` starts a sidecar without `sidecar_control_token`. After this card such a sidecar refuses both routes.
- `/chio/health` is "dependency-aware" (`router.rs` comment at lines 63-65); what it discloses to an uncredentialed caller was not read.
