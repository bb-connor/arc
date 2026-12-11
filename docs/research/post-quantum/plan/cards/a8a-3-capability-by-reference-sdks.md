# A8a-3: capability by reference, SDK middleware, clients, examples

Card 3 of 4 for master plan item A8 "capability-by-reference transport". Order: `a8a-capability-by-reference.md`, `a8a-2-capability-by-reference-sidecar.md`, then this card.

## 1. Goal

Every SDK middleware reads a capability handle from `X-Chio-Capability` only, forwards it to the sidecar unchanged, and serves `POST /v1/capabilities/present` on the protected application by relaying to the sidecar's `POST /chio/capabilities/present`. Every sidecar client exposes a presentation call. No SDK, example or doc reads or documents the `chio_capability` query parameter.

## 2. Branch

`pq/a8a-3`, from `main` after `pq/a8a-2` has merged.

## 3. Files and crates

All paths and line numbers checked on arc `origin/main` at `2949907fc5` with `git grep` inside `sdks`, `examples`, `docs/sdk` and `crates/tooling/chio-conformance/verdict_matrix`.

### The uniform change

Each middleware package gets the same four edits. Names follow each language's conventions; behaviour is identical.

1. **Header only.** The capability value is the `X-Chio-Capability` request header. Delete the `chio_capability` query lookup, any duplicate-query-parameter check that exists only for it, and any code that strips `chio_capability` from the query forwarded in `ChioHttpRequest.query`. The parameter becomes an ordinary query parameter.
2. **Opaque handle.** The middleware does not parse, validate or log the value. It passes it to the sidecar in the `X-Chio-Capability` header of the `/chio/evaluate` call, as it passes the token today. Variables and option names called `capabilityToken` on this path are renamed `capabilityHandle`. No alias for the old name is kept.
3. **Presentation relay.** A request with method `POST` and path exactly `/v1/capabilities/present` is handled by the middleware and never reaches the application. The middleware reads at most 65,536 bytes of body (larger is `413` with `{"error":"capability_presentation_too_large"}`), extracts the caller identity with the same function it uses for evaluation, and calls the sidecar client's presentation method. It relays the sidecar's status code and JSON body unchanged and adds `cache-control: no-store`. If the sidecar cannot be reached the response is `503` with `{"error":"capability_presentation_unavailable"}`. Fail-open settings do not apply to this path. Any other method on the path is `405`.
4. **Client method.** The sidecar client gains one method. It posts `{"caller": <CallerIdentity JSON>, "capability": "<token JSON string>"}` to `/chio/capabilities/present` with `Authorization: Bearer <sidecar control token>` and the timeout the client uses for `/chio/evaluate`, and returns `{handle, capability_id, expires_at}`. The sidecar refuses this call without the control credential (card 2). The client's control-token option is added by `a8h-sidecar-evaluate-auth.md`, which must merge first; this card reuses it and adds none. With no token configured the method fails before any network call. The middleware relays only for a caller it has verified: it sends `caller.verified = true` only when its own identity step verified the credential, and answers `401` itself otherwise. The denial suggestion string becomes `"present the capability at POST /v1/capabilities/present and send the returned handle in the X-Chio-Capability header"`.

### TypeScript (`sdks/typescript/packages`)

- `node-http/src/interceptor.ts`: delete the `chio_capability` handling at lines 98-116 and 405-407 (query scan, duplicate check, `RequestInputError`); header-only extraction; add the presentation relay; replace the suggestion strings at lines 357 and 462.
- `node-http/src/sidecar-client.ts`: line 79 sends the handle. Add `presentCapability(caller: CallerIdentity, tokenJson: string): Promise<PresentedCapabilityHandle>` and export `interface PresentedCapabilityHandle { handle: string; capability_id: string; expires_at: number }`.
- `node-http/test/interceptor.test.ts`: tests below.
- `fastify/src/plugin.ts`: line 172 becomes `rawHeaders["x-chio-capability"] ?? undefined`; suggestion at line 213; presentation relay registered as a route hook.
- `elysia/src/plugin.ts`: line 135 likewise; suggestion at line 168; presentation relay.
- `ai-sdk/src/client.ts` line 210 and `ai-sdk/src/chio-tool.ts` line 47: the option `capabilityToken` is renamed `capabilityHandle`; the doc comment says it is the handle returned by presentation. Add `presentCapability(tokenJson: string): Promise<PresentedCapabilityHandle>` to the client in `client.ts`, posting the token JSON as the body of `POST /v1/capabilities/present` on the protected origin with the client's own credential.
- `ai-sdk/test/chio-tool.test.ts`: update for the rename.

### Python (`sdks/python`)

- `chio-sdk-python/src/chio_sdk/client.py`: line 822 sends the handle. Add `async def present_capability(self, caller: CallerIdentity, token_json: str) -> PresentedCapabilityHandle` and a frozen dataclass or model `PresentedCapabilityHandle(handle: str, capability_id: str, expires_at: int)` beside the client's other response models.
- `chio-asgi/src/chio_asgi/middleware.py`: lines 309-313 become header-only (delete the `query.get("chio_capability")` return at line 313); presentation relay in the ASGI `__call__` path before evaluation.
- `chio-asgi/tests/test_middleware.py`: tests below; delete the query-transport tests at lines 570-591.
- `chio-django/src/chio_django/middleware.py`: delete line 155; line 189 sends the handle; presentation relay.
- `chio-fastapi/src/chio_fastapi/decorators.py`: delete line 89; docstring at lines 54-55.
- `chio-fastapi/README.md` line 34 and `chio-fastapi/tests/test_decorators.py` lines 190 and 211.
- `chio-langchain/tests/test_e2e.py` lines 170 and 244: the literal header values become well-formed handles (`"caph1." + "0" * 64`).

### Go (`sdks/go/chio-go-http`)

- `helpers.go`: delete the query fallback at line 90; the function returns `r.Header.Get("X-Chio-Capability")`.
- `chio.go`: suggestion at line 110; presentation relay in the middleware handler.
- `sidecar.go`: line 70 sends the handle. Add `func (c *SidecarClient) PresentCapability(ctx context.Context, caller CallerIdentity, tokenJSON string) (*PresentedCapabilityHandle, error)` and `type PresentedCapabilityHandle struct { Handle string \`json:"handle"\`; CapabilityID string \`json:"capability_id"\`; ExpiresAt uint64 \`json:"expires_at"\` }`. Use the receiver type the file already defines for the evaluate call.
- `chio_test.go`: tests below; delete the query-transport test at line 547.
- `types.go` is generated and is not edited.

### JVM (`sdks/jvm`)

- `chio-spring-boot/src/main/kotlin/world/chio/ChioFilter.kt`: line 46 becomes `request.getHeader("X-Chio-Capability")`; suggestion at line 166; presentation relay in `doFilterInternal` before evaluation.
- `chio-spring-boot/src/test/kotlin/world/chio/ChioFilterCapabilityTransportTest.kt`: tests below; delete the query case at line 88.
- `chio-sdk-jvm/src/main/kotlin/world/chio/sdk/ChioClient.kt`: line 160 sends the handle. Add `fun presentCapability(caller: CallerIdentity, tokenJson: String): PresentedCapabilityHandle` and `data class PresentedCapabilityHandle(val handle: String, val capabilityId: String, val expiresAt: Long)` with the JSON names `handle`, `capability_id`, `expires_at`.
- `chio-sdk-jvm/src/test/kotlin/world/chio/sdk/ChioClientHttpTest.kt`: tests below.

### .NET (`sdks/dotnet/ChioMiddleware`)

- `src/ChioMiddlewareExtensions.cs`: delete the query fallback at line 249; suggestion at line 198; presentation relay.
- `src/ChioSidecarClient.cs`: line 67 sends the handle. Add `Task<PresentedCapabilityHandle> PresentCapabilityAsync(CallerIdentity caller, string tokenJson, CancellationToken cancellationToken = default)` and `public sealed record PresentedCapabilityHandle(string Handle, string CapabilityId, ulong ExpiresAt)` with JSON names `handle`, `capability_id`, `expires_at`.
- `tests/ChioMiddlewareCapabilityTests.cs`: tests below; delete the query case at line 108.

### C++ (`sdks/cpp`)

- `chio-drogon/src/drogon.cpp`: delete `kCapabilityQuery` (line 24) and every use; presentation relay in the filter.
- `chio-drogon/README.md` lines 49-50.
- `chio-cpp/src/http_substrate.cpp`: line 104 sends the handle; add `PresentedCapabilityHandle present_capability(const CallerIdentity& caller, const std::string& token_json)` on the class that owns the evaluate call, with the struct declared in the matching public header.
- `chio-cpp/tests/sdk_tests.cpp`: tests below.

### Conformance drivers (`crates/tooling/chio-conformance/verdict_matrix/drivers`)

Each driver sends `capabilityTokenFor(...)` in `x-chio-capability`. Each one now presents the token first through its SDK's client method and sends the returned handle:

- `dotnet/Program.cs` line 327
- `jvm/src/main/kotlin/Driver.kt` line 249
- `k8s/main.go` line 348
- `lambda/src/lib.rs` line 278 (this driver posts to the sidecar's `/chio/evaluate`, line 49, not to the Lambda extension)

### Examples

Each smoke script that sends token JSON in the header or the query first posts the token to `/v1/capabilities/present` with `curl --data-binary`, reads `handle` from the JSON reply, and sends it in the header. The query form is removed:

- `examples/hello-chi/smoke.sh`
- `examples/hello-django/smoke.sh`
- `examples/hello-dotnet/smoke.sh`
- `examples/hello-drogon/smoke.sh`
- `examples/hello-elysia/smoke.sh`
- `examples/hello-elysia/ARCHITECTURE.md`
- `examples/hello-express/smoke.sh`
- `examples/hello-fastapi/smoke.sh`
- `examples/hello-fastify/smoke.sh` (line 119 is the query form)
- `examples/hello-openapi-sidecar/smoke.sh`
- `examples/hello-spring-boot/smoke.sh`
- `examples/agent-commerce-network/commerce_network/agents.py`
- `examples/internet-of-agents-incident-network/orchestrate.py`
- `examples/internet-of-agents-web3-network/internet_web3/clients.py`

### Docs

- `docs/sdk/PYTHON.md` line 439.
- `docs/sdk/PLATFORM.md` is edited by card 2 and is not touched here.

## 4. Plan corrections that apply

- Section 5.2, "Capability over HTTP": tokens no longer fit in a header; the header carries a bound random handle; a content hash never authorises.
- Section 12, row `ws5-sdks-spec-vectors.md`: "`X-Chio-Capability` carries a bound random handle, not a content hash", and "SDK work starts after the generator in wave 3". That second clause is about the signing SDK work. This card changes transport only, signs nothing, and stays in Phase A.
- House rule: no backward compatibility. No SDK keeps the query parameter, the old option name, or a "token or handle" branch.

## 5. Dependencies and overlaps

- `a8h-sidecar-evaluate-auth.md` and `a8a-2-capability-by-reference-sidecar.md` must merge first: a8h adds the control-token option to every sidecar client, a8a-2 adds `/chio/capabilities/present`.
- `a8i-verified-caller-identity` (WS4) must merge first: a handle binds only to a verified caller identity.
- Every SDK file here is edited again by the wave 3 SDK cards (signing, key types, encodings). Those cards own signing and types; this card owns the capability transport lines only. Merge this card first.
- `sdks/go/chio-go-http/types.go`, `sdks/typescript/packages/conformance/src/_generated/index.ts` and `sdks/python/chio-sdk-python/src/chio_sdk/_generated/**` are generated and belong to A3 and the codegen lane. Not edited.
- `examples/istio-ext-authz/**` and `docs/protocols/ENVOY-EXT-AUTHZ-INTEGRATION.md` use the Envoy header `x-chio-capability-token` and are not edited.

## 6. Must not change

- Caller identity extraction in every middleware.
- The `/chio/evaluate` request body (`ChioHttpRequest`) and response handling, receipt verification, fail-open semantics for evaluation.
- Package versions, lock files, public names other than the `capabilityToken` to `capabilityHandle` rename on the HTTP transport path.
- Minting, validating and attenuating capabilities through `/v1/capabilities/*`: those calls still carry token JSON in request bodies.
- Generated files, vectors, manifests, baselines.

## 7. Tests

Add, per package, with these names in the language's test naming style (shown in snake case):

- `capability_handle_is_read_from_header_only`
- `chio_capability_query_parameter_is_not_a_capability`
- `handle_is_forwarded_to_sidecar_unchanged`
- `present_route_relays_token_and_caller_to_sidecar`
- `present_route_never_reaches_application`
- `present_route_rejects_oversized_body`
- `present_route_returns_503_when_sidecar_is_down_even_when_fail_open`
- `client_present_capability_posts_envelope_and_parses_handle` (sidecar client packages)
- `client_present_capability_sends_control_credential`
- `client_present_capability_fails_without_control_token_before_any_request`
- `present_route_answers_401_for_unverified_caller_without_calling_sidecar`

Files:

- `sdks/typescript/packages/node-http/test/interceptor.test.ts`
- `sdks/typescript/packages/ai-sdk/test/chio-tool.test.ts` (rename only, plus `client_present_capability_posts_token_body`)
- `sdks/python/chio-asgi/tests/test_middleware.py`
- `sdks/python/chio-fastapi/tests/test_decorators.py`
- `sdks/go/chio-go-http/chio_test.go`
- `sdks/jvm/chio-spring-boot/src/test/kotlin/world/chio/ChioFilterCapabilityTransportTest.kt`
- `sdks/jvm/chio-sdk-jvm/src/test/kotlin/world/chio/sdk/ChioClientHttpTest.kt`
- `sdks/dotnet/ChioMiddleware/tests/ChioMiddlewareCapabilityTests.cs`
- `sdks/cpp/chio-cpp/tests/sdk_tests.cpp`

Delete. None is a guarded `regression_*.rs` file; the issue is cited for the record:

- `sdks/python/chio-asgi/tests/test_middleware.py` the three query-transport cases at lines 570, 574 and 591 #2054
- `sdks/python/chio-fastapi/tests/test_decorators.py` the two query-transport cases at lines 190 and 211 #2054
- `sdks/go/chio-go-http/chio_test.go` the query-transport case at line 547 #2054
- `sdks/jvm/chio-spring-boot/src/test/kotlin/world/chio/ChioFilterCapabilityTransportTest.kt` the query-transport case at line 88 #2054
- `sdks/dotnet/ChioMiddleware/tests/ChioMiddlewareCapabilityTests.cs` the query-transport case at line 108 #2054
- `sdks/typescript/packages/node-http/test/interceptor.test.ts` every case that asserts duplicate `chio_capability` handling #2054

## 8. Acceptance evidence

```
git grep -n 'chio_capability' -- sdks/typescript/packages/node-http/src sdks/typescript/packages/fastify/src sdks/typescript/packages/elysia/src sdks/typescript/packages/ai-sdk/src
git grep -n 'chio_capability' -- sdks/python/chio-asgi/src sdks/python/chio-django/src sdks/python/chio-fastapi sdks/python/chio-sdk-python/src
git grep -n 'chio_capability' -- sdks/go/chio-go-http/chio.go sdks/go/chio-go-http/helpers.go sdks/go/chio-go-http/sidecar.go
git grep -n 'chio_capability' -- sdks/jvm/chio-spring-boot/src/main sdks/jvm/chio-sdk-jvm/src/main sdks/dotnet/ChioMiddleware/src sdks/cpp
git grep -n 'chio_capability=' -- examples
git grep -n 'chio_capability query parameter' -- sdks docs/sdk/PYTHON.md
```
Each prints nothing.

```
git grep -c 'capabilities/present' -- sdks/typescript/packages/node-http/src/sidecar-client.ts sdks/python/chio-sdk-python/src/chio_sdk/client.py sdks/go/chio-go-http/sidecar.go sdks/jvm/chio-sdk-jvm/src/main/kotlin/world/chio/sdk/ChioClient.kt sdks/dotnet/ChioMiddleware/src/ChioSidecarClient.cs sdks/cpp/chio-cpp/src/http_substrate.cpp
```
Prints a count of at least 1 for each of the six files.

Per-language test commands. The build lane uses each package's existing test entry point; the commands below are the conventional ones and are listed as unverified in section 9:

```
(cd sdks/typescript/packages/node-http && npm test)
(cd sdks/typescript/packages/fastify && npm test)
(cd sdks/typescript/packages/elysia && npm test)
(cd sdks/typescript/packages/ai-sdk && npm test)
(cd sdks/python/chio-asgi && uv run pytest)
(cd sdks/python/chio-django && uv run pytest)
(cd sdks/python/chio-fastapi && uv run pytest)
(cd sdks/python/chio-sdk-python && uv run pytest)
(cd sdks/go/chio-go-http && go test ./...)
(cd sdks/jvm && ./gradlew :chio-spring-boot:test :chio-sdk-jvm:test)
(cd sdks/dotnet/ChioMiddleware && dotnet test)
```
Each exits 0.

```
cargo test -p chio-conformance
```
Exits 0 where the verdict matrix drivers are exercised by the lane that already runs them.

## 9. Unverified

- `sdks/lambda/chio-lambda-extension` is handled by `a8a-4-capability-lambda-extension.md`. It shares no file with this card.
- Only the lines returned by `git grep` for the header name and the query name were read in each SDK file. The surrounding functions, the exact class that owns each sidecar call, the names of existing response models, and where each framework lets a middleware answer a request itself were not read. The method signatures in section 3 state the required shape; the worker fits them to the receiver type each file already has.
- The test commands in section 8 (package scripts, `uv`, Gradle task names, `dotnet test` project layout) were not checked against each package's manifest. The C++ SDK's test command was not found and is left to the build lane.
- Whether `sdks/typescript/packages/express`, `chio-next`, `deno`, `edge` and `workers` reach the capability only through `node-http` (no direct hit for the header or query name in those packages) was inferred from the absence of hits, not read.
- Whether `examples/hello-chi/smoke.sh`, `hello-django`, `hello-dotnet`, `hello-drogon`, `hello-elysia`, `hello-express`, `hello-fastapi`, `hello-openapi-sidecar` and `hello-spring-boot` use the header form, the query form, or both: only `hello-fastify/smoke.sh:119` was read.
- `sdks/python/chio-django` has no test file that names the header or the query parameter; the card adds none there beyond the shared list if a test module exists.
- The k8s controller client (`internal/chio/client.go`) named in the WS5 workstream file was not found under `sdks` by this search and is not in this card.
