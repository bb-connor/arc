# A8a-3d: capability by reference, JVM, .NET and C++

One of four cards that replace the former single SDK card; `a8a-3-capability-by-reference-sdks.md` is the index. Must merge first: `a8h-sidecar-evaluate-auth.md`, `a8i-1-verified-caller-mtls.md` and `a8i-2-subject-proof.md`, `a8a-capability-by-reference.md`, `a8a-2-capability-by-reference-sidecar.md`. The four cards are independent of each other and land in one joint merge with `a8a-2`.

## 1. Goal

In the files of this card, every SDK middleware reads a capability handle from `X-Chio-Capability` only, forwards it to the sidecar unchanged, and serves `POST /v1/capabilities/present` on the protected application by relaying to the sidecar's `POST /chio/capabilities/present`. Every sidecar client exposes a presentation call. Nothing here reads or documents the `chio_capability` query parameter. The test suites named in section 8 pass with this card alone.

## 2. Branch

`pq/a8a-3d`, stacked on `pq/a8a-joint` above `pq/a8a-2` (see section 5). It does not merge to `main` on its own.

## 3. Files and crates

All paths and line numbers checked on arc `origin/main` at `2949907fc5` with `git grep` inside `sdks`, `examples`, `docs/sdk` and `crates/tooling/chio-conformance/verdict_matrix`.

### The uniform change

Each middleware package gets the same five edits, plus the caller proof forwarding described after them. Names follow each language's conventions; behaviour is identical.

1. **Header only.** The capability value is the `X-Chio-Capability` request header. Delete the `chio_capability` query lookup, any duplicate-query-parameter check that exists only for it, and any code that strips `chio_capability` from the query forwarded in `ChioHttpRequest.query`. The parameter becomes an ordinary query parameter.
2. **Opaque handle.** The middleware does not parse, validate or log the value. It passes it to the sidecar in the `X-Chio-Capability` header of the `/chio/evaluate` call, as it passes the token today. Variables and option names called `capabilityToken` on this path are renamed `capabilityHandle`. No alias for the old name is kept.
3. **Presentation relay.** A request with method `POST` and path exactly `/v1/capabilities/present` is handled by the middleware and never reaches the application. The middleware reads at most 131,072 bytes of body (`MAX_PRESENTED_CAPABILITY_BYTES`, card 1) (larger is `413` with `{"error":"capability_presentation_too_large"}`), extracts the caller identity with the same function it uses for evaluation, and calls the sidecar client's presentation method. It relays the sidecar's status code and JSON body unchanged and adds `cache-control: no-store`. If the sidecar cannot be reached the response is `503` with `{"error":"capability_presentation_unavailable"}`. Fail-open settings do not apply to this path. Any other method on the path is `405`.
4. **Client method.** The sidecar client gains one method. It posts `{"caller": <CallerIdentity JSON>, "presentation": "<the request body the agent posted, as a string>", "caller_proof_handle": "<x-chio-proof-handle value or absent>"}` to `/chio/capabilities/present` with `Authorization: Bearer <sidecar evaluate credential>` and the timeout the client uses for `/chio/evaluate`, and returns `{handle, capability_id, expires_at}`. The sidecar refuses this call without the evaluate credential (card 2). The client's evaluate-credential option is added by `a8h-sidecar-evaluate-auth.md`, which must merge first; this card reuses it and adds none. With no token configured the method fails before any network call. The middleware passes on the caller identity and the caller's proof handle (see "The caller proof" below); it does not decide on its own that a caller is verified. A caller with no verified source gets the sidecar's `401`, relayed. The denial suggestion string becomes `"present the capability at POST /v1/capabilities/present and send the returned handle in the X-Chio-Capability header"`.
   In the signatures below the parameter shown as `tokenJson`, `token_json` or `tokenJSON` is the presentation body the agent posted (the `{"capability": ...}` envelope of card 1), passed through unchanged; name it `presentationBody` in the language's style.
5. **No capability id from the middleware.** Every middleware parses the token today to fill `ChioHttpRequest.capability_id`. A handle cannot be parsed, so the helper is deleted and the field is left unset; the sidecar takes the id from the token the handle resolves to (card 2). The sites in this card are listed below.

### The caller proof (all middleware in this card)

From `a8i-2-subject-proof.md` as revised on 2026-12-11 ("Present, then reference" and "Sidecar mode, for the SDK cards"). No signature travels in a header. The middleware verifies nothing, signs nothing and builds no proof; it relays and forwards.

- **Two more reserved paths.** `POST /v1/proofs/present` and `GET /v1/proofs/authority` are handled by the middleware and never reach the application. The middleware relays them to the sidecar's `POST /chio/proofs/present` and `GET /chio/proofs/authority` with `Authorization: Bearer <sidecar evaluate credential>`, and returns the sidecar's status and JSON body unchanged with `cache-control: no-store`. For the `POST` it reads at most 24,576 bytes (`MAX_PROOF_PRESENT_BODY_BYTES`, a8i-2); larger is `413` with `{"error":"proof_presentation_too_large"}`. The body bytes are passed through unchanged. Sidecar unreachable is `503` with `{"error":"proof_presentation_unavailable"}`; fail-open settings do not apply. Any other method on either path is `405`.
- **Client methods.** The sidecar client gains two methods beside the one of edit 4: one posts the raw body to `/chio/proofs/present` and returns `{proof_handle, expires_at}`; one gets `/chio/proofs/authority` and returns the JSON object. Both send the evaluate credential and fail before any network call when none is configured.
- **Forwarding the handle.** On every request it evaluates, the middleware copies the value of the single `x-chio-proof-handle` request header, byte for byte, into `ChioHttpRequest.caller_proof_handle` (a new optional string member; omit it when the header is absent). Two `x-chio-proof-handle` headers: answer `401` without calling the sidecar. The header is removed before the request reaches the application. The middleware never fills `ChioHttpRequest.caller_proof`.
- **Presentation relay (edit 3).** It sends the same header value as `caller_proof_handle` in the body: `{"caller": ..., "presentation": "<the request body, unchanged bytes>", "caller_proof_handle": "<x-chio-proof-handle value>"}`. The relay refuses a presentation request that has a query string with `400` `{"error":"capability_presentation_query_not_allowed"}`, because the sidecar checks the proof against an empty query. It must not re-encode, trim or reformat the body.
- **Never retry.** A proof handle is single use: the sidecar spends it on the first lookup, accepted or refused. A sidecar call that carries `caller_proof_handle` is sent exactly once. On a transport error or timeout the middleware answers as it does today for an unreachable sidecar and does not send the call again. If the package's HTTP client retries by default, turn that off for these calls. The middleware keeps no cache of verdicts keyed by a handle.
- **A signature in a header is not read.** An `x-chio-proof` request header is not copied anywhere.
- The middleware never sets `verified` or a verified source on the caller; the sidecar ignores them on input.
- **No SDK signs (ruled 2026-12-11).** Clients that act as an agent (examples, smoke scripts, conformance drivers) get their handles from the two commands of `a8a-6-cli-present.md`: `chio capability present --url <base> --token-file <path> --subject-seed-file <path> --replay-authority-file <path>` prints the capability handle; `chio capability prove --url <request url> --method <METHOD> [--body-file <path>] --token-file <path> --subject-seed-file <path> --replay-authority-file <path>` prints a proof handle for one request. A script runs `prove` once directly before each request and sends the two values as `X-Chio-Capability` and `x-chio-proof-handle`. The replay authority file is deployment configuration the script is given; it has no default.
- **Docs.** Each package's README section on capabilities states the cost: a caller that uses subject proofs makes one extra round trip per request (present the proof, then send the request); a caller on a deployment that verifies mTLS at a direct listener makes none. In sidecar mode `SubjectProof` is the only verified source (a8i-2).

Capability-id helper sites (edit 5): `sdks/jvm/chio-spring-boot/src/main/kotlin/world/chio/ChioFilter.kt` `capabilityIdFromToken` (line 30; call at 135); `sdks/dotnet/ChioMiddleware/src/ChioMiddlewareExtensions.cs` `CapabilityIdFromToken` (line 217; call at 148); `sdks/cpp/chio-drogon/src/drogon.cpp` `capability_id_from_token` (line 194; call at 261).

### JVM (`sdks/jvm`)

- `chio-spring-boot/src/main/kotlin/world/chio/ChioFilter.kt`: line 46 becomes `request.getHeader("X-Chio-Capability")`; suggestion at line 166; presentation relay at the top of `ChioFilter.doFilter` (line 76), before evaluation, through the `ChioClient` the filter holds (line 69).
- `chio-spring-boot/src/test/kotlin/world/chio/ChioFilterCapabilityTransportTest.kt`: tests below; delete the query case at line 88.
- `chio-sdk-jvm/src/main/kotlin/world/chio/sdk/ChioClient.kt`: on `ChioClient` (line 27), line 160 sends the handle. Add `const val PRESENT_CAPABILITY = "/chio/capabilities/present"` to `SidecarPaths.kt` beside `EVALUATE_HTTP` (line 10). Add `fun presentCapability(caller: CallerIdentity, tokenJson: String): PresentedCapabilityHandle` and `data class PresentedCapabilityHandle(val handle: String, val capabilityId: String, val expiresAt: Long)` with the JSON names `handle`, `capability_id`, `expires_at`.
- `chio-sdk-jvm/src/test/kotlin/world/chio/sdk/ChioClientHttpTest.kt`: tests below.

### .NET (`sdks/dotnet/ChioMiddleware`)

- `src/ChioMiddlewareExtensions.cs`: delete the query fallback at line 249; suggestion at line 198; presentation relay at the top of `ChioProtectMiddleware`'s invoke method (class at line 51).
- `src/ChioSidecarClient.cs`: `EvaluateAsync(ChioHttpRequest request, string? capabilityToken = null)` (line 56) renames its second parameter `capabilityHandle`; line 67 sends it. Add to `ChioSidecarClient` (line 30) `public async Task<PresentedCapabilityHandle> PresentCapabilityAsync(CallerIdentity caller, string tokenJson, CancellationToken cancellationToken = default)` and `public sealed record PresentedCapabilityHandle(string Handle, string CapabilityId, ulong ExpiresAt)` with JSON names `handle`, `capability_id`, `expires_at`.
- `tests/ChioMiddlewareCapabilityTests.cs`: tests below; delete the query case at line 108.

### C++ (`sdks/cpp`)

- `chio-drogon/src/drogon.cpp`: delete `kCapabilityQuery` (line 24) and every use; presentation relay in the filter.
- `chio-drogon/README.md` lines 49-50.
- `chio-cpp/include/chio/http_substrate.hpp`: on `Evaluator` (line 48), `evaluate(const ChioHttpRequest& request, const std::string& capability_token = "")` (line 52) renames its second parameter `capability_handle`. Add `struct PresentedCapabilityHandle { std::string handle; std::string capability_id; std::uint64_t expires_at = 0; };` and `Result<PresentedCapabilityHandle> present_capability(const CallerIdentity& caller, const std::string& token_json) const;`. `chio-cpp/src/http_substrate.cpp`: line 104 sends the handle; implement the new method beside `evaluate`.
- `chio-cpp/tests/sdk_tests.cpp`: tests below.

### Conformance drivers (`crates/tooling/chio-conformance/verdict_matrix/drivers`)

Each driver sends `capabilityTokenFor(...)` in `x-chio-capability` to the sidecar. It now presents the token first and sends the returned handle:

- `dotnet/Program.cs` line 327, through `ChioSidecarClient.PresentCapabilityAsync`
- `jvm/src/main/kotlin/Driver.kt` line 249, through `ChioClient.presentCapability`; `jvm/src/test/kotlin/DriverTest.kt` is updated to match

These two drivers are in this card and not in `a8a-3c` because they call the SDK methods this card adds.

### Examples

Each smoke script that sends token JSON in the header or the query first posts the token to `/v1/capabilities/present` as the envelope `{"capability": <token object>}` with `curl --data-binary`, reads `handle` from the JSON reply, and sends it in the header. Each has exactly one line that names the header today.

- `examples/hello-spring-boot/smoke.sh`
- `examples/hello-dotnet/smoke.sh`
- `examples/hello-drogon/smoke.sh`

## 4. Plan corrections that apply

- Section 5.2, "Capability over HTTP": tokens no longer fit in a header; the header carries a bound random handle; a content hash never authorises.
- Section 12, row `ws5-sdks-spec-vectors.md`: "`X-Chio-Capability` carries a bound random handle, not a content hash", and "SDK work starts after the generator in wave 3". That second clause is about the signing SDK work. This card changes transport only, signs nothing, and stays in Phase A.
- House rule: no backward compatibility. No SDK keeps the query parameter, the old option name, or a "token or handle" branch.

## 5. Dependencies and overlaps

- **Dependency chain.** a7a and a7b, then the TLS joint merge (a7c, a7d, a7e, a7f, a7h), then `a8i-1-verified-caller-mtls.md` (it extends the listener a7c rewrites), then `a8i-2-subject-proof.md`. `a8a-capability-by-reference.md` compiles against a8i-1 alone but its proof tests need a8i-2, so it merges after a8i-2, alone. `a8h-sidecar-evaluate-auth.md` is independent and already released. Then `pq/a8a-joint` (a8a-2, a8a-3a to 3d) branches from `main` and merges as one. `a8a-5-envoy-ext-authz-capability-header.md` merges alone any time after a8a. `a8a-4-capability-lambda-extension.md` has no dependency.
- **Joint merge (ruled 2026-12-11).** `a8a-2` and the four `a8a-3` cards land in one merge. Each is written and reviewed on its own branch (`pq/a8a-2`, `pq/a8a-3a` to `pq/a8a-3d`), stacked on the joint branch `pq/a8a-joint`, which branches from `main` after `pq/a8h`, the a8i branch and `pq/a8a` have merged. Only the joint branch merges to `main`, and only when every language suite named in the five cards is green on it. The reason: once `a8a-2` lands the sidecar and the direct proxy accept only handles, so every SDK, driver and example that still sends a token fails until its `a8a-3` card lands.
- **CLI commands.** `a8a-6-cli-present.md` (`pq/a8a-6`) sits on `pq/a8a-joint` after `pq/a8a-2` and before this card: the example scripts and drivers here call its two commands. It shares no file with this card.
- Must merge first: `a8h-sidecar-evaluate-auth.md`, `a8i-1-verified-caller-mtls.md` and `a8i-2-subject-proof.md`, `a8a-capability-by-reference.md`, `a8a-2-capability-by-reference-sidecar.md`. a8h adds the evaluate-credential option to every sidecar client; a8i defines the verified source a handle binds to and how sidecar mode carries it; a8a-2 adds `/chio/capabilities/present`.
- Sibling cards: `a8a-3a-capability-by-reference-typescript.md`, `a8a-3b-capability-by-reference-python.md`, `a8a-3c-capability-by-reference-go-drivers.md`. No file is shared with them.
- Every SDK file here is edited again by the wave 3 SDK cards (signing, key types, encodings). Those cards own signing and types; this card owns the capability transport lines only. Merge this card first.
- Generated files belong to A3 and the codegen lane and are not edited.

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
- `client_present_capability_sends_evaluate_credential`
- `client_present_capability_fails_without_evaluate_token_before_any_request`
- `present_route_relays_sidecar_401_for_caller_with_no_verified_source`
- `capability_id_is_not_derived_from_the_header_value`
- `proof_handle_header_is_forwarded_as_caller_proof_handle_byte_for_byte`
- `two_proof_handle_headers_are_refused_without_calling_sidecar`
- `proof_handle_header_is_not_passed_to_the_application`
- `x_chio_proof_header_is_never_forwarded`
- `present_route_forwards_proof_handle_and_unchanged_body`
- `proofs_present_route_relays_body_and_answer_unchanged`
- `proofs_present_route_refuses_a_body_over_24576_bytes`
- `proofs_authority_route_relays_the_sidecar_answer`
- `proof_routes_never_reach_the_application`
- `proof_routes_return_503_when_sidecar_is_down_even_when_fail_open`
- `evaluate_with_a_proof_handle_is_sent_once_on_transport_error`
- `second_use_of_a_proof_handle_is_relayed_as_401` (the sidecar double answers the first call `200` and the second `401` `chio_caller_proof_refused`; the middleware calls it both times and relays the `401`)
- `present_route_refuses_query_string`
- `middleware_never_sets_verified_on_the_caller`

Files:

- `sdks/jvm/chio-spring-boot/src/test/kotlin/world/chio/ChioFilterCapabilityTransportTest.kt`
- `sdks/jvm/chio-sdk-jvm/src/test/kotlin/world/chio/sdk/ChioClientHttpTest.kt`
- `sdks/dotnet/ChioMiddleware/tests/ChioMiddlewareCapabilityTests.cs`
- `sdks/dotnet/ChioMiddleware/tests/ChioSidecarClientTests.cs` (created by a8h)
- `sdks/cpp/chio-cpp/tests/sdk_tests.cpp`

Delete. None is a guarded `regression_*.rs` file; the issue is cited for the record:

- `sdks/jvm/chio-spring-boot/src/test/kotlin/world/chio/ChioFilterCapabilityTransportTest.kt` the query-transport case at line 88 #2054
- `sdks/dotnet/ChioMiddleware/tests/ChioMiddlewareCapabilityTests.cs` the query-transport case at line 108 #2054

## 8. Acceptance evidence

```
git grep -n 'chio_capability' -- sdks/jvm/chio-spring-boot/src/main sdks/jvm/chio-sdk-jvm/src/main sdks/dotnet/ChioMiddleware/src sdks/cpp
git grep -nE 'capabilityIdFromToken|CapabilityIdFromToken|capability_id_from_token' -- sdks/jvm sdks/dotnet sdks/cpp
```
Each prints nothing.

```
git grep -c 'capabilities/present' -- sdks/jvm/chio-sdk-jvm/src/main/kotlin/world/chio/sdk/SidecarPaths.kt sdks/dotnet/ChioMiddleware/src/ChioSidecarClient.cs sdks/cpp/chio-cpp/src/http_substrate.cpp
```
Prints a count of at least 1 for each file.

```
(cd sdks/jvm && ./gradlew :chio-sdk-jvm:test :chio-spring-boot:test)
(cd sdks/dotnet/ChioMiddleware && dotnet test)
(cd crates/tooling/chio-conformance/verdict_matrix/drivers/jvm && ./gradlew test)
```
Each exits 0.

## 9. Unverified

- In each SDK file the lines returned by `git grep` for the header name, the query name and the capability-id helper were read, plus the class and function declarations and the client constructors. Function bodies were not read: where each framework lets a middleware answer a request itself, and how each client reports a non-2xx answer, are the worker's to confirm in the file.
- **Where a script or driver gets a proof.** From the commands of `a8a-6-cli-present.md`. That card was written from the a8i-2 and a8a cards, not from merged code; if a command name or option differs on the joint branch, the joint branch wins.
- The names `caller_proof_handle`, `/chio/proofs/present`, `/chio/proofs/authority`, the 24,576-byte limit and the `401` body are as written in a8i-2, which was not on `origin/main` when this card was written.
- Each example file in section 3 has exactly one line naming the header. The scripts were not read beyond those lines.
- The Gradle task names and whether the jvm driver has its own Gradle wrapper were not checked; `sdks/jvm` has `gradlew` and `settings.gradle.kts`, and the driver folder has `build.gradle.kts`.
- The .NET test project is `sdks/dotnet/ChioMiddleware/tests/ChioMiddleware.Tests.csproj`. How the dotnet driver is built was not read.
- The C++ SDK's test command was not found (`sdks/cpp/chio-cpp` has `CMakeLists.txt` and a `tests` folder; `sdks/cpp/chio-drogon/tests/smoke.cpp` exists). It is left to the build lane, and the C++ `CallerIdentity` type name is the worker's to confirm in the header.
- `examples/istio-ext-authz/**` and `docs/protocols/ENVOY-EXT-AUTHZ-INTEGRATION.md` use the Envoy header `x-chio-capability-token` and are not edited.
