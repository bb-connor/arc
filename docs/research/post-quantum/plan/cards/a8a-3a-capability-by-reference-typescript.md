# A8a-3a: capability by reference, TypeScript

One of four cards that replace the former single SDK card; `a8a-3-capability-by-reference-sdks.md` is the index. Must merge first: `a8h-sidecar-evaluate-auth.md`, `a8i-verified-caller-identity`, `a8a-capability-by-reference.md`, `a8a-2-capability-by-reference-sidecar.md`. The four cards are independent of each other and land in one joint merge with `a8a-2`.

## 1. Goal

In the files of this card, every SDK middleware reads a capability handle from `X-Chio-Capability` only, forwards it to the sidecar unchanged, and serves `POST /v1/capabilities/present` on the protected application by relaying to the sidecar's `POST /chio/capabilities/present`. Every sidecar client exposes a presentation call. Nothing here reads or documents the `chio_capability` query parameter. The test suites named in section 8 pass with this card alone.

## 2. Branch

`pq/a8a-3a`, stacked on `pq/a8a-joint` above `pq/a8a-2` (see section 5). It does not merge to `main` on its own.

## 3. Files and crates

All paths and line numbers checked on arc `origin/main` at `2949907fc5` with `git grep` inside `sdks`, `examples`, `docs/sdk` and `crates/tooling/chio-conformance/verdict_matrix`.

### The uniform change

Each middleware package gets the same five edits. Names follow each language's conventions; behaviour is identical.

1. **Header only.** The capability value is the `X-Chio-Capability` request header. Delete the `chio_capability` query lookup, any duplicate-query-parameter check that exists only for it, and any code that strips `chio_capability` from the query forwarded in `ChioHttpRequest.query`. The parameter becomes an ordinary query parameter.
2. **Opaque handle.** The middleware does not parse, validate or log the value. It passes it to the sidecar in the `X-Chio-Capability` header of the `/chio/evaluate` call, as it passes the token today. Variables and option names called `capabilityToken` on this path are renamed `capabilityHandle`. No alias for the old name is kept.
3. **Presentation relay.** A request with method `POST` and path exactly `/v1/capabilities/present` is handled by the middleware and never reaches the application. The middleware reads at most 65,536 bytes of body (larger is `413` with `{"error":"capability_presentation_too_large"}`), extracts the caller identity with the same function it uses for evaluation, and calls the sidecar client's presentation method. It relays the sidecar's status code and JSON body unchanged and adds `cache-control: no-store`. If the sidecar cannot be reached the response is `503` with `{"error":"capability_presentation_unavailable"}`. Fail-open settings do not apply to this path. Any other method on the path is `405`.
4. **Client method.** The sidecar client gains one method. It posts `{"caller": <CallerIdentity JSON>, "capability": "<token JSON string>"}` to `/chio/capabilities/present` with `Authorization: Bearer <sidecar evaluate credential>` and the timeout the client uses for `/chio/evaluate`, and returns `{handle, capability_id, expires_at}`. The sidecar refuses this call without the evaluate credential (card 2). The client's evaluate-credential option is added by `a8h-sidecar-evaluate-auth.md`, which must merge first; this card reuses it and adds none. With no token configured the method fails before any network call. The middleware passes on the caller identity and the verified source that `a8i-verified-caller-identity` defines for sidecar mode; it does not decide on its own that a caller is verified. A caller with no verified source gets the sidecar's `401`, relayed. The denial suggestion string becomes `"present the capability at POST /v1/capabilities/present and send the returned handle in the X-Chio-Capability header"`.
5. **No capability id from the middleware.** Every middleware parses the token today to fill `ChioHttpRequest.capability_id`. A handle cannot be parsed, so the helper is deleted and the field is left unset; the sidecar takes the id from the token the handle resolves to (card 2). The sites in this card are listed below.

Capability-id helper sites (edit 5): `node-http/src/interceptor.ts` `capabilityIdFromToken` (line 213; calls at 334 and 440).

### TypeScript (`sdks/typescript/packages`)

- `node-http/src/interceptor.ts`: the relay goes at the top of `interceptNodeRequest` (line 285) and `interceptWebRequest` (line 386), which the express, fastify and elysia packages reach; delete the `chio_capability` handling at lines 98-116 and 405-407 (query scan, duplicate check, `RequestInputError`); header-only extraction; add the presentation relay; replace the suggestion strings at lines 357 and 462.
- `node-http/src/sidecar-client.ts`: on `ChioSidecarClient` (line 55), `evaluate(request: ChioHttpRequest, capabilityToken?: string)` (line 68) renames its second parameter `capabilityHandle`; line 79 sends it. Add `async presentCapability(caller: CallerIdentity, tokenJson: string): Promise<PresentedCapabilityHandle>`, which throws `SidecarError` on a non-2xx answer with the sidecar's status in `statusCode`, and export `interface PresentedCapabilityHandle { handle: string; capability_id: string; expires_at: number }`.
- `node-http/test/interceptor.test.ts`: tests below.
- `fastify/src/plugin.ts`: line 172 becomes `rawHeaders["x-chio-capability"] ?? undefined`; suggestion at line 213; presentation relay registered as a route hook.
- `elysia/src/plugin.ts`: line 135 likewise; suggestion at line 168; presentation relay.
- `ai-sdk/src/client.ts` line 210 and `ai-sdk/src/chio-tool.ts` line 47: the option `capabilityToken` is renamed `capabilityHandle`; the doc comment says it is the handle returned by presentation. Add `presentCapability(tokenJson: string): Promise<PresentedCapabilityHandle>` to the client in `client.ts`, posting the token JSON as the body of `POST /v1/capabilities/present` on the protected origin with the client's own credential.
- `ai-sdk/test/chio-tool.test.ts`: update for the rename.

### Examples

Each smoke script that sends token JSON in the header or the query first posts the token to `/v1/capabilities/present` with `curl --data-binary`, reads `handle` from the JSON reply, and sends it in the header. Each has exactly one line that names the header today.

- `examples/hello-elysia/smoke.sh`
- `examples/hello-elysia/ARCHITECTURE.md`
- `examples/hello-express/smoke.sh`
- `examples/hello-fastify/smoke.sh` (line 119 is the query form, the only one under `examples`; it is removed)

## 4. Plan corrections that apply

- Section 5.2, "Capability over HTTP": tokens no longer fit in a header; the header carries a bound random handle; a content hash never authorises.
- Section 12, row `ws5-sdks-spec-vectors.md`: "`X-Chio-Capability` carries a bound random handle, not a content hash", and "SDK work starts after the generator in wave 3". That second clause is about the signing SDK work. This card changes transport only, signs nothing, and stays in Phase A.
- House rule: no backward compatibility. No SDK keeps the query parameter, the old option name, or a "token or handle" branch.

## 5. Dependencies and overlaps

- **Joint merge (ruled 2026-12-11).** `a8a-2` and the four `a8a-3` cards land in one merge. Each is written and reviewed on its own branch (`pq/a8a-2`, `pq/a8a-3a` to `pq/a8a-3d`), stacked on the joint branch `pq/a8a-joint`, which branches from `main` after `pq/a8h`, the a8i branch and `pq/a8a` have merged. Only the joint branch merges to `main`, and only when every language suite named in the five cards is green on it. The reason: once `a8a-2` lands the sidecar and the direct proxy accept only handles, so every SDK, driver and example that still sends a token fails until its `a8a-3` card lands.
- Must merge first: `a8h-sidecar-evaluate-auth.md`, `a8i-verified-caller-identity`, `a8a-capability-by-reference.md`, `a8a-2-capability-by-reference-sidecar.md`. a8h adds the evaluate-credential option to every sidecar client; a8i defines the verified source a handle binds to and how sidecar mode carries it; a8a-2 adds `/chio/capabilities/present`.
- Sibling cards: `a8a-3b-capability-by-reference-python.md`, `a8a-3c-capability-by-reference-go-drivers.md`, `a8a-3d-capability-by-reference-jvm-dotnet-cpp.md`. No file is shared with them.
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

Files:

- `sdks/typescript/packages/node-http/test/interceptor.test.ts`
- `sdks/typescript/packages/node-http/test/sidecar-client.test.ts`
- `sdks/typescript/packages/ai-sdk/test/chio-tool.test.ts` (rename only, plus `client_present_capability_posts_token_body`)

Delete. None is a guarded `regression_*.rs` file; the issue is cited for the record:

- `sdks/typescript/packages/node-http/test/interceptor.test.ts` every case that asserts duplicate `chio_capability` handling #2054

## 8. Acceptance evidence

```
git grep -n 'chio_capability' -- sdks/typescript/packages/node-http/src sdks/typescript/packages/fastify/src sdks/typescript/packages/elysia/src sdks/typescript/packages/ai-sdk/src
git grep -n 'chio_capability=' -- examples/hello-elysia examples/hello-express examples/hello-fastify
git grep -n 'capabilityIdFromToken' -- sdks/typescript/packages
```
Each prints nothing.

```
git grep -c 'capabilities/present' -- sdks/typescript/packages/node-http/src/sidecar-client.ts
```
Prints a count of at least 1 for each file.

```
(cd sdks/typescript/packages/node-http && npm test)
(cd sdks/typescript/packages/express && npm test)
(cd sdks/typescript/packages/fastify && npm test)
(cd sdks/typescript/packages/elysia && npm test)
(cd sdks/typescript/packages/ai-sdk && npm test)
```
Each exits 0.

## 9. Unverified

- In each SDK file the lines returned by `git grep` for the header name, the query name and the capability-id helper were read, plus the class and function declarations and the client constructors. Function bodies were not read: where each framework lets a middleware answer a request itself, and how each client reports a non-2xx answer, are the worker's to confirm in the file.
- **The a8i interface.** How sidecar mode carries the caller's verified source (in particular a proof of possession the middleware received) was not defined when this card was written. Edit 4 passes on whatever a8i defines. If a8i has not defined it for the sidecar envelope, stop and ask the plan steward.
- Each example file in section 3 has exactly one line naming the header. The scripts were not read beyond those lines.
- `npm test` is `vitest run` in the node-http, express, fastify, elysia and ai-sdk `package.json` files (`--no-file-parallelism` in node-http).
- Whether `sdks/typescript/packages/express`, `chio-next`, `deno`, `edge` and `workers` reach the capability only through `node-http` (no direct hit for the header or query name in those packages) was inferred from the absence of hits, not read.
- `sdks/typescript/packages/conformance/src/_generated/index.ts` is generated and is not edited.
