# A8a-3b: capability by reference, Python

One of four cards that replace the former single SDK card; `a8a-3-capability-by-reference-sdks.md` is the index. Must merge first: `a8h-sidecar-evaluate-auth.md`, `a8i-1a-verified-caller-type.md` and `a8i-2-subject-proof.md`, `a8a-capability-by-reference.md`, `a8a-2-capability-by-reference-sidecar.md`. The four cards are independent of each other and land in one joint merge with `a8a-2`.

## 1. Goal

In the files of this card, every SDK middleware reads a capability handle from `X-Chio-Capability` only, forwards it to the sidecar unchanged, and serves `POST /v1/capabilities/present` on the protected application by relaying to the sidecar's `POST /chio/capabilities/present`. Every sidecar client exposes a presentation call. Nothing here reads or documents the `chio_capability` query parameter. The test suites named in section 8 pass with this card alone.

## 2. Branch

`pq/a8a-3b`, stacked on `pq/a8a-joint` above `pq/a8a-2` (see section 5). It does not merge to `main` on its own.

## 3. Files and crates

All paths and line numbers checked on arc `origin/main` at `2949907fc5` with `git grep` inside `sdks`, `examples`, `docs/sdk` and `crates/tooling/chio-conformance/verdict_matrix`.

### The uniform change

Each middleware package gets the same five edits, plus the caller proof forwarding described after them. Names follow each language's conventions; behaviour is identical.

1. **Header only.** The capability value is the `X-Chio-Capability` request header. Delete the `chio_capability` query lookup, any duplicate-query-parameter check that exists only for it, and any code that strips `chio_capability` from the query forwarded in `ChioHttpRequest.query`. The parameter becomes an ordinary query parameter.
2. **Opaque handle.** The middleware does not parse, validate or log the value. It passes it to the sidecar in the `X-Chio-Capability` header of the `/chio/evaluate` call, as it passes the token today. Variables and option names called `capabilityToken` on this path are renamed `capabilityHandle`. No alias for the old name is kept.
3. **Presentation relay.** A request with method `POST` and path exactly `/v1/capabilities/present` is handled by the middleware and never reaches the application. The middleware reads at most 131,072 bytes of body (`MAX_PRESENTED_CAPABILITY_BYTES`, card 1) (larger is `413` with `{"error":"capability_presentation_too_large"}`), extracts the caller identity with the same function it uses for evaluation, and calls the sidecar client's presentation method. It relays the sidecar's status code and JSON body unchanged and adds `cache-control: no-store`. If the sidecar cannot be reached the response is `503` with `{"error":"capability_presentation_unavailable"}`. Fail-open settings do not apply to this path. Any other method on the path is `405`.
4. **Client method.** The sidecar client gains one method. It posts `{"caller": <CallerIdentity JSON>, "presentation": "<the request body the agent posted, as a string>"}` to `/chio/capabilities/present` with `Authorization: Bearer <sidecar evaluate credential>` and the timeout the client uses for `/chio/evaluate`, and returns `{handle, capability_id, expires_at}`. The sidecar refuses this call without the evaluate credential (card 2). The client's evaluate-credential option is added by `a8h-sidecar-evaluate-auth.md`, which must merge first; this card reuses it and adds none. With no token configured the method fails before any network call. The middleware passes on the caller identity and the agent's body, which holds the proof (see "The caller proof" below); it does not decide on its own that a caller is verified. A caller with no verified source gets the sidecar's `401`, relayed. The denial suggestion string becomes `"present the capability at POST /v1/capabilities/present and send the returned handle in the X-Chio-Capability header"`.
   In the signatures below the parameter shown as `tokenJson`, `token_json` or `tokenJSON` is the presentation body the agent posted (the `{"capability": ...}` envelope of card 1), passed through unchanged; name it `presentationBody` in the language's style.
5. **No capability id from the middleware.** Every middleware parses the token today to fill `ChioHttpRequest.capability_id`. A handle cannot be parsed, so the helper is deleted and the field is left unset; the sidecar takes the id from the token the handle resolves to (card 2). The sites in this card are listed below.

### The caller proof (all middleware in this card)

From `a8i-2-subject-proof.md` as revised on 2026-12-11 ("Present, then reference" and "Sidecar mode, for the SDK cards"). No signature travels in a header. The middleware verifies nothing, signs nothing and builds no proof; it relays and forwards.

- **Two more reserved paths.** `POST /v1/proofs/present` and `GET /v1/proofs/authority` are handled by the middleware and never reach the application. The middleware relays them to the sidecar's `POST /chio/proofs/present` and `GET /chio/proofs/authority` with `Authorization: Bearer <sidecar evaluate credential>`, and returns the sidecar's status and JSON body unchanged with `cache-control: no-store`. For the `POST` it reads at most 24,576 bytes (`MAX_PROOF_PRESENT_BODY_BYTES`, a8i-2); larger is `413` with `{"error":"proof_presentation_too_large"}`. The body bytes are passed through unchanged. Sidecar unreachable is `503` with `{"error":"proof_presentation_unavailable"}`; fail-open settings do not apply. Any other method on either path is `405`.
- **Client methods.** The sidecar client gains two methods beside the one of edit 4: one posts the raw body to `/chio/proofs/present` and returns `{proof_handle, expires_at}`; one gets `/chio/proofs/authority` and returns the JSON object. Both send the evaluate credential and fail before any network call when none is configured.
- **Forwarding the handle.** On every request it evaluates, the middleware copies the value of the single `x-chio-proof-handle` request header, byte for byte, into `ChioHttpRequest.caller_proof_handle` (a new optional string member; omit it when the header is absent). Two `x-chio-proof-handle` headers: answer `401` without calling the sidecar. The header is removed before the request reaches the application. The middleware never fills `ChioHttpRequest.caller_proof`.
- **Presentation relay (edit 3).** The agent's presentation body is `{"capability": "<token JSON string>", "caller_proof": "<proof>"}` (card 1): the proof is inside the body, and the relay sends that body as the `presentation` string, unchanged bytes, with nothing beside it but `caller`. Presentation uses no proof handle; an `x-chio-proof-handle` header on this request is dropped. The relay refuses a presentation request that has a query string with `400` `{"error":"capability_presentation_query_not_allowed"}`. It must not parse, re-encode, trim or reformat the body.
- **Never retry.** A proof handle is single use: the sidecar spends it on the first lookup, accepted or refused. A sidecar call that carries `caller_proof_handle` is sent exactly once. On a transport error or timeout the middleware answers as it does today for an unreachable sidecar and does not send the call again. If the package's HTTP client retries by default, turn that off for these calls. The middleware keeps no cache of verdicts keyed by a handle.
- **A signature in a header is not read.** An `x-chio-proof` request header is not copied anywhere.
- The middleware never sets `verified` or a verified source on the caller; the sidecar ignores them on input.
- **No SDK signs (ruled 2026-12-11).** Clients that act as an agent (examples, smoke scripts, conformance drivers) get their handles from the two commands of `a8a-6-cli-present.md`: `chio capability present --url <base> --token-file <path> --subject-seed-file <path> --replay-authority-file <path>` prints the capability handle; `chio capability prove --url <request url> --method <METHOD> [--body-file <path>] --token-file <path> --subject-seed-file <path> --replay-authority-file <path>` prints a proof handle for one request. Order (a8i-2, "A capability comes first"): `present` once, then `prove` directly before each request; a proof is refused for a capability that was not presented to the same process. The script sends the two values as `X-Chio-Capability` and `x-chio-proof-handle`. The replay authority file is deployment configuration the script is given; it has no default.
- **Replicas.** Handles live in the memory of one sidecar process. Behind several replicas the capability presentation, each proof presentation and the request that uses them must reach the same replica, or the request is refused with `401`. The README states this; a shared store is the follow-up `a8n-shared-handle-store`, named in a8i-2 and not built.
- **Docs.** Each package's README section on capabilities states the cost: a caller that uses subject proofs makes one extra round trip per request (present the proof, then send the request); a caller on a deployment that verifies mTLS at a direct listener makes none. In sidecar mode `SubjectProof` is the only verified source (a8i-2).
- **Docs, TLS (lead ruling 2026-12-12).** This card adds no sentence about `https://` sidecar URLs. The ruled sentence (an https sidecar URL works only against a listener started with the public TLS profile) names the `--tls-profile` option, which `a7c` creates. This card's chain (a7a, a8i-1a, a8h, a8i-2, a8a, then `pq/a8a-joint`) does not include the TLS joint merge and can reach `main` first, so a7c carries the sentence for every SDK README, including the ones this card edits.

### Header hygiene (all middleware in this card)

A handle is a bearer value for as long as it lives (30 to 900 seconds for a capability handle, 60 seconds for a proof handle). A copy in a log, a trace, an error body or a receipt is a leak. Every middleware in this card must meet this rule, with the tests named in section 7:

- `x-chio-capability` (the handle), `x-chio-proof-handle`, `authorization`, `proxy-authorization`, `x-serverless-authorization` (the Cloud Run platform token header, ruled 2026-12-12), `cookie` and `x-api-key` are never copied into `ChioHttpRequest.headers`, whatever the package's configuration says.
- None of those values is written to a log line, a trace or span attribute, a metric label, or an error or denial body. Error handling that logs an exception must not log the request's headers with it.
- `x-chio-capability` and `x-chio-proof-handle` are removed from the request before the application handler runs. Where the framework's request object cannot be changed, the middleware hands the handler a wrapped request without them.
- `authorization`, `cookie` and `x-api-key` are the application's own credentials. They stay visible to the application handler (it authenticates its users with them); the middleware reads them only to derive the caller label, as today, and never forwards them to the sidecar. A platform bearer (for example a Cloud Run IAM token) arrives as `authorization` and is covered by the same rule.

What the code does on `origin/main` (read at the lines given):

- `chio-asgi/src/chio_asgi/middleware.py`: a fixed allowlist. `_selected_headers_from` (lines 320-326) copies `content-type` and `content-length` and nothing else; there is no configuration for it. `_POLICY_SINGLETON_HEADERS` (lines 272-278) is a duplicate-header check, not a copy list; add `x-chio-proof-handle` to it so a repeated handle header is refused.
- `chio-django/src/chio_django/middleware.py`: a fixed allowlist of the same two names (lines 170-175).
- `chio-fastapi/src/chio_fastapi/decorators.py`: a fixed allowlist of the same two names (lines 112-119).
- No logging call was found in `chio-asgi/src`, `chio-django/src` or `chio-fastapi/src`.
- None of the three removes the capability header before the handler today. This card adds the removal: in asgi, pass the application a copy of `scope` whose `headers` list omits the two names; in django, delete the two keys from `request.META` (`HTTP_X_CHIO_CAPABILITY`, `HTTP_X_CHIO_PROOF_HANDLE`) and clear the cached `request.headers`; the fastapi decorator cannot change the request it was given, so the handler can see the two handle headers. Its docstring and `chio-fastapi/README.md` say so, and say that an application that receives handles uses the asgi middleware (`chio-asgi`), which removes them. The decorator's test asserts only the first and third rule.

Capability-id helper sites (edit 5): `sdks/python/chio-django/src/chio_django/middleware.py` `_capability_id_from_token` (line 40; call at 157); `sdks/python/chio-sdk-python/src/chio_sdk/client.py` `_capability_id_from_token` (line 134; call at 802, where an explicit `capability_id` argument still wins).

### Python (`sdks/python`)

- `chio-sdk-python/src/chio_sdk/client.py`: on `ChioClient` (line 307), `evaluate_http_request` (line 783) sends the handle at line 822. Add `async def present_capability(self, caller: CallerIdentity, token_json: str) -> PresentedCapabilityHandle`, built on `_post` (line 987) with the evaluate credential header a8h added (not `_approval_headers`, line 969, which carries the control token), and a frozen dataclass or model `PresentedCapabilityHandle(handle: str, capability_id: str, expires_at: int)` beside the client's other response models.
- `chio-asgi/src/chio_asgi/middleware.py`: `_extract_capability_token` (line 298) and `_extract_capability_token_from` (line 305) are renamed `_extract_capability_handle` and `_extract_capability_handle_from` and become header-only (delete the `query.get("chio_capability")` return at line 313); presentation relay at the top of `ChioASGIMiddleware.__call__` (line 86), before evaluation, answering with `_send_error_response` (line 364) on failure.
- `chio-asgi/tests/test_middleware.py`: tests below; delete the query-transport tests at lines 570-591.
- `chio-django/src/chio_django/middleware.py`: delete line 155; line 189 sends the handle; presentation relay at the top of `ChioDjangoMiddleware.__call__` (line 135). This middleware calls the sidecar with its own HTTP code and not through `ChioClient`; the relay does the same, with the evaluate credential header a8h added.
- `chio-fastapi/src/chio_fastapi/decorators.py`: delete line 89; docstring at lines 54-55.
- `chio-fastapi/README.md` line 34 and `chio-fastapi/tests/test_decorators.py` lines 190 and 211. The README also gains the paragraph on handle headers described under "Header hygiene": the decorator cannot remove `x-chio-capability` or `x-chio-proof-handle` before the handler runs, so the handler can read them; applications that receive handles use the asgi middleware.
- `chio-langchain/tests/test_e2e.py` lines 170 and 244: the literal header values become well-formed handles (`"caph1." + "0" * 64`).

### Examples and docs

Each smoke script that sends token JSON in the header or the query gets its handles from the two a8a-6 commands instead ("No SDK signs" above): `chio capability present` once, then `chio capability prove` directly before each governed request, and it sends the two printed values as `X-Chio-Capability` and `x-chio-proof-handle`. No script builds the presentation envelope or a proof by hand. Each has exactly one line that names the header today.

The scripts need a subject key they hold. Today the shared helper `issue_demo_capability` (`examples/_shared/hello-http-common.sh`, line 142) issues every demo capability to the subject `"00" * 32`, a public key nobody holds the private half of, so no proof can be made for it and, on a plaintext loopback listener, nothing can present it. Which card changes that helper to issue to a key the script generated, and how the script gets the public key for its seed file, is open (section 9); the scripts below do not work until it is settled.

- `examples/hello-django/smoke.sh`
- `examples/hello-fastapi/smoke.sh`
- `examples/agent-commerce-network/commerce_network/agents.py`
- `examples/internet-of-agents-incident-network/orchestrate.py`
- `examples/internet-of-agents-web3-network/internet_web3/clients.py`
- `docs/sdk/PYTHON.md` line 439

The three Python example programs get their handles the same way as the smoke scripts ("No SDK signs" above, steward correction 2026-12-12): each generates or is given a subject seed file, runs the a8a-6 commands (`chio capability subject-key`, `present`, `prove`) as subprocesses with `--subject-seed-file`, and sends the returned handle. They do not call a `ChioClient.present_capability` method; if that method exists in the SDK, this card does not make it sign. Where a program's capability is issued to a key it does not hold, it is issued to the seed's public key instead, as card a8a-3c does for the shared shell helper.

## 4. Plan corrections that apply

- Section 5.2, "Capability over HTTP": tokens no longer fit in a header; the header carries a bound random handle; a content hash never authorises.
- Section 12, row `ws5-sdks-spec-vectors.md`: "`X-Chio-Capability` carries a bound random handle, not a content hash", and "SDK work starts after the generator in wave 3". That second clause is about the signing SDK work. This card changes transport only, signs nothing, and stays in Phase A.
- House rule: no backward compatibility. No SDK keeps the query parameter, the old option name, or a "token or handle" branch.

## 5. Dependencies and overlaps

- **Dependency chain (as ruled, from a8i-2 section 5).** To `main` in this order: a7a, `a8i-1a-verified-caller-type.md`, `a8h-sidecar-evaluate-auth.md`, `a8i-2-subject-proof.md`, then `a8a-capability-by-reference.md`, alone. `a8i-1b-mtls-listener-wiring.md` gives listeners the mTLS source and follows the TLS joint merge (a7c, a7d, a7e, a7f, a7h); a8a does not wait for it, and until it lands the only source a deployment can use is the subject proof. Then `pq/a8a-joint` (a8a-2, a8a-6, a8a-3a to 3d) branches from `main` and merges as one. `a8a-5-envoy-ext-authz-capability-header.md` merges alone any time after a8a. `a8a-4-capability-lambda-extension.md` has no dependency.
- **Joint merge (ruled 2026-12-11).** `a8a-2` and the four `a8a-3` cards land in one merge. Each is written and reviewed on its own branch (`pq/a8a-2`, `pq/a8a-3a` to `pq/a8a-3d`), stacked on the joint branch `pq/a8a-joint`, which branches from `main` after `pq/a8h`, the a8i branch and `pq/a8a` have merged. Only the joint branch merges to `main`, and only when every language suite named in the five cards is green on it. The reason: once `a8a-2` lands the sidecar and the direct proxy accept only handles, so every SDK, driver and example that still sends a token fails until its `a8a-3` card lands.
- **CLI commands.** `a8a-6-cli-present.md` (`pq/a8a-6`) sits on `pq/a8a-joint` after `pq/a8a-2` and before this card: the example scripts and drivers here call its two commands. It shares no file with this card.
- Must merge first: `a8h-sidecar-evaluate-auth.md`, `a8i-1a-verified-caller-type.md` and `a8i-2-subject-proof.md`, `a8a-capability-by-reference.md`, `a8a-2-capability-by-reference-sidecar.md`. a8h adds the evaluate-credential option to every sidecar client; a8i defines the verified source a handle binds to and how sidecar mode carries it; a8a-2 adds `/chio/capabilities/present`.
- Sibling cards: `a8a-3a-capability-by-reference-typescript.md`, `a8a-3c-capability-by-reference-go-drivers.md`, `a8a-3d-capability-by-reference-jvm-dotnet-cpp.md`. No file is shared with them.
- Every SDK file here is edited again by the wave 3 SDK cards (signing, key types, encodings). Those cards own signing and types; this card owns the capability transport lines only. Merge this card first.
- Generated files belong to A3 and the codegen lane and are not edited.

## 6. Must not change

- Caller identity extraction in every middleware.
- The `/chio/evaluate` request body (`ChioHttpRequest`) and response handling, receipt verification, fail-open semantics for evaluation.
- Package versions, lock files, public names other than the `capabilityToken` to `capabilityHandle` rename on the HTTP transport path.
- Minting, validating and attenuating capabilities through `/v1/capabilities/*`: those calls still carry token JSON in request bodies.
- No middleware passes the caller's `Authorization` header (or a cookie) through to the sidecar, in the evaluated request or as a header on its own sidecar call. None does today and this card adds no such option. The sidecar credential a middleware sends is its own configured value, never one taken from the incoming request.
- The conformance drivers send no `Authorization` header today and gain none here.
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
- `present_route_forwards_the_agent_body_unchanged_and_no_proof_member`
- `present_route_drops_a_proof_handle_header`
- `proofs_present_route_relays_body_and_answer_unchanged`
- `proofs_present_route_refuses_a_body_over_24576_bytes`
- `proofs_authority_route_relays_the_sidecar_answer`
- `proof_routes_never_reach_the_application`
- `proof_routes_return_503_when_sidecar_is_down_even_when_fail_open`
- `evaluate_with_a_proof_handle_is_sent_once_on_transport_error`
- `second_use_of_a_proof_handle_is_relayed_as_401` (the sidecar double answers the first call `200` and the second `401` `chio_caller_proof_refused`; the middleware calls it both times and relays the `401`)
- `present_route_refuses_query_string`
- `middleware_never_sets_verified_on_the_caller`
- `handles_and_credentials_are_never_in_the_evaluated_header_map` (send `x-chio-capability`, `x-chio-proof-handle`, `authorization`, `proxy-authorization`, `x-serverless-authorization`, `cookie`, `x-api-key`; assert none is a key of `headers` in the request the sidecar double received, also with each of them named in the package's header configuration where it has one)
- `handle_headers_are_removed_before_the_application_handler` (the handler sees neither `x-chio-capability` nor `x-chio-proof-handle`, and still sees `authorization`)
- `handles_do_not_appear_in_logs_or_error_bodies` (capture the package's logger and the response body on allow, deny, sidecar error and sidecar unreachable; assert the two handle values and the bearer value appear in none)

Files:

- `sdks/python/chio-asgi/tests/test_middleware.py`
- `sdks/python/chio-django/tests/test_middleware.py`
- `sdks/python/chio-fastapi/tests/test_decorators.py`
- `sdks/python/chio-sdk-python/tests/test_client.py`

Delete. None is a guarded `regression_*.rs` file; the issue is cited for the record:

- `sdks/python/chio-asgi/tests/test_middleware.py` the three query-transport cases at lines 570, 574 and 591 #2054
- `sdks/python/chio-fastapi/tests/test_decorators.py` the two query-transport cases at lines 190 and 211 #2054

## 8. Acceptance evidence

```
git grep -n 'chio_capability' -- sdks/python/chio-asgi/src sdks/python/chio-django/src sdks/python/chio-fastapi sdks/python/chio-sdk-python/src
git grep -n 'chio_capability query parameter' -- sdks/python docs/sdk/PYTHON.md
git grep -n '_capability_id_from_token' -- sdks/python
```
Each prints nothing.

```
git grep -c 'capabilities/present' -- sdks/python/chio-sdk-python/src/chio_sdk/client.py
```
Prints a count of at least 1 for each file.

```
(cd sdks/python/chio-sdk-python && uv run pytest)
(cd sdks/python/chio-asgi && uv run pytest)
(cd sdks/python/chio-django && uv run pytest)
(cd sdks/python/chio-fastapi && uv run pytest)
(cd sdks/python/chio-langchain && uv run pytest)
```
Each exits 0.

## 9. Unverified

- **Open, needs a ruling:** the shared example helper issues demo capabilities to an all-zero subject key (`examples/_shared/hello-http-common.sh:142`). The smoke scripts in this card can present nothing until the helper issues to a key the script holds. No a8a card owns that file, and no command that prints the public key for a subject seed file was found in `chio-cli` (not searched beyond `src/cli/types.rs`).

- In each SDK file the lines returned by `git grep` for the header name, the query name and the capability-id helper were read, plus the class and function declarations and the client constructors. Function bodies were not read: where each framework lets a middleware answer a request itself, and how each client reports a non-2xx answer, are the worker's to confirm in the file.
- **Where a script or driver gets a proof.** From the commands of `a8a-6-cli-present.md`. That card was written from the a8i-2 and a8a cards, not from merged code; if a command name or option differs on the joint branch, the joint branch wins.
- The names `caller_proof_handle`, `/chio/proofs/present`, `/chio/proofs/authority`, the 24,576-byte limit and the `401` body are as written in a8i-2, which was not on `origin/main` when this card was written.
- Each example file in section 3 has exactly one line naming the header. The scripts were not read beyond those lines.
- `uv run pytest` was not checked against the manifests; each of the four packages read has a `pyproject.toml`, a `uv.lock` and a `tests` folder. `sdks/python/chio-langchain` was not listed.
- `sdks/python/chio-django/tests/test_middleware.py` exists and does not name the header or the query parameter today; the shared tests are added there.
- The three example programs were read only at the one line that names the header.
- `sdks/python/chio-sdk-python/src/chio_sdk/_generated/**` is generated and is not edited.
- Header hygiene: the facts in "Header hygiene" come from reading the lines cited and from a search of each source folder for logging calls by name. Whether a framework's own access log or tracing integration records request headers is outside the middleware and was not examined; the README must tell operators to keep `x-chio-capability` and `x-chio-proof-handle` out of access logs and traces.
