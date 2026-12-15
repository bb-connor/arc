# A8a-3c: capability by reference, Go and the sidecar-facing conformance drivers

One of four cards that replace the former single SDK card; `a8a-3-capability-by-reference-sdks.md` is the index. Must merge first: `a8h-sidecar-evaluate-auth.md`, `a8i-1a-verified-caller-type.md` and `a8i-2-subject-proof.md`, `a8a-capability-by-reference.md`, `a8a-2-capability-by-reference-sidecar.md`. The four cards are independent of each other and land in one joint merge with `a8a-2`.

## 1. Goal

In the files of this card, every SDK middleware reads a capability handle from `X-Chio-Capability` only, forwards it to the sidecar unchanged, and serves `POST /v1/capabilities/present` on the protected application by relaying to the sidecar's `POST /chio/capabilities/present`. Every sidecar client exposes a presentation call. Nothing here reads or documents the `chio_capability` query parameter. The test suites named in section 8 pass with this card alone.

## 2. Branch

`pq/a8a-3c`, stacked on `pq/a8a-joint` above `pq/a8a-2` (see section 5). It does not merge to `main` on its own.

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
- **No SDK signs (ruled 2026-12-11).** Clients that act as an agent (examples, smoke scripts, conformance drivers) get their handles from the `present` and `prove` commands of `a8a-6-cli-present.md` (its third command, `subject-key`, gives the public key of a seed file; see "Sample subject keys"): `chio capability present --url <base> --token-file <path> --subject-seed-file <path> --replay-authority-file <path>` prints the capability handle; `chio capability prove --url <request url> --method <METHOD> [--body-file <path>] --token-file <path> --subject-seed-file <path> --replay-authority-file <path>` prints a proof handle for one request. Order (a8i-2, "A capability comes first"): `present` once, then `prove` directly before each request; a proof is refused for a capability that was not presented to the same process. The script sends the two values as `X-Chio-Capability` and `x-chio-proof-handle`. The replay authority file is deployment configuration the script is given; it has no default.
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

- `sdks/go/chio-go-http/helpers.go`: a fixed allowlist. `filterHeaders` (line 107) is called with `content-type` and `content-length` only (lines 47-50); there is no configuration for it.
- No logging call was found in `middleware.go`, `helpers.go` or `sidecar.go`. `sidecar.go:44-46` formats a sidecar error from its code, status and message, not from request headers.
- No code removes the capability header before the handler today. This card adds the removal (`r.Header.Del` for the two names before `next.ServeHTTP`).
- The conformance drivers and the examples in this card are clients: they send the headers and copy nothing.

Capability-id helper sites (edit 5): `sdks/go/chio-go-http/helpers.go` `capabilityIDFromToken` (line 93; call at 68).

### Go (`sdks/go/chio-go-http`)

- `helpers.go`: `extractCapabilityToken` (line 86) is renamed `extractCapabilityHandle`; delete the query fallback at line 90; the function returns `r.Header.Get("X-Chio-Capability")`.
- `chio.go`: suggestion at line 110; presentation relay at the top of `(*chioMiddleware).ServeHTTP` (line 54), answering errors with `writeJSONError` (`helpers.go:119`).
- `sidecar.go`: `Evaluate(ctx context.Context, req ChioHTTPRequest, capabilityToken string)` (line 51) renames its third parameter `capabilityHandle`; line 70 sends it. Add `func (c *SidecarClient) PresentCapability(ctx context.Context, caller CallerIdentity, tokenJSON string) (*PresentedCapabilityHandle, error)` and `type PresentedCapabilityHandle struct { Handle string \`json:"handle"\`; CapabilityID string \`json:"capability_id"\`; ExpiresAt uint64 \`json:"expires_at"\` }`.
- `chio_test.go`: tests below; delete the query-transport test at line 547.
- `types.go` is generated and is not edited.

### Conformance drivers (`crates/tooling/chio-conformance/verdict_matrix/drivers`)

This card owns `k8s/main.go`, `k8s/driver_test.go` and `lambda/src/lib.rs`. `dotnet/Program.cs` and `jvm/.../Driver.kt` are in `a8a-3d`; `typescript/run_scenarios.ts` is in no card (a8a section 9).

What the drivers do today (searched separately in `tests/conformance` and in `crates/tooling/chio-conformance`, 2026-12-12):

- [V] `k8s/main.go:249-262` `capabilityTokenFor` builds `{"id":"cap-<scenario id>","scopes":[...]}`. That is not a capability token: it has no issuer, no signature and no subject. Lines 343-348 post the request to the sidecar's `/chio/evaluate` (`evaluatePath`, line 49) with that value in `x-chio-capability`. The caller in the body (lines 226-231) is `{"subject":"agent:<id>","auth_method":{"method":"anonymous"},"verified":true,...}`. Lines 407-419 report every `capability` and `revocation` scenario as `unsupported` ("no signed CapabilityToken builder"). `k8s/go.mod` has no `require`, so the driver does not import `chio-go-http`.
- [V] `lambda/src/lib.rs:387-393` builds the same stand-in, line 278 sends it, lines 403-413 hold the same `unsupported` gate.
- [V] The same stand-in in `dotnet/Program.cs:225,327`, `jvm/src/main/kotlin/Driver.kt:193,249` and `typescript/run_scenarios.ts:162,308-320`. No other file in `crates/tooling/chio-conformance` names `x-chio-capability`, `capabilities/present` or a capability token builder.
- [V] `tests/conformance` has no match for `x-chio-capability`, `capabilities/present` or `capabilityTokenFor`; its only `subject` hits are OAuth token exchange (`peers/cpp/client.cpp:785`, `peers/js/client.mjs:1327`), unrelated.

Answer: no driver holds a subject key (the value it sends has no subject), no driver calls a presentation route, and every one claims `verified: true` for an anonymous caller ([V] `k8s/main.go:229`, `lambda/src/lib.rs:366`, `dotnet/Program.cs:192`, `jvm/.../Driver.kt:176`, `typescript/run_scenarios.ts:195`), which a8i makes inert on input. After a8a-2 the stand-in is not a handle and resolves to nothing.

The change, in the two drivers of this card:

1. Delete `capabilityTokenFor` / `capability_token_for` and the stand-in. Delete `"verified": true` from the caller the driver sends.
2. A scenario that needs a capability uses a real token, issued for the scenario's scopes to a subject seed the driver generated for the run (mode 0600 in the driver's temporary directory, never echoed or logged), with the public key from `chio capability subject-key --subject-seed-file` (a8a-6). The driver presents it once with `chio capability present --subject-seed-file`, runs `chio capability prove` directly before each evaluation, and sends the capability handle in `x-chio-capability` and the proof handle as `caller_proof_handle`.
3. **Open, needs a ruling (section 9):** the a8a-6 commands post to an application origin (`/v1/capabilities/present`, `/v1/proofs/present`). These drivers talk only to the sidecar, whose routes are `/chio/capabilities/present` (body `{caller, presentation}`) and `/chio/proofs/present`, behind the evaluate credential. Which issuer the driver uses is open with it: the drivers have no control URL or control token today [U]. The worker does not choose; until the ruling, step 2 is not built and every scenario that needs a capability is reported `unsupported`, as `capability` and `revocation` already are, with no `x-chio-capability` header sent.

### Examples

Each smoke script that sends token JSON in the header or the query gets its handles from the a8a-6 commands instead ("No SDK signs" above): `chio capability present` once, then `chio capability prove` directly before each governed request, and it sends the two printed values as `X-Chio-Capability` and `x-chio-proof-handle`. No script builds the presentation envelope or a proof by hand. Each has exactly one line that names the header today.

- `examples/hello-chi/smoke.sh`
- `examples/hello-openapi-sidecar/smoke.sh` (no SDK; it talks to the sidecar or the direct proxy)

### Sample subject keys (this card owns the shared helper)

[V] `examples/_shared/hello-http-common.sh:141-142`: `issue_demo_capability` sends `"subjectPublicKey": "00" * 32`. [V] `examples/agent-commerce-network/orchestrate.py:79-80` calls `trust.issue_capability(subject_pk="00" * 32, ...)`. Nobody holds that key, so no sample can present under the binding ruling (a8a section 3, "Binding"). This card owns both files and fixes both.

**`examples/_shared/hello-http-common.sh`.**

- `issue_demo_capability` keeps its five arguments, so a script that only issues needs no edit. Before the Python step it:
  1. requires `STATE_DIR` and `CHIO_BIN` to be set (`: "${STATE_DIR:?}"`, `: "${CHIO_BIN:?}"`); every sourcing script sets both before it calls the helper ([V] for example `examples/hello-chi/smoke.sh:10,13`);
  2. creates `${STATE_DIR}/demo-subject.seed` with `create_demo_signing_custody` ([V] lines 104-120: `O_CREAT | O_EXCL`, mode `0o600`, 32 random bytes as hex). An existing file is refused, never reused or overwritten: one seed per run, and `STATE_DIR` is new for each run ([V] `hello-chi/smoke.sh:8`, a timestamped folder);
  3. sets `subject_key="$("${CHIO_BIN}" capability subject-key --subject-seed-file "${STATE_DIR}/demo-subject.seed")"` (a8a-6) and refuses, with a non-zero return, any value that is not 64 lowercase hex characters or is all zero;
  4. passes `subject_key` to the Python step as a sixth `argv` value, which puts it in `subjectPublicKey`. The literal `"00" * 32` is deleted.
- New `present_demo_capability <base url> <token file> <replay authority file>`: runs `"${CHIO_BIN}" capability present --url ... --token-file ... --subject-seed-file "${STATE_DIR}/demo-subject.seed" --replay-authority-file ...` and prints its one line.
- New `prove_demo_request <request url> <METHOD> <token file> <replay authority file> [<body file>]`: runs `chio capability prove` with the same seed file and prints its one line.
- The seed's content is never read by the shell, never put in a variable, an argument value, an environment variable, a log line or an artifact other than the seed file itself. The helper does not use `set -x`. The public key may be printed; the seed may not.

Every `hello-*` script that sources the helper ([V] `git grep -n hello-http-common.sh` inside `examples`, each at its `source` line; all call `issue_demo_capability`):

| Script | Issues at | Presentation lines owned by |
|---|---|---|
| `examples/hello-chi/smoke.sh` | 98 | this card |
| `examples/hello-django/smoke.sh` | 101 | `a8a-3b` |
| `examples/hello-dotnet/smoke.sh` | 99 | `a8a-3d` |
| `examples/hello-drogon/smoke.sh` | 144 | `a8a-3d` |
| `examples/hello-elysia/smoke.sh` | 98 | `a8a-3a` |
| `examples/hello-express/smoke.sh` | 99 | `a8a-3a` (also edited by `a8h-2`) |
| `examples/hello-fastapi/smoke.sh` | 98 | `a8a-3b` |
| `examples/hello-fastify/smoke.sh` | 99 | `a8a-3a` |
| `examples/hello-openapi-sidecar/smoke.sh` | 99 | this card |
| `examples/hello-spring-boot/smoke.sh` | 99 | `a8a-3d` |
| `examples/hello-trust-control/smoke.sh` | 47 | none: it issues, then calls `trust status` and `trust revoke` by id ([V] lines 47-80) and presents nothing |

Those scripts get the generated key with no edit to their `issue_demo_capability` call. Their sibling cards call `present_demo_capability` and `prove_demo_request` in place of sending the token. Other folders source the helper but do not call `issue_demo_capability` ([V] `agent-commerce-network`, `governed-x402-sim`, `internet-of-agents-incident-network`, `internet-of-agents-web3-network`, `reference-swarm`); this card does not edit them except as below.

**`examples/agent-commerce-network/orchestrate.py` and `smoke.sh`.**

- `smoke.sh` (lines 92-101 [V], the `orchestrate.py` call): before the call, `create_demo_signing_custody "${STATE_DIR}/demo-subject.seed"` ([V] `STATE_DIR` at line 11); pass `--chio-bin "${CHIO_BIN}"` and `--subject-seed-file "${STATE_DIR}/demo-subject.seed"`.
- `orchestrate.py`: two new required options, `--chio-bin` and `--subject-seed-file` (no default, no environment variable). It runs `[chio_bin, "capability", "subject-key", "--subject-seed-file", path]` with `subprocess.run(..., check=True, capture_output=True)`, applies the same 64-hex, not-all-zero check, and passes the value as `subject_pk` at line 80. It never opens the seed file. It passes `chio_bin` and the seed path on to `run_procurement_agent` (line 115) as `chio_bin=` and `subject_seed_file=`; that function is in `commerce_network/agents.py`, which `a8a-3b` owns (see section 5).

## 4. Plan corrections that apply

- Section 5.2, "Capability over HTTP": tokens no longer fit in a header; the header carries a bound random handle; a content hash never authorises.
- Section 12, row `ws5-sdks-spec-vectors.md`: "`X-Chio-Capability` carries a bound random handle, not a content hash", and "SDK work starts after the generator in wave 3". That second clause is about the signing SDK work. This card changes transport only, signs nothing, and stays in Phase A.
- House rule: no backward compatibility. No SDK keeps the query parameter, the old option name, or a "token or handle" branch.

## 5. Dependencies and overlaps

- **Dependency chain (as ruled, from a8i-2 section 5).** To `main` in this order: a7a, `a8i-1a-verified-caller-type.md`, `a8h-sidecar-evaluate-auth.md`, `a8i-2-subject-proof.md`, then `a8a-capability-by-reference.md`, alone. `a8i-1b-mtls-listener-wiring.md` gives listeners the mTLS source and follows the TLS joint merge (a7c, a7d, a7e, a7f, a7h); a8a does not wait for it, and until it lands the only source a deployment can use is the subject proof. Then `pq/a8a-joint` (a8a-2, a8a-6, a8a-3a to 3d) branches from `main` and merges as one. `a8a-5-envoy-ext-authz-capability-header.md` merges alone any time after a8a. `a8a-4-capability-lambda-extension.md` has no dependency.
- **Joint merge (ruled 2026-12-11).** `a8a-2` and the four `a8a-3` cards land in one merge. Each is written and reviewed on its own branch (`pq/a8a-2`, `pq/a8a-3a` to `pq/a8a-3d`), stacked on the joint branch `pq/a8a-joint`, which branches from `main` after `pq/a8h`, the a8i branch and `pq/a8a` have merged. Only the joint branch merges to `main`, and only when every language suite named in the five cards is green on it. The reason: once `a8a-2` lands the sidecar and the direct proxy accept only handles, so every SDK, driver and example that still sends a token fails until its `a8a-3` card lands.
- **CLI commands.** `a8a-6-cli-present.md` (`pq/a8a-6`) sits on `pq/a8a-joint` after `pq/a8a-2` and before this card: the example scripts and drivers here call its `present` and `prove` commands, and the shared helper and `orchestrate.py` call its `subject-key` command. It shares no file with this card.
- **Shared helper and sibling scripts.** This card owns `examples/_shared/hello-http-common.sh`. The scripts that call `present_demo_capability` and `prove_demo_request` belong to `a8a-3a`, `a8a-3b` and `a8a-3d` (table in section 3); all land in the same joint merge, so the helper functions exist when they are called. The helper's function names and argument order are fixed here; a sibling card does not redefine them.
- **`a8h-2-deploy-templates-evaluate-credential.md`** also edits some of the same scripts: it edits `examples/hello-express/smoke.sh` (sidecar credentials in `0600` files under `${STATE_DIR}`) and lists `examples/hello-openapi-sidecar/smoke.sh` and `examples/agent-commerce-network` as checked with no change. a8h-2 merges before `pq/a8a-joint`, which rebases on it.
- **`a8a-3b` and `agents.py`.** `orchestrate.py` (this card) passes `chio_bin` and `subject_seed_file` to `run_procurement_agent` in `examples/agent-commerce-network/commerce_network/agents.py` (`a8a-3b`). That function must accept them and present with `chio capability present --subject-seed-file`, not through an SDK call: no SDK signs (ruled 2026-12-11).
- Must merge first: `a8h-sidecar-evaluate-auth.md`, `a8i-1a-verified-caller-type.md` and `a8i-2-subject-proof.md`, `a8a-capability-by-reference.md`, `a8a-2-capability-by-reference-sidecar.md`. a8h adds the evaluate-credential option to every sidecar client; a8i defines the verified source a handle binds to and how sidecar mode carries it; a8a-2 adds `/chio/capabilities/present`.
- Sibling cards: `a8a-3a-capability-by-reference-typescript.md`, `a8a-3b-capability-by-reference-python.md`, `a8a-3d-capability-by-reference-jvm-dotnet-cpp.md`. No file is shared with them.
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

- `sdks/go/chio-go-http/chio_test.go`
- `sdks/go/chio-go-http/sidecar_test.go`
- `crates/tooling/chio-conformance/verdict_matrix/drivers/k8s/driver_test.go` (the stand-in token is gone; the rest follows the driver ruling in section 9)

Delete. None is a guarded `regression_*.rs` file; the issue is cited for the record:

- `sdks/go/chio-go-http/chio_test.go` the query-transport case at line 547 #2054

## 8. Acceptance evidence

```
git grep -n 'chio_capability' -- sdks/go/chio-go-http/chio.go sdks/go/chio-go-http/helpers.go sdks/go/chio-go-http/sidecar.go
git grep -n 'capabilityIDFromToken' -- sdks/go
```
Each prints nothing.

```
git grep -c 'capabilities/present' -- sdks/go/chio-go-http/sidecar.go
```
Prints a count of at least 1. For the two drivers, the check follows the ruling in section 9.

```
git grep -n -E 'capabilityTokenFor|capability_token_for|"verified": *true' -- crates/tooling/chio-conformance/verdict_matrix/drivers/k8s/main.go crates/tooling/chio-conformance/verdict_matrix/drivers/lambda/src/lib.rs
```
Prints nothing.

No sample issues to a constant or all-zero key. Each example folder is searched on its own:

```
for d in examples/*/; do git grep -l -E '"00" \* 32|0{64}' -- "$d"; done
```
Prints exactly these four files, and no others (each is a negative fixture or a tamper test, not an issuance; [V] on `origin/main` at `2949907fc5`):

```
examples/chio-3vendor/fixtures/negative-cases.json
examples/chio-3vendor/fixtures/pheromone/negative-cases.json
examples/hello-receipt-verify/test_verify_artifacts.py
examples/postgres-job-swarm/qualify_resource.py
```
A new file in the list is read before merge; if it issues a capability, it is fixed, not added to the list.

```
git grep -n -E 'subjectPublicKey|subject_pk' -- examples/_shared/hello-http-common.sh examples/agent-commerce-network/orchestrate.py
bash -n examples/_shared/hello-http-common.sh examples/agent-commerce-network/smoke.sh
```
The first prints only lines that take the value from the `chio capability subject-key` output, none with a literal. The second exits 0.

End to end, on the lane: `examples/hello-chi/smoke.sh` and `examples/hello-trust-control/smoke.sh` exit 0, and `stat -f %Lp` (or `stat -c %a`) of `${STATE_DIR}/demo-subject.seed` in each run's artifact folder prints `600`. The seed's hex text appears in no file under that run's `logs` folder.

```
(cd sdks/go/chio-go-http && go test ./...)
(cd crates/tooling/chio-conformance/verdict_matrix/drivers/k8s && go test ./...)
cargo test -p chio-conformance
```
Each exits 0.

## 9. Unverified

- **Open, needs a ruling: drivers against a bare sidecar.** The a8a-6 commands present to an application origin; the k8s and lambda drivers (and a8a-3d's dotnet and jvm drivers, and the unowned TypeScript driver) talk only to the sidecar's `/chio/*` routes behind the evaluate credential, and have no issuer. Options: (a) a8a-6 gains a sidecar target (the `/chio/` paths, the `{caller, presentation}` wrapper, the evaluate credential from a file); (b) each driver runs an SDK middleware or `chio api protect` in front of the sidecar and presents through it; (c) every scenario that needs a capability stays `unsupported`. Until ruled, (c) applies.
- **Settled 2026-12-12: sample subject keys.** This card owns the shared helper and `agent-commerce-network/orchestrate.py`; the public key comes from `chio capability subject-key` (a8a-6). No command in `chio-cli` printed the public key of a seed file before: `src/cli/types.rs` and a search of `src/cli` for `public_key().to_hex()` beside `println!` and for `seed` options found only commands that embed a key inside signed output (for example `src/cli/chio/types/runtime.rs:13`, `sign-trust-input`).
- Each sibling script presents with a replay authority file that it must give its sidecar or proxy too. Where each script gets that descriptor was not read [U]; it is the same file the listener reads through `CHIO_DPOP_REPLAY_AUTHORITY_FILE` (a8a-6).
- `run_procurement_agent`'s signature beyond `capability_token` (`agents.py:57-79`) was not read [U].

- In each SDK file the lines returned by `git grep` for the header name, the query name and the capability-id helper were read, plus the class and function declarations and the client constructors. Function bodies were not read: where each framework lets a middleware answer a request itself, and how each client reports a non-2xx answer, are the worker's to confirm in the file.
- **Where a script or driver gets a proof.** From the commands of `a8a-6-cli-present.md`. That card was written from the a8i-2 and a8a cards, not from merged code; if a command name or option differs on the joint branch, the joint branch wins.
- The names `caller_proof_handle`, `/chio/proofs/present`, `/chio/proofs/authority`, the 24,576-byte limit and the `401` body are as written in a8i-2, which was not on `origin/main` when this card was written.
- Each example file in section 3 has exactly one line naming the header. The scripts were not read beyond those lines.
- Whether the k8s driver imports `chio-go-http` or has its own HTTP client, and whether it has its own `go.mod`, was not read.
- How the lambda driver crate is built and tested (workspace member or its own workspace) was not read; `cargo test -p chio-conformance` is the lane that runs the verdict matrix.
- `sdks/go/chio-go-http/types.go` is generated and is not edited.
- The k8s controller client is `sdks/k8s/controller/internal/chio/client.go`. It calls only control-class routes (`/v1/capabilities/mint`, `/v1/capabilities/release`, `/v1/receipts`) with the control token and sends no capability in a header, so it is not in this card. The controller stores the minted token in the pod annotation `chio.world/capability-token` and the admission webhook (`sdks/k8s/webhooks`) verifies it there; that carrier is outside this card and is reported to the plan steward.
- `examples/hello-openapi-sidecar/smoke.sh` was read only at the line naming the header; whether it runs sidecar mode or the direct proxy decides which presentation route it calls.
- Header hygiene: the facts in "Header hygiene" come from reading the lines cited and from a search of each source folder for logging calls by name. Whether a framework's own access log or tracing integration records request headers is outside the middleware and was not examined; the README must tell operators to keep `x-chio-capability` and `x-chio-proof-handle` out of access logs and traces.

## Applied by the plan steward's author (2026-12-12)

- Section 3, "Sample subject keys" (new): this card owns `examples/_shared/hello-http-common.sh` and `examples/agent-commerce-network/orchestrate.py` (with the `orchestrate.py` call in that folder's `smoke.sh`). The helper generates one subject seed per run at `${STATE_DIR}/demo-subject.seed` (mode 0600, never read by the shell or logged), issues to its public key from `chio capability subject-key`, and adds `present_demo_capability` and `prove_demo_request`, which pass `--subject-seed-file`. All eleven `hello-*` scripts that source the helper are listed with their owners.
- Section 3, "Conformance drivers": rewritten from a read of the drivers. They send an unsigned `{id, scopes}` stand-in with no subject, call no presentation route and claim `verified: true`. The stand-in and the claim are deleted; real presentation waits on a ruling (section 9).
- Section 3, "No SDK signs": names the third a8a-6 command.
- Section 5: the `subject-key` command, the helper's ownership, the overlap with `a8h-2-deploy-templates-evaluate-credential.md` on `hello-express/smoke.sh`, and the `agents.py` hand-off to `a8a-3b`.
- Section 7: the k8s driver test follows the ruling.
- Section 8: the driver acceptance grep is replaced; added the per-folder zero-key check, the helper checks and the seed-mode check.
- Section 9: the subject-key open item is settled; the driver item is open.
