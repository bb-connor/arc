# Chio HTTP Substrate Protocol

**Version:** 1.0
**Date:** 2026-04-14
**Status:** Normative

This document defines the HTTP substrate protocol for Chio. The HTTP substrate
enables Chio to protect arbitrary HTTP APIs by evaluating requests against policy,
signing receipts, and returning structured verdicts. It is the foundation that
all HTTP-layer SDKs, middleware crates, and sidecar deployments consume.

The keywords **MUST**, **SHOULD**, and **MAY** are normative in this document
(per RFC 2119).

---

## 1. Overview

The HTTP substrate introduces a sidecar evaluation model: a Chio kernel runs as
a local process and exposes an HTTP API on localhost. Language-specific middleware
(Express, Actix, Axum, etc.) intercepts incoming HTTP requests, constructs an
`ChioHttpRequest`, sends it to the sidecar, and enforces the returned verdict.

The substrate defines:

- A sidecar evaluation protocol (three evaluation endpoints, plus a
  capability presentation endpoint, Section 6.1)
- A typed request model (`ChioHttpRequest`) for policy evaluation
- A typed receipt model (`HttpReceipt`) for signed proof of evaluation
- Capability presentation by a handle bound to the caller's verified source
  (Section 6.1)
- Supporting types for caller identity, authentication, sessions, and verdicts
- A deterministic mapping from `HttpReceipt` to the core `ChioReceipt` type

## 2. Sidecar Evaluation Protocol

### 2.1 Transport

The sidecar **MUST** listen on `127.0.0.1:9090` by default. Implementations
**MAY** override the sidecar URL via:

1. An explicit configuration value (`sidecarUrl` in SDK config, or equivalent)
2. The `CHIO_SIDECAR_URL` environment variable

If both are set, the explicit configuration value takes precedence. If neither
is set, the default `http://127.0.0.1:9090` **MUST** be used.

All request and response bodies **MUST** use `Content-Type: application/json`.

### 2.2 Endpoints

The sidecar exposes these endpoints:

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/chio/evaluate` | POST | Evaluate an HTTP request against policy |
| `/chio/verify` | POST | Verify a receipt signature |
| `/chio/health` | GET | Sidecar health check |
| `/chio/capabilities/present` | POST | Present a capability token for a caller and receive a handle (Section 6.1) |
| `/chio/proofs/present` | POST | Present a subject proof and receive a proof handle (Section 6.1). `TODO(pq-code)`: card a8i-2, specified and not yet shipped |
| `/chio/proofs/authority` | GET | Return the proof replay authority (Section 6.1). `TODO(pq-code)`: card a8i-2, specified and not yet shipped |

### 2.3 POST /chio/evaluate

Evaluates an HTTP request against the loaded policy and returns a signed receipt.

**Request body:** `ChioHttpRequest` (see [Section 3.1](#31-archttprequest))

**Response body:** `EvaluateResponse`

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `verdict` | `Verdict` | MUST | The evaluation verdict |
| `receipt` | `HttpReceipt` | MUST | Signed receipt proving the evaluation |
| `evidence` | `GuardEvidence[]` | MUST | Per-guard evidence collected during evaluation |

**Status codes:**

- `200 OK`: Evaluation completed (regardless of verdict). The `verdict` field
  indicates whether the request was allowed or denied.
- `400 Bad Request`: The request body is malformed or missing required fields.
- `500 Internal Server Error`: The sidecar encountered an internal error during
  evaluation.

Implementations **MUST** return `200` for both allow and deny verdicts. The
HTTP status code of the sidecar response reflects the health of the evaluation
pipeline, not the policy outcome. The policy outcome is encoded in the `verdict`
field.

### 2.4 POST /chio/verify

Verifies the ML-DSA-87 signature on a previously issued `HttpReceipt`
(Section 4.3).

**Request body:** `HttpReceipt` (see [Section 4](#4-httpreceipt))

**Response body:**

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `valid` | `boolean` | MUST | Whether the receipt signature is valid |

**Status codes:**

- `200 OK`: Verification completed. The `valid` field indicates the result.
- `400 Bad Request`: The request body is malformed.

`valid: true` means the receipt is *signature-verified*
([CHIO-PQ-1.md](CHIO-PQ-1.md) section 12): the signature is valid over the
expected wrapper under a key the sidecar trusts for the Receipt role. It never
means *archive-verified*. A caller that needs an archive-verified result uses
the offline evidence-bundle verifier. `TODO(pq-code)`: decide whether the
response replaces the boolean `valid` with a `result` member naming the
verification result, as CHIO-PQ-1 section 12 requires of every API.

A receipt with a valid signature but an expired timestamp is still `valid: true`
from the verification endpoint's perspective. Temporal validity is the caller's
responsibility.

### 2.5 GET /chio/health

Returns the sidecar's health status.

**Response body:**

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `status` | `string` | MUST | One of `"healthy"`, `"degraded"`, or `"unhealthy"` |
| `version` | `string` | MUST | Sidecar version string |

**Status codes:**

- `200 OK`: Sidecar is healthy or degraded.
- `503 Service Unavailable`: Sidecar is unhealthy.

### 2.6 Timeout and Failure Behavior

SDKs **MUST** implement a configurable timeout for sidecar calls. The default
timeout **SHOULD** be 5000 milliseconds.

When the sidecar is unreachable or times out, SDKs **MUST** default to
**fail-closed** behavior (deny the request). SDKs **MAY** expose a
configuration option to override this to fail-open, but fail-closed **MUST**
be the default.

### 2.7 Sequence Diagram

```mermaid
sequenceDiagram
    participant Client as HTTP Client
    participant MW as Middleware / SDK
    participant Sidecar as Chio Sidecar (127.0.0.1:9090)
    participant Upstream as Upstream API

    Client->>MW: HTTP request
    MW->>MW: Extract caller identity, resolve route pattern
    MW->>Sidecar: POST /chio/evaluate (ChioHttpRequest)
    Sidecar->>Sidecar: Match route, evaluate guards, sign receipt
    Sidecar-->>MW: 200 { verdict, receipt, evidence }
    alt verdict = allow
        MW->>Upstream: Forward request
        Upstream-->>MW: Response
        MW-->>Client: Response + X-Chio-Receipt-Id header
    else verdict = deny
        MW-->>Client: 403 { error, message, receipt_id }
    end
```

```mermaid
sequenceDiagram
    participant Verifier
    participant Sidecar as Chio Sidecar (127.0.0.1:9090)

    Verifier->>Sidecar: POST /chio/verify (HttpReceipt)
    Sidecar->>Sidecar: Extract body, rebuild wrapper, verify ML-DSA-87 signature
    Sidecar-->>Verifier: 200 { valid: true/false }
```

## 3. Supporting Types

### 3.1 ChioHttpRequest

The protocol-agnostic HTTP request that Chio evaluates. This is the shared input
type for all HTTP substrate adapters (reverse proxy, framework middleware, and
sidecar alike).

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `request_id` | `string` | MUST | | Unique request identifier. UUIDv7 recommended. |
| `method` | `HttpMethod` | MUST | | HTTP method of the request |
| `route_pattern` | `string` | MUST | | Matched route pattern (e.g., `"/pets/{petId}"`). Used for policy matching. |
| `path` | `string` | MUST | | Actual request path (e.g., `"/pets/42"`) |
| `query` | `map<string, string>` | MAY | `{}` | Query parameters |
| `headers` | `map<string, string>` | MAY | `{}` | Selected request headers relevant to policy evaluation. Substrate adapters **MUST NOT** include raw auth credential headers. |
| `caller` | `CallerIdentity` | MUST | | Extracted caller identity |
| `body_hash` | `string` or `null` | MAY | `null` | SHA-256 hex hash of the request body. `null` for bodyless requests (GET, HEAD, OPTIONS). |
| `body_length` | `integer` | MAY | `0` | Content-Length of the request body in bytes |
| `session_id` | `string` or `null` | MAY | `null` | Session ID this request belongs to |
| `capability_id` | `string` or `null` | MAY | `null` | Capability token ID presented with this request |
| `timestamp` | `integer` | MUST | | Unix timestamp (seconds) when the request was received |

The capability token itself is never a member of `ChioHttpRequest` and never
travels in a request header. It is presented once at the capability
presentation endpoint (Section 6.1), and later requests name it by handle.
When the matched grant requires a DPoP proof (`chio.dpop_proof.v1`,
PROTOCOL.md section 5.3.1), the proof travels in the request body, never in
an HTTP header. It names the subject key by `agent_key_id`.
`TODO(pq-code)`: name the request member that carries the DPoP proof on
`/chio/evaluate` and on the direct proxy routes.

**Content hash computation:** The content hash that binds a request to its
receipt is computed as the SHA-256 hex digest of the canonical JSON (RFC 8785)
of the following binding object:

```json
{
  "body_hash": "<body_hash or null>",
  "method": "<HTTP method>",
  "path": "<actual path>",
  "query": { "<sorted query params>" },
  "route_pattern": "<route pattern>"
}
```

### 3.2 CallerIdentity

The identity of the caller as extracted from the HTTP request.

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `subject` | `string` | MUST | | Stable identifier for the caller (e.g., user ID, service account, agent ID) |
| `auth_method` | `AuthMethod` | MUST | | How the caller authenticated |
| `verified` | `boolean` | MUST | `false` | Whether this identity has been cryptographically verified (e.g., JWT signature checked, API key validated) |
| `tenant` | `string` or `null` | MAY | `null` | Tenant or organization the caller belongs to |
| `agent_id` | `string` or `null` | MAY | `null` | Agent identifier when the caller is an AI agent |

**Identity hash:** The `caller_identity_hash` in receipts is the SHA-256 hex
digest of the canonical JSON representation of the full `CallerIdentity` object.
This hash **MUST** be deterministic: the same identity **MUST** always produce
the same hash.

### 3.3 AuthMethod

A tagged union representing how the caller authenticated. The discriminator
field is `method`.

| Variant | Tag value | Fields | Description |
| --- | --- | --- | --- |
| Bearer | `"bearer"` | `token_hash: string` | Bearer token (JWT or opaque). `token_hash` is the SHA-256 hex hash of the raw token value. Implementations **MUST NOT** store or transmit raw tokens. |
| ApiKey | `"api_key"` | `key_name: string`, `key_hash: string` | API key. `key_name` is the header or query parameter name. `key_hash` is the SHA-256 hex hash of the key value. |
| Cookie | `"cookie"` | `cookie_name: string`, `cookie_hash: string` | Session cookie. `cookie_name` is the cookie name. `cookie_hash` is the SHA-256 hex hash of the cookie value. |
| MtlsCertificate | `"mtls_certificate"` | `subject_dn: string`, `fingerprint: string` | mTLS client certificate. `subject_dn` is the Subject DN. `fingerprint` is the SHA-256 fingerprint of the certificate. |
| Anonymous | `"anonymous"` | (none) | No authentication was presented. |

**Serialization:** The `AuthMethod` type uses internally tagged serialization
with `"method"` as the tag key and `snake_case` variant names.

Example (Bearer):

```json
{
  "method": "bearer",
  "token_hash": "a1b2c3d4e5f6..."
}
```

Example (Anonymous):

```json
{
  "method": "anonymous"
}
```

### 3.4 SessionContext

Per-session context carried through the Chio HTTP pipeline. A session groups
related requests from the same caller over a bounded time window.

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `session_id` | `string` | MUST | | Unique session identifier |
| `caller` | `CallerIdentity` | MUST | | Authenticated caller for this session |
| `created_at` | `integer` | MUST | | Unix timestamp (seconds) when the session was created |
| `expires_at` | `integer` or `null` | MAY | `null` | Unix timestamp (seconds) when the session expires. Guards **MAY** deny requests after this time. |
| `request_count` | `integer` | MAY | `0` | Number of requests evaluated in this session |
| `bytes_read` | `integer` | MAY | `0` | Cumulative bytes read by this session (for data-flow guards) |
| `bytes_written` | `integer` | MAY | `0` | Cumulative bytes written by this session (for data-flow guards) |
| `delegation_depth` | `integer` | MAY | `0` | Current delegation depth. `0` means direct caller. |
| `metadata` | `object` or `null` | MAY | `null` | Extensibility metadata |

### 3.5 Verdict

The verdict for an HTTP request evaluation. Uses internally tagged
serialization with `"verdict"` as the tag key and `snake_case` variant names.

| Variant | Tag value | Fields | Description |
| --- | --- | --- | --- |
| Allow | `"allow"` | (none) | Request is allowed. Proceed to upstream. |
| Deny | `"deny"` | `reason: string`, `guard: string`, `http_status: integer` | Request is denied. `reason` is human-readable. `guard` identifies the guard or policy rule that triggered the denial. `http_status` is the suggested HTTP status code (default `403`). |
| Cancel | `"cancel"` | `reason: string` | Evaluation was cancelled (e.g., timeout, circuit breaker). |
| Incomplete | `"incomplete"` | `reason: string` | Evaluation did not reach a terminal state. |

**Fail-closed semantics:** When the verdict is `cancel` or `incomplete`,
middleware **MUST** treat the request as denied. Only an explicit `allow`
verdict permits forwarding to the upstream API.

**Default deny status:** When deserializing a `deny` verdict without an
explicit `http_status` field, implementations **MUST** default to `403`.

Example (Allow):

```json
{ "verdict": "allow" }
```

Example (Deny):

```json
{
  "verdict": "deny",
  "reason": "side-effect route requires a capability token",
  "guard": "CapabilityGuard",
  "http_status": 403
}
```

### 3.6 HttpMethod

An enumeration of HTTP methods supported by the Chio HTTP substrate.
Serialized as uppercase strings.

| Value | Safe | Requires Capability |
| --- | --- | --- |
| `"GET"` | Yes | No |
| `"HEAD"` | Yes | No |
| `"OPTIONS"` | Yes | No |
| `"POST"` | No | Yes |
| `"PUT"` | No | Yes |
| `"PATCH"` | No | Yes |
| `"DELETE"` | No | Yes |

**Safe methods** (GET, HEAD, OPTIONS) are considered side-effect-free by
default and receive session-scoped allow verdicts. **Unsafe methods**
(POST, PUT, PATCH, DELETE) require an explicit capability grant.

### 3.7 GuardEvidence

Evidence from a single guard's evaluation during the request pipeline.

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `guard_name` | `string` | MUST | Name of the guard (e.g., `"CapabilityGuard"`, `"PolicyGuard"`) |
| `verdict` | `boolean` | MUST | Whether the guard passed (`true`) or denied (`false`) |
| `details` | `string` or `null` | MAY | Human-readable details about the guard's decision |

## 4. HttpReceipt

A signed receipt proving that an HTTP request was evaluated by the Chio kernel.
The receipt binds the request identity, route, method, verdict, and guard
evidence under an ML-DSA-87 signature from the kernel's Receipt-role key. The
signature covers the signing wrapper v2 under the registered schema id
`chio.http-receipt.v1` (PROTOCOL.md section 4.5,
[CHIO-PQ-1.md](CHIO-PQ-1.md) section 3).

### 4.1 Fields

| Field | Type | Required | Default | Signed | Description |
| --- | --- | --- | --- | --- | --- |
| `id` | `string` | MUST | | Yes | Content-addressed receipt ID. |
| `request_id` | `string` | MUST | | Yes | Unique request ID this receipt covers |
| `route_pattern` | `string` | MUST | | Yes | Matched route pattern (e.g., `"/pets/{petId}"`) |
| `method` | `HttpMethod` | MUST | | Yes | HTTP method of the evaluated request |
| `caller_identity_hash` | `string` | MUST | | Yes | SHA-256 hex hash of the caller identity |
| `session_id` | `string` or `null` | MAY | `null` | Yes | Session ID the request belonged to |
| `verdict` | `Verdict` | MUST | | Yes | The kernel's verdict |
| `receipt_kind` | `ReceiptKind` | MUST | | Yes | `mediated_decision` or `advisory_evaluation` |
| `boundary_class` | `BoundaryClass` | MUST | | Yes | `prevent` for a mediated decision; `advisory_only` for an observation |
| `observation_outcome` | `ObservationOutcome` | MAY | absent | Yes | `observed` for an advisory observation; absent for a mediated decision |
| `tool_origin` | `ToolOrigin` | MUST | | Yes | Effect execution origin |
| `redaction_mode` | `RedactionMode` | MUST | | Yes | `none`, `summary`, or `redacted` |
| `actor_chain` | `ActorRef[]` | MAY | `[]` | Yes | Actor attribution chain |
| `evidence` | `GuardEvidence[]` | MAY | `[]` | Yes | Per-guard evidence collected during evaluation |
| `response_status` | `integer` | MUST | | Yes | HTTP status Chio associated with the evaluation outcome at receipt-signing time. For deny receipts this is the concrete Chio error status; for allow receipts produced before proxy or app execution completes, it is evaluation-time status metadata rather than guaranteed downstream response evidence. |
| `timestamp` | `integer` | MUST | | Yes | Unix timestamp (seconds) when the receipt was created |
| `content_hash` | `string` | MUST | | Yes | SHA-256 hex hash binding the request content to this receipt |
| `policy_hash` | `string` | MUST | | Yes | SHA-256 hex hash of the policy that was applied |
| `trust_level` | `TrustLevel` | MUST | | Yes | `mediated` for a mediated decision; `advisory` for an observation |
| `capability_id` | `string` or `null` | MAY | `null` | Yes | Capability ID that was exercised, if any |
| `metadata` | JSON value | MAY | absent | Yes | Extensibility metadata |
| `signer` | `string` | MUST | | Yes | `KeyId` of the kernel's Receipt-role key (64 lowercase hex characters). The full key is never in the receipt |
| `signature` | `string` | MUST | | No | ML-DSA-87 signature over the signing wrapper under `chio.http-receipt.v1`, `sig1.` encoding (Section 4.4) |

`TODO(pq-code)`: confirm that the signer member is named `signer` (it is
`kernel_key` on `main`) at the wave-1 body freeze.

### 4.2 Signing

To produce a signed receipt:

1. Construct an `HttpReceiptBody` containing all fields from the table above
   **except** `signature`.
2. Validate the receipt's authority semantics. A mediated decision binds
   `receipt_kind: mediated_decision`, `boundary_class: prevent`,
   `trust_level: mediated`, and no observation outcome. An advisory observation
   binds `receipt_kind: advisory_evaluation`, `boundary_class: advisory_only`,
   `trust_level: advisory`, `observation_outcome: observed`,
   `tool_origin: host_executed_unmediated`, and an `incomplete` verdict.
3. Compute `id` as the lowercase SHA-256 hex digest of the canonical JSON body
   with the `id` field omitted.
4. Serialize the complete body, including its computed `id`, to canonical JSON
   (RFC 8785).
5. Build the 152-byte signing wrapper v2 over that canonical body under the
   schema id `chio.http-receipt.v1`, sign the wrapper with the kernel's
   Receipt-role ML-DSA-87 key, and attach the signature. The body's `signer`
   MUST be the `KeyId` of that key. No path signs the canonical bytes
   directly.

### 4.3 Verification

To verify a receipt:

1. Extract the body (all fields except `signature`).
2. Validate the authority semantics defined in Section 4.2.
3. Recompute the content-addressed `id` and require equality with the supplied
   identifier.
4. Serialize the body to canonical JSON (RFC 8785) and rebuild the signing
   wrapper v2 under `chio.http-receipt.v1`. The verifier takes the schema id
   from its own context, never from the receipt.
5. Resolve `signer` to a key trusted for the Receipt role: a pinned key, or a
   key enrolled for that role in the key directory at the receipt's anchored
   position. A key found only in an unsigned `keys` side table grants no
   trust (PROTOCOL.md section 4.5, key binding).
6. Verify the ML-DSA-87 `signature` over the wrapper under that key.

Metadata presence is signed: an omitted `metadata` field and an explicit JSON
`null` are distinct. Decoding MUST preserve this distinction for ID and signature
verification.

Implementations **MUST** verify the receipt before treating its content as
authoritative. Evidence consumers **MUST** establish signer trust through
their verification policy. Advisory observations do not authorize effects.

### 4.4 Cryptographic Representations

- `signer`: a `KeyId`, 64 lowercase hex characters. Pattern:
  `^[0-9a-f]{64}$`.
- `signature`: an ML-DSA-87 signature (4,627 bytes) as `sig1.` followed by
  base64url without padding, 6,175 characters including the label. Decoders
  check the label, then the exact length, then canonical base64url
  ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 6).
- The receipt carries no `algorithm` member and no full public key. A receipt
  that carries either fails strict decoding.

## 5. HttpReceipt to ChioReceipt Mapping

The `to_chio_receipt_with_keypair()` conversion maps an authenticated HTTP
receipt into a separately signed `ChioReceipt` for unified storage and
cross-surface querying. Both signatures MUST use the same Receipt-role key,
so the outer `signer` equals the embedded HTTP receipt's `signer`.

### 5.1 Field Mapping

| HttpReceipt field | ChioReceipt field | Transformation |
| --- | --- | --- |
| `id` | `metadata.chio_receipt_signing_nonce` | Binds the HTTP receipt ID; the outer receipt has its own content-addressed `id` |
| `timestamp` | `timestamp` | Copied directly |
| `capability_id` | `capability_id` | Unwrapped; defaults to empty string if `null` |
| (constant) | `tool_server` | Set to `"http"` |
| `method` + `route_pattern` | `tool_name` | Formatted as `"{method} {route_pattern}"` (e.g., `"GET /pets/{petId}"`) |
| `method`, `route_pattern`, `request_id` | `action.parameters` | JSON object: `{ "method": "<method>", "route": "<route_pattern>", "request_id": "<request_id>" }` |
| `method`, `route_pattern`, `request_id` | `action.parameter_hash` | SHA-256 of the canonical `action.parameters` object |
| `verdict` | `decision` | Converted for mediated decisions; absent for advisory observations |
| `receipt_kind`, `boundary_class`, `observation_outcome`, `tool_origin`, `redaction_mode`, `actor_chain`, `trust_level` | Corresponding fields | Copied directly |
| `content_hash` | `content_hash` | Binds the complete projection using the construction in Section 5.3 |
| `policy_hash` | `policy_hash` | Copied directly |
| `evidence` | `evidence` | Copied directly (same `GuardEvidence` type) |
| `metadata` | `metadata` | Object entries are retained; other present values are wrapped under `original_metadata` |
| Complete signed receipt | `metadata.chio_http_receipt_v1` | Retains every signed HTTP field and the HTTP signature |
| `signer` | `signer` | Copied directly (a `KeyId`) |
| Matching signing key | `signature` | Signs the core receipt independently |

### 5.2 Verdict to Decision Mapping

| Verdict variant | Decision variant |
| --- | --- |
| `allow` | `allow` |
| `deny { reason, guard, http_status }` | `deny { reason, guard }` (http_status is dropped) |
| `cancel { reason }` | `cancelled { reason }` |
| `incomplete { reason }` | `incomplete { reason }` |

### 5.3 Projection Construction and Verification

The producer constructs the mapped core body with the HTTP receipt's `id` and
request `content_hash`. It inserts the complete signed HTTP receipt under
`metadata.chio_http_receipt_v1`, hashes the canonical core body, and replaces
the core `content_hash` with that digest. Core receipt signing then binds the
HTTP `id` as `metadata.chio_receipt_signing_nonce`, computes the core receipt's
content-addressed `id`, and signs the core body with the matching kernel key.
The projected `tenant_id` is absent.

The top-level HTTP record and signing nonce use those exact values even when
the source metadata contains the same keys. The complete source metadata
remains bound inside the embedded HTTP receipt.

An evidence verifier **MUST** verify both signatures, require equal `signer`
key ids, and compare the complete canonical core body against this construction.
The comparison includes the embedded source, action, authority semantics,
metadata, content hash, signing nonce, and receipt ID. The verification policy
MUST trust the outer signer.

A core receipt with `tool_server: "http"` MUST carry the embedded HTTP record.
Any receipt carrying `metadata.chio_http_receipt_v1` MUST satisfy the same
projection contract. Missing or malformed evidence, invalid signatures,
unknown embedded fields, and projection differences cause verification to
fail.

## 6. Default Policy Semantics

The HTTP substrate defines default policy behavior based on HTTP method safety:

- **Safe methods** (GET, HEAD, OPTIONS): Session-scoped allow. These methods
  are considered side-effect-free and are permitted without an explicit
  capability token.
- **Unsafe methods** (POST, PUT, PATCH, DELETE): Deny by default. These methods
  require a capability. The caller presents the token once at
  `POST /v1/capabilities/present` and then sends the returned handle in the
  `X-Chio-Capability` request header (Section 6.1).

When a route is not matched in the loaded policy, the evaluator **MUST** fall
back to method-based default policy.

### 6.1 Capability Presentation

A capability token is about 25 KB at delegation depth 3
([CHIO-PQ-1.md](CHIO-PQ-1.md) section 17). It does not fit in an HTTP header,
and it **MUST NOT** travel in a header or a query string. This section
implements PROTOCOL.md section 5, "Capability Presentation", for the HTTP
substrate.

**Endpoint.** `POST /v1/capabilities/present` on the protected HTTP surface
(the Chio middleware or the direct proxy). The path is reserved: the
middleware answers it and never forwards it upstream.

**Request.** The request body is a JSON envelope with exactly two members:
`{"capability": <token object>, "caller_proof": "<proof>"}`. `capability`
holds the token object. `caller_proof` holds the subject proof for this
request, as base64url of the canonical proof. The server **MUST** refuse an
envelope with any other member. The envelope is capped at 128 KiB and the
token inside it at 64 KiB.

`TODO(pq-code)`: after the cutover, tokens carry key ids, and a cutover card
adds `keys` as a further member of the same envelope (card A8a). That later
shape is not current. Today the envelope has two members.

**Caller binding.** The handle is valid only for the verified source of the
caller that presented it. The binding is that verified source, and nothing
else:

- the mTLS peer certificate of the connection, or
- a proof of possession under the capability's subject key, verified by the
  HTTP authority on the presenting request. The proving key **MUST** equal
  the capability's `subject`. A handle bound this way requires a fresh proof
  on every request that uses it.

When both sources are present, the binding covers both. A bearer token, API
key, cookie or plain session is not a verified source and never binds a
handle. A caller
with no verified source **MUST** be refused, so a deployment with neither
mutual TLS nor proof of possession cannot present a capability. There is no
loopback or development exemption.

**Subject proofs.** A per-request subject proof **MUST NOT** travel in an
HTTP header. The client presents it in a request body and receives a proof
handle:

- `POST /v1/proofs/present` takes the body
  `{"caller_proof": "<base64url of the canonical proof>"}`.
- On success it answers `201` with
  `{"proof_handle": "prfh1.<64 lowercase hex>", "expires_at": <integer>}`.
  The proof handle is 70 characters.
- The proof handle is single use and lives at most 60 seconds. It is bound
  to the method, path, query and body digest of the request it covers.
- The next request carries that handle in the `x-chio-proof-handle` header.
  The proof itself stays in the body of the present request.
- A proof is accepted only for a capability that the same subject key has
  already presented to that process.
- `GET /v1/proofs/authority` is unauthenticated. It returns the
  `proof_replay_authority` value. It is deployment configuration and is not
  part of the present response. A client compares this value with its own
  configured value and refuses on any difference. A client never takes the
  value from this route.

In sidecar mode the routes are `POST /chio/proofs/present` and
`GET /chio/proofs/authority`, and the proof travels in the envelope body.

**Replicas.** Capability handles and proof handles are per process. For the
alpha, the sidecar **MUST** run as exactly one replica. `chio api protect`
**MUST** refuse to start with more than one declared replica until a
PostgreSQL handle store exists. Declaring fewer replicas than are actually
running allows proof replay. `TODO(pq-code)`: card a8n specifies the replica
check. It is specified and not built.

**Client commands.** Two CLI commands drive this flow. The group is
`capability` because `chio proof` already names bundle verification.

- `chio capability present --url <base> --token-file <path>
  --subject-seed-file <path> --replay-authority-file <path>` presents the
  token and prints the capability handle (`caph1.` plus 64 hex).
- `chio capability prove --url <request url> --method <METHOD>
  [--body-file <path>] --token-file <path> --subject-seed-file <path>
  --replay-authority-file <path>` presents one proof and prints a proof
  handle (`prfh1.` plus 64 hex, 70 characters).
- The replay authority may come from `CHIO_DPOP_REPLAY_AUTHORITY_FILE`
  instead of `--replay-authority-file`. It has no default, and the commands
  never fetch it.
- A script runs `prove` once, directly before each request. The request
  then sends `X-Chio-Capability: <capability handle>` and
  `x-chio-proof-handle: <proof handle>`.

`TODO(pq-code)`: cards a8a-6 and a8i-2 specify these routes and commands.
They are specified and not yet shipped.

**Processing.** Before it stores anything, the server **MUST** validate the
token as it validates a presented capability at evaluation: trusted issuer,
ML-DSA-87 signatures over the delegation chain, time bounds and revocation.
A token that fails is refused. On success the server:

1. Draws a handle of 32 random bytes from the operating system's random
   source. An entropy failure is an error, with no fallback source.
2. Stores only `SHA-256("chio.capability-handle.v1" || 0x00 || handle)`,
   together with the binding and the verified token. The raw handle is never
   stored and never logged.
3. Sets the handle's expiry to the smaller of the token's `expires_at` and
   the presentation time plus the configured handle lifetime. A token that
   has already expired gets no handle.

**Handle lifetime.** A handle lives at most 900 seconds. The configured
lifetime defaults to 900 seconds. An operator may lower it to as little as
30 seconds, but may not raise it. In `chio api protect` the configuration key
is `capability_handle_ttl_secs` and the environment variable is
`CHIO_CAPABILITY_HANDLE_TTL_SECS`. A value outside 30 to 900 stops the
sidecar at startup.

Presenting the same token twice yields two different handles. Presentation
signs no receipt. It performs no protected effect, and every later use of the
handle is receipted on the normal evaluation path.

**Response.** On success, `200` with `content-type: application/json` and
`cache-control: no-store`:

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `handle` | `string` | MUST | The capability handle, in its text form |
| `capability_id` | `string` | MUST | The `id` of the presented token |
| `expires_at` | `integer` | MUST | Unix timestamp (seconds) when the handle expires |

The handle's text form is the label `caph1.` followed by the 32 handle bytes
as 64 lowercase hex characters, 70 characters in all. For example:
`caph1.3f9a6c0e2b7d41f8a5c3e9d0b6f2a4c87e1d5b9f3a0c6e2d8b4f7a1c5e9d3b60`. A
server **MUST** treat any other value as malformed, including a bare
64-hex-character value, so a SHA-256 content hash never parses as a handle.

**Errors.** Every error answer has `content-type: application/json` and
`cache-control: no-store`. The rejection reason is logged and is not echoed
in the body.

| Condition | Status | Body |
| --- | --- | --- |
| Method is not `POST` | 405 | `{"error":"method_not_allowed"}` |
| Envelope larger than 128 KiB, or token larger than 64 KiB | 413 | `{"error":"capability_presentation_too_large"}` |
| Body empty, not UTF-8, or not an envelope with exactly the `capability` and `caller_proof` members | 400 | `{"error":"capability_presentation_malformed"}` |
| No verified source, or the proving key is not the capability's `subject` | 401 | `{"error":"capability_presentation_unauthenticated"}` |
| Token refused (issuer, signature, time or revocation) | 403 | `{"error":"capability_presentation_rejected"}` |
| Caller holds too many live handles | 429 | `{"error":"capability_presentation_quota"}` |
| Handle store full, entropy failure, store, clock or revocation lookup failure | 503 | `{"error":"capability_presentation_unavailable"}` |

**Use.** A request names its capability by sending the handle in the
`X-Chio-Capability` header. The server resolves the handle by its hash and
compares the stored binding with the caller's verified source in constant
time.

- A missing, expired or foreign-bound handle is unknown. All three yield the
  same denial, so the answer is not an oracle.
- A content hash, a token id or token JSON in `X-Chio-Capability` **MUST** be
  denied. The evaluator never treats the header value as a token.
- Expiry, revocation, issuer status and scope are checked again on every use.
  A handle caches the token bytes and nothing else. It never caches
  authority.
- A capability **MUST NOT** be read from a query parameter. A
  `chio_capability` query parameter is an ordinary parameter: it is hashed
  and forwarded like any other and never read as a capability.
- A content hash of a token may identify the token in evidence. It never
  authorises a request.

**Sidecar relay.** In sidecar deployments the SDK middleware relays the
presentation to `POST /chio/capabilities/present`. The request body is a JSON
object with exactly two members: `caller`, the `CallerIdentity` the
middleware verified, and `capability`, the token JSON as a string. The route
is an evaluate-class route: it requires the sidecar evaluate credential, and
it also requires a verified source for `caller`. A caller with no verified
source is answered `401`. Responses and errors follow the tables above. On
`/chio/evaluate`, the middleware passes the handle it received, and the
sidecar resolves it for the same `caller`. `TODO(pq-code)`: confirm the relay
member names and the `ChioHttpRequest` member that carries the handle
(cards A8a-2 and A8h).

Native and framed transports carry the token in the request message itself
and do not use handles (WIRE_PROTOCOL.md section 2.4).

## 7. Error Handling

### 7.1 Sidecar Error Codes

SDKs **MUST** use the following error codes when communicating sidecar failures
to callers:

| Code | Meaning |
| --- | --- |
| `chio_access_denied` | The request was denied by policy |
| `chio_sidecar_unreachable` | The sidecar process is not reachable |
| `chio_evaluation_failed` | The sidecar returned a non-200 status |
| `chio_invalid_receipt` | Receipt verification failed |
| `chio_timeout` | The sidecar did not respond within the timeout |

### 7.2 Structured Error Response

When middleware denies a request, the response body **SHOULD** be a structured
JSON object:

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `error` | `string` | MUST | Error code from the table above |
| `message` | `string` | MUST | Human-readable error message |
| `receipt_id` | `string` or `null` | MAY | Receipt ID for the denied evaluation |
| `suggestion` | `string` or `null` | MAY | Actionable suggestion for the caller |

## 8. Schemas and Conformance

Versioned HTTP substrate schemas live under:

- `spec/schemas/chio-http/v1/`

Normative requirements:

- Schema files in that directory are the machine-readable contract for the
  HTTP substrate types.
- Implementations **MUST** serialize all HTTP substrate types in a form
  accepted by those schemas.
- Schema validation **SHOULD** be exercised against live Rust serialization,
  not handwritten examples alone.

The schema files are:

| File | Described type |
| --- | --- |
| `http-receipt.schema.json` | `HttpReceipt` |
| `chio-http-request.schema.json` | `ChioHttpRequest` |
| `caller-identity.schema.json` | `CallerIdentity` with `AuthMethod` |
| `verdict.schema.json` | `Verdict` |
| `evaluate-request.schema.json` | POST `/chio/evaluate` request body (alias for `ChioHttpRequest`) |
| `evaluate-response.schema.json` | POST `/chio/evaluate` response body (`EvaluateResponse`) |
