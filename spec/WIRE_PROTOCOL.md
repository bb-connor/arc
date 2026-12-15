# Chio Wire Protocol

**Version:** 1.0  
**Date:** 2026-04-13  
**Status:** Normative shipped surface

This document defines the shipped Chio wire protocol tightly enough for an
independent implementation. It is narrower than [PROTOCOL.md](PROTOCOL.md),
which remains the repository-wide profile. The paired threat model and
transport-security requirements live in [SECURITY.md](SECURITY.md).

## 1. Surface Model

Chio ships four cooperating protocol surfaces:

| Surface | Transport | Purpose |
| --- | --- | --- |
| Native Chio transport | Length-prefixed canonical JSON | Direct agent-to-kernel messaging |
| Hosted MCP edge | JSON-RPC over HTTP POST plus SSE | Remote session admission and MCP-compatible runtime traffic |
| Trust-control lifecycle APIs | JSON over HTTP | Capability issuance, delegated issuance, receipt lookup, and revocation |
| HTTP substrate | JSON over HTTP (localhost sidecar) | Evaluation and receipt signing for arbitrary HTTP API requests (see [Section 7](#7-http-substrate-surface)) |

The native Chio transport does **not** define a session-initialization message.
Initialization in the shipped stack happens on the hosted MCP surface. Native
direct peers are expected to obtain capability material out of band and then
begin sending `AgentMessage` frames immediately.

The keywords **MUST**, **SHOULD**, and **MAY** are normative in this document.

## 2. Native Chio Transport

### 2.1 Framing

Each native Chio frame is encoded as:

```text
+----------------------+---------------------------+
| 4-byte length prefix | canonical JSON payload    |
+----------------------+---------------------------+
```

Normative rules:

- The length prefix **MUST** be an unsigned 32-bit integer in big-endian byte
  order.
- The length value **MUST** count only the payload bytes that follow the
  prefix.
- The payload **MUST** be canonical JSON as produced by RFC 8785-style
  canonicalization.
- The maximum permitted payload length is `16,777,216` bytes (`16 MiB`).
- A sender **MUST NOT** emit a larger frame.
- A receiver **MUST** reject any frame whose advertised length exceeds that
  maximum.

Example: a payload length of `256` bytes is encoded as
`00 00 01 00`.

### 2.2 Sender Requirements

- Senders **MUST** serialize native messages as canonical JSON before writing
  the frame.
- Senders **MUST** emit exactly one top-level JSON object per frame.
- Senders **MUST** use the discriminators and field names defined in
  [Section 2.4](#24-native-message-catalog).

### 2.3 Receiver Behavior And Error Recovery

Native receiver behavior is defined by the shipped transport implementation in
`crates/kernel/chio-kernel/src/transport.rs`.

- If EOF occurs before the 4-byte prefix is fully read, the receiver
  **MUST** treat the connection as closed and deliver no partial message.
- If EOF occurs after the prefix but before the full payload is read, the
  receiver **MUST** treat the connection as closed and deliver no partial
  message.
- If the advertised length is greater than `16 MiB`, the receiver
  **MUST** reject the frame as `message_too_large`.
- If the payload is not valid JSON for the expected message family, the
  receiver **MUST** reject the frame as a deserialization failure.

Recovery rules:

- Chio defines no in-band resynchronization marker for the native framed lane.
- After `connection_closed`, `message_too_large`, or deserialization failure,
  an implementation **SHOULD** close the current transport and establish a new
  connection before continuing.
- Serialization failure on send is terminal for the attempted message; no
  partial frame is defined.

### 2.4 Native Message Catalog

The native message catalog is defined by:

- `crates/core/chio-core-types/src/message.rs`
- `crates/kernel/chio-kernel/src/transport.rs`

#### 2.4.1 AgentMessage

All agent-to-kernel frames are JSON objects with a `type` discriminator.

| `type` | Required fields | Meaning |
| --- | --- | --- |
| `tool_call_request` | `id`, `capability_token`, `server_id`, `tool`, `params` | Invoke one tool under one signed capability |
| `list_capabilities` | none | Ask the kernel for the caller's currently valid capabilities |
| `heartbeat` | none | Liveness probe |

`tool_call_request` fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | Correlation identifier echoed by kernel responses |
| `capability_token` | `CapabilityToken` object | Signed authority for this call |
| `server_id` | string | Target tool server identifier |
| `tool` | string | Tool name within the target server |
| `params` | JSON value | Tool arguments |
| `governed_intent` | optional `GovernedTransactionIntent` | Governed operation being authorized |
| `approval_token` | optional `GovernedApprovalToken` | Single approval, exclusive with nonempty `approval_tokens` |
| `approval_tokens` | optional array of `GovernedApprovalToken` | Collected votes, requiring the exact threshold proposal |
| `threshold_approval_proposal` | optional `ThresholdApprovalProposal` | Returned proposal, requiring at least one collected vote |
| `supplemental_authorization` | optional opaque authorization object | Kernel-verified authorization extension |
| `execution_nonce` | optional `SignedExecutionNonce` | Exact preflight retry token in supported execution-nonce profiles |
| `dpop_proof` | optional `DpopProof` | Subject-signed `chio.dpop_proof.v1` invocation proof with required replay authority, verified before dispatch; required when the matched grant sets `dpop_required` |

#### 2.4.2 KernelMessage

All kernel-to-agent frames are JSON objects with a `type` discriminator.

| `type` | Required fields | Meaning |
| --- | --- | --- |
| `tool_call_chunk` | `id`, `chunk_index`, `data` | Streaming chunk emitted before the final response |
| `tool_call_response` | `id`, `result`, `receipt` | Execution result, approval wait or failure plus signed receipt |
| `capability_list` | `capabilities` | Reply to `list_capabilities` |
| `capability_revoked` | `id` | Notification that a capability identifier is no longer valid |
| `heartbeat` | none | Liveness reply |

`tool_call_chunk` fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | Parent request identifier |
| `chunk_index` | integer | Zero-based arrival index |
| `data` | JSON value | Stream payload |

`tool_call_response` fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | Parent request identifier |
| `result` | `ToolCallResult` object | Execution status or non-terminal approval wait |
| `receipt` | `ChioReceipt` object | Signed receipt for the evaluated action |
| `execution_nonce` | optional `SignedExecutionNonce` | Exact retry token for a supported execution preflight; absent for approval waits |

`capability_list` fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `capabilities` | array of `CapabilityToken` | Capabilities currently considered valid |

`capability_revoked` fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | Revoked capability identifier |

#### 2.4.3 ToolCallResult

`KernelMessage.tool_call_response.result` is a tagged object with a `status`
discriminator.

| `status` | Required fields | Meaning |
| --- | --- | --- |
| `ok` | `value` | Tool completed and returned a value |
| `stream_complete` | `total_chunks` | Tool completed after streaming chunks |
| `pending_approval` | `proposal` | Execution is waiting for approvals of this exact signed threshold proposal |
| `cancelled` | `reason`, `chunks_received` | Explicit cancellation |
| `incomplete` | `reason`, `chunks_received` | Non-terminal interruption or upstream truncation |
| `err` | `error` | Denial or failure |

`pending_approval` is not execution success, a terminal denial, or execution
authority. Its `proposal` is the complete signed `ThresholdApprovalProposal`
committed by the receipt's content hash. Senders **MUST** preserve the proposal
without changing its signed fields or signature. The response,
receipt and proposal request identifiers **MUST** match. A pending response
**MUST NOT** carry an execution nonce or emit tool-output chunks.

An agent retries the original request, preserving its `id`, capability, server,
tool, parameters and governed intent, and adding the returned proposal as
`threshold_approval_proposal` plus its collected `approval_tokens`. It **MUST NOT**
start a replacement request merely because approval is pending. The kernel
independently revalidates authority, policy, expiry and votes before dispatch.
Receiving or parsing a proposal does not authenticate current policy authority;
collectors and receivers still need their configured trust anchors and original
authenticated request context.

Peers that do not support `pending_approval` must reject that unknown status;
they **MUST NOT** reinterpret it as `ok` or retry execution without approvals.
This addition does not alter the encoding of existing result variants.

#### 2.4.4 ToolCallError

`ToolCallResult.status = "err"` carries a tagged `error` object with a `code`
discriminator.

| `code` | Required fields | Meaning |
| --- | --- | --- |
| `capability_denied` | `detail` string | Capability was malformed, invalid, or bound to the wrong subject |
| `capability_expired` | none | Capability is outside its validity window |
| `capability_revoked` | none | Capability identifier is revoked |
| `policy_denied` | `detail.guard`, `detail.reason` | A policy guard denied the action |
| `tool_server_error` | `detail` string | Upstream tool server failed |
| `internal_error` | `detail` string | Kernel-side internal failure |

### 2.5 Signed Artifact Requirements

Nested signed Chio artifacts appear directly on the native wire, including:

- `CapabilityToken`
- `ChioReceipt`
- `ThresholdApprovalProposal` and `GovernedApprovalToken`
- `SignedExecutionNonce`

Normative requirements:

- Implementations **MUST** preserve all fields on those nested objects exactly
  as received.
- A native sender **MUST NOT** rewrite or recanonicalize nested signed object
  fields prior to forwarding.
- Receivers **SHOULD** verify signatures before treating capability or receipt
  content as authoritative.

Signature and key forms:

- Every `signature` member is an ML-DSA-87 (FIPS 204) signature with an empty
  context string. It is written as `sig1.` followed by the unpadded base64url
  encoding of the 4627 signature bytes.
- The signature covers a 152-byte signing wrapper: the 24 bytes
  `chio.signing-wrapper.v2` followed by a zero byte, then the SHA-512 digest of
  the artifact's schema id, then the SHA-512 digest of the canonical JSON of
  the signed body.
- Signed artifacts name a signer by key id. They never embed the signer's
  public key. A key id is 64 lowercase hex characters: the SHA-256 digest of
  `chio.key-id.v1`, a zero byte, `pk1`, a zero byte and the 2592-byte public
  key.
- A receiver resolves a key id only through keys that it has pinned for the
  artifact's authority role. It **MUST** reject an unknown key id or a key that
  is pinned for a different role.
- A `SignedExecutionNonce` names no signer. The receiver verifies it under the
  pinned key of the kernel that issued it.
- Public keys outside signed artifacts, such as `subjectPublicKey` in section
  4.1, are written as `pk1.` followed by the unpadded base64url encoding of the
  2592 key bytes.

## 3. Hosted MCP HTTP Session Transport

The hosted edge is implemented by `chio mcp serve-http` in
`crates/products/chio-cli/src/remote_mcp/http_service.rs`.

### 3.1 Endpoint Shape

- `POST /mcp` carries JSON-RPC requests and notifications.
- `GET /mcp` is the notification replay/live stream.
- `DELETE /mcp` terminates an existing session.

Session headers:

- `MCP-Session-Id`
- `MCP-Protocol-Version`

Initialization rules:

- An `initialize` request **MUST** be sent to `POST /mcp`.
- An `initialize` request **MUST** be a JSON-RPC request and therefore
  include an `id`.
- An `initialize` request **MUST NOT** include `MCP-Session-Id`.
- A successful initialize response **MUST** return an SSE stream and include
  `MCP-Session-Id` on the HTTP response.
- After successful initialize, the client **MUST** send
  `notifications/initialized` before relying on ready-state operations.

Established-session rules:

- Non-initialize requests **MUST** include `MCP-Session-Id`.
- If the session has a bound protocol version and the client sends
  `MCP-Protocol-Version`, that header **MUST** match the stored session value.
- POST requests **MUST** use `Content-Type: application/json`.
- GET notification streams **MUST** include `MCP-Session-Id`.
- Ready-state methods such as `tools/list` and `tools/call` **MUST** not run
  until the session has received `notifications/initialized`.

### 3.2 Notification Stream And Replay

- At most one active GET notification stream is allowed per session.
- Notification replay uses the `Last-Event-ID` request header.
- Event identifiers are encoded as `{session_id}-{sequence}`.
- Replay requests outside the retained event window fail with `409 Conflict`.
- Event sequences are monotonic across a session restore. A restored session
  starts above every sequence an earlier incarnation issued, so a cursor from
  before the restore fails with `409 Conflict` instead of naming a new event.
- After a `409 Conflict` on `Last-Event-ID`, a client **MUST** re-list every
  catalog it uses, re-read every resource it is subscribed to, and reconnect
  without `Last-Event-ID`. Its resource subscriptions persist, so it does not
  subscribe again.
- Standard resource subscriptions survive a server restart. Each one is
  re-authorized against the capability that granted it before the session is
  served, and the session receives one `notifications/resources/updated` per
  subscribed resource after the restart. If any subscription fails
  re-authorization, or its authority lapses later, the session ends instead of
  continuing without it.
- Hosted deployments that reuse one upstream owner across multiple sessions
  **MUST** keep late notifications and task handles scoped to the originating
  session. They **MUST NOT** fan out unattributed notifications or allow a
  different session to act on a foreign task id.

### 3.3 Hosted Session Lifecycle

Hosted sessions move through these states:

- `initializing`
- `ready`
- `draining`
- `deleted`
- `expired`
- `closed`

Rules:

- Requests against `draining`, `deleted`, `expired`, or `closed` sessions
  **MUST** not silently resume prior state.
- Clients encountering those terminal states **MUST** re-run initialization.
- A dispatched request whose terminal response does not arrive within the
  deployment's request response deadline receives a JSON-RPC error (`-32603`)
  stating that its effect is uncertain, and its session closes. Requests
  queued behind it on that session fail without dispatch. Clients **MUST NOT**
  treat that error as proof that the effect did not occur.

### 3.3.1 Retrying A Broken POST

A `tools/call` whose POST breaks before its response arrives has an unknown
outcome at the client. `_meta.chioRequestId` names the call's request identity
and binds it to one admission operation.

- On a session with a session credential, a retry with the same
  `chioRequestId` returns the original call's persisted outcome and never
  dispatches the tool again. If that outcome could not be persisted, the call
  stays fenced and the retry is refused with `409 Conflict`.
- On a durable session without a session credential, a retry with the same
  `chioRequestId` never dispatches the tool again. It is refused, as a
  duplicate request lineage in the same session and as a conflict with the
  retained admission operation from another session. The refusal is not
  evidence that the effect did not occur; the original call's signed receipt
  is its outcome record.
- A request without `chioRequestId` receives a fresh request identity, so a
  retry dispatches the tool again.
- A client that needs retry safety for a side-effecting tool **MUST** send
  `_meta.chioRequestId`. Without one, a client **MUST** treat a broken POST as
  outcome unknown and **MUST NOT** retry it blindly.

### 3.4 Version Negotiation

The machine-readable negotiation artifact for the shipped stack is:

- `spec/versions/chio-protocol-negotiation.v1.json`

Hosted MCP negotiation rules:

- The edge serves two external MCP revisions: `2025-11-25` through the
  `initialize` handshake and `2026-07-28` through per-request metadata.
- A request whose `params._meta["io.modelcontextprotocol/protocolVersion"]`
  names `2026-07-28` is served without a session. Any other value in that
  field **MUST** be refused with JSON-RPC `-32022` whose `data` carries
  `supported` (every served revision) and `requested`; over HTTP the status is
  `400`. `server/discover` returns the same `supportedVersions` list.
- On HTTP, a stateless request **MUST** carry `MCP-Protocol-Version`,
  `Mcp-Method` and, for `tools/call`, `resources/read` and `prompts/get`,
  `Mcp-Name`, each equal to the body. A missing or mismatched header is
  refused with `400` and JSON-RPC `-32020`.
- `initialize` selects `2025-11-25`. Clients **MAY** send
  `initialize.params.protocolVersion`; when it names another revision the
  server answers with `2025-11-25` and the client decides whether to
  continue. A non-string `protocolVersion` is rejected with JSON-RPC
  `-32600` plus a structured Chio protocol error descriptor in
  `error.data.chioError`.
- The selected version is echoed in `result.protocolVersion` and exposed again
  under `result.capabilities.experimental.chioProtocol.selectedProtocolVersion`.
- A session opened by one revision refuses requests made under the other.

### 3.5 Model Metadata Admission

- Hosted `tools/call` requests **MAY** carry model metadata under
  `_meta.chioModelMetadata`. Every Chio member of `_meta` carries the `chio`
  prefix; the hosted edge refuses the unprefixed name (for example
  `_meta.modelMetadata`) with JSON-RPC error `-32602`.
- The hosted edge normalizes that payload into Chio request `model_metadata`.
- Caller-supplied metadata **MUST** be treated as `asserted` provenance at
  admission time even if the caller marks it `verified`.
- Receipts and downstream exports **MUST** preserve the effective provenance
  class instead of silently upgrading caller assertions into verified runtime
  truth.

Native Chio direct transport versioning rules:

- Native Chio framed transport is currently `chio-wire-v1`.
- Native direct peers do not negotiate in-band today; compatibility is an
  exact-match, out-of-band requirement.
- Because no in-band downgrade exists, incompatible native peers **MUST**
  close or reset the transport instead of attempting best-effort interop.

## 4. Trust-Control Capability Lifecycle

The trust-control service is implemented by `chio trust serve`.

### 4.1 Capability Issuance

Endpoint:

- `POST /v1/capabilities/issue`

Request body:

| Field | Type | Meaning |
| --- | --- | --- |
| `subjectPublicKey` | string | ML-DSA-87 subject public key in `pk1.` text form |
| `scope` | `ChioScope` | Capability scope to issue |
| `ttlSeconds` | integer | Requested lifetime |
| `runtimeAttestation` | object, optional | Attestation evidence used by issuance policy |

Success response:

| Field | Type | Meaning |
| --- | --- | --- |
| `capability` | `CapabilityToken` | Signed issued capability |

### 4.2 Federated / Delegated Issuance

Endpoint:

- `POST /v1/federation/capabilities/issue`

Delegation-relevant request fields:

| Field | Meaning |
| --- | --- |
| `presentation` | Passport presentation proving federated subject identity |
| `expectedChallenge` | Challenge the presentation must satisfy |
| `capability` | Requested issued capability body |
| `delegationPolicy` | Optional signed ceiling for delegated issuance |
| `upstreamCapabilityId` | Optional imported parent capability anchor for multi-hop lineage |

Success response fields relevant to delegation:

| Field | Meaning |
| --- | --- |
| `capability` | Newly issued child capability |
| `delegationAnchorCapabilityId` | Optional lineage anchor persisted by trust-control |
| `subjectPublicKey` | Resolved subject key used for issuance |

Normative delegation rules from the shipped service:

- If `upstreamCapabilityId` is supplied, the request **MUST** also carry a
  delegation policy bound to that exact parent capability id.
- If a delegation policy is supplied, the requested child capability
  **MUST NOT** exceed the policy ceiling.
- The trust-control service **MUST** reject untrusted delegation-policy
  signers.

### 4.3 Receipt Query

Endpoint:

- `GET /v1/receipts/query`

Supported query parameters:

- `capabilityId`
- `toolServer`
- `toolName`
- `outcome`
- `since`
- `until`
- `minCost`
- `maxCost`
- `costCurrency`
- `cursor`
- `limit`
- `agentSubject`

`minCost` and `maxCost` are unsigned 64-bit minor-unit values. Supplying either
requires `costCurrency` as exactly three uppercase ASCII letters. When both
bounds are present, `minCost` must not exceed `maxCost`.

`limit` is clamped to 1 through 200 and defaults to 50. `cursor` is
forward-only: a page returns receipts with `seq` greater than `cursor`, in
ascending `seq` order.

Response body:

| Field | Type | Meaning |
| --- | --- | --- |
| `snapshot` | object, optional | Authenticated snapshot version that answered the request |
| `totalCount` | integer | Receipts matching the filters in that version |
| `nextCursor` | integer or null | Cursor for the next page; `null` when no page follows |
| `receipts` | array | Receipt rows serialized as JSON values |

`snapshot` object:

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | Opaque version identifier, informational only |
| `throughEntrySeq` | unsigned 64-bit integer | Every claim-log entry at or below this sequence is included, and none above it |
| `checkpointSeq` | unsigned 64-bit integer or null | Newest verified receipt checkpoint in this version; `null` before the first checkpoint. Entries above its range are authenticated by signature only |
| `observedAt` | integer, Unix milliseconds | Observation time of the newest receipt log head this version fully covers (the as-of time) |
| `recertifiedAt` | integer, Unix milliseconds | Completion time of the last full authentication of the whole history |

The same `snapshot` object appears on `GET /v1/agents/{subject_key}/receipts`
(same body as above) and on `GET /v1/receipts/tools`, including its
`receiptId` point read.

Snapshot rules:

- A server that answers receipt reads from an authenticated query snapshot
  **MUST** include `snapshot` on every successful response of those three
  routes. Clients **MUST** treat an absent `snapshot` as unknown provenance.
- `snapshot.id` **MUST NOT** be accepted as a request parameter and is never a
  cursor. There is no version-pinned pagination; each page is answered by the
  version current at that request.
- `receipts` and `totalCount` **MUST** come from the same version.
  `totalCount` is exact for that version and **MAY** change between pages.
- Every returned receipt **MUST** be re-read, signature-verified and bound to
  the leaf the snapshot authenticated, in the request that returns it. A
  mismatch **MUST** fail the request with `receipt_query_snapshot_invalid`.
- Answers have as-of semantics. The whole history is authenticated when the
  snapshot is built and again by recertification passes, scheduled no sooner
  than one recertification interval (1 hour by default) after the previous
  pass started; an active pass or contention can delay them further. A change
  to a stored receipt that no response returns is detected only by a later
  pass, so the delay is at least on the order of the interval, can grow under
  load, and has no fixed wall-clock bound. No answer reflects the change in
  the meantime.
- A page **MAY** hold fewer than `limit` receipts while `nextCursor` is
  non-null; it stops before the receipt that would exceed 16 MiB of stored
  receipt JSON. A page always carries at least one receipt, so a single
  receipt larger than 16 MiB, up to the 128 MiB per-receipt limit, is returned
  alone. Clients **MUST** continue until `nextCursor` is `null`.
- A page waits up to 2 seconds for the snapshot to reach the receipt log head
  read at request start, and is otherwise served only from a version that
  covered an observed head within the last 30 seconds. A point read that finds
  no receipt **MUST** reach that head; it has no staleness allowance.

Snapshot errors use the body `{"error": string, "code": string}`. Every other
error keeps the body `{"error": string}`. `Retry-After` is an integer number
of seconds.

| `code` | HTTP status | `Retry-After` | Client action |
| --- | --- | --- | --- |
| `receipt_query_snapshot_building` | 503 | 5 | retry |
| `receipt_query_snapshot_stale` | 503 | 2 | retry |
| `receipt_query_busy` | 503 | 1 | retry |
| `receipt_query_snapshot_unavailable` | 503 | absent | do not retry; resource outcome |
| `receipt_query_snapshot_invalid` | 500 | absent | do not retry; integrity failure |
| `receipt_query_work_budget_exhausted` | 422 | absent | do not retry; narrow the query |
| `receipt_query_export_refused` | 422 | absent | do not retry; export metadata requires operator action |

Clients **MAY** retry only the three retryable codes, after `Retry-After`, and
**MUST NOT** automatically retry any other snapshot code or a `503` without
one of them.

Admission has two non-queued layers, and either refusing returns
`receipt_query_busy`:

1. the trust-control HTTP read lane, whose permit is taken before the work
   enters the blocking thread pool and is held until that work stops, even if
   the request is cancelled;
2. the snapshot service's own read permit, which bounds every consumer of the
   snapshot, including non-HTTP callers.

`POST /v1/evidence/export` selects from the authenticated snapshot and returns
its watermark. Its separate single non-queued HTTP permit covers the export
through response finalization and refuses a concurrent export with
`receipt_query_busy`; the snapshot service also applies its own read admission.
Legacy mutable receipt tables and transport-ineligible lineage or publication
metadata **MUST** refuse the export with `receipt_query_export_refused` without
invalidating otherwise authenticated receipt queries. A mismatch or deletion of
captured unsigned attribution for any selected capability **MUST** instead
invalidate that snapshot with `receipt_query_snapshot_invalid`, before any
capability lineage is bounded, decoded or refused.
SQLite resource failures remain operational snapshot errors, not metadata
refusals. Local operator exports retain their separate full-history contract.

### 4.4 Revocation

Endpoint:

- `POST /v1/revocations`

Request body:

Members are snake_case and unknown members are refused.

| Field | Type | Meaning |
| --- | --- | --- |
| `capability_id` | string | Capability identifier to revoke |
| `reason` | string | One of `operator_request`, `credential_compromise`, `principal_offboarded`, `tenant_offboarded`, `policy_withdrawn`, `incident_response` |

Success response:

| Field | Type | Meaning |
| --- | --- | --- |
| `entry` | `chio.revocation-entry.v1` | The stored entry; the first write's `revoked_at` and `reason` stand |
| `newly_revoked` | boolean | Whether this call recorded the entry |
| `roots_matched` | integer | Capabilities the target names that stand revoked after the call |
| `roots_revoked` | integer | How many of those this call marked revoked |

`GET /v1/revocations?capability_id=<id>` reports one capability as
`{capability_id, revoked, entry_id}`. Without `capability_id`,
`GET /v1/revocations?after=<seq>&limit=<n>&kind=<kind>` pages the entries as
`{entries: [{entry_seq, entry}], next_after, head}`; a capability check takes no
page members.

## 5. Error Taxonomy

The machine-readable error registry for the shipped stack is:

- `spec/errors/chio-error-registry.v1.json`

Registry guarantees:

- every Chio error entry has a unique numeric code
- every entry names one category
- every entry is marked `transient: true|false`
- every entry carries explicit retry guidance

The current registry categories are:

- `protocol`
- `auth`
- `capability`
- `guard`
- `budget`
- `tool`
- `internal`

Surface mapping rules:

- Native Chio `ToolCallError` discriminators map deterministically to registry
  entries such as `capability_denied`, `capability_expired`,
  `capability_revoked`, `policy_denied`, `tool_server_error`, and
  `internal_error`.
- Hosted MCP initialize-time protocol rejection communicates the numeric Chio
  protocol code under JSON-RPC `error.data.chioError.code`.
- Trust-control remains HTTP-status-driven, but registry codes define the
  stable cross-surface classification and retry semantics for future
  conformance and SDK work.

## 6. Sequence Diagrams

### 6.1 Hosted Initialization

```mermaid
sequenceDiagram
    participant Client
    participant Edge as chio mcp serve-http
    participant Session as Hosted Session

    Client->>Edge: POST /mcp initialize (JSON-RPC request, no MCP-Session-Id)
    Edge->>Session: spawn session
    Session-->>Edge: initialize result
    Edge-->>Client: SSE initialize response + MCP-Session-Id header
    Client->>Edge: POST /mcp notifications/initialized + MCP-Session-Id
    opt live notifications
        Client->>Edge: GET /mcp + MCP-Session-Id
        Edge-->>Client: SSE notifications
    end
```

### 6.2 Capability Issuance

```mermaid
sequenceDiagram
    participant Caller
    participant Trust as chio trust serve
    participant Authority as Capability Authority

    Caller->>Trust: POST /v1/capabilities/issue
    Trust->>Authority: issue capability for subject + scope + ttl
    Authority-->>Trust: CapabilityToken
    Trust-->>Caller: 200 { capability }
```

### 6.3 Delegated Issuance

```mermaid
sequenceDiagram
    participant Caller
    participant Trust as chio trust serve
    participant Store as Receipt/Lineage Store
    participant Authority as Capability Authority

    Caller->>Trust: POST /v1/federation/capabilities/issue
    Trust->>Trust: verify passport presentation and challenge
    Trust->>Trust: validate delegationPolicy and upstreamCapabilityId
    opt multi-hop lineage
        Trust->>Store: resolve imported upstream capability snapshot
    end
    Trust->>Authority: issue child capability
    Authority-->>Trust: CapabilityToken
    opt delegated issuance
        Trust->>Store: persist delegation anchor + child snapshot
    end
    Trust-->>Caller: 200 { capability, delegationAnchorCapabilityId? }
```

### 6.4 Native Tool Invocation With Receipt

```mermaid
sequenceDiagram
    participant Agent
    participant Kernel
    participant Tool as Tool Server

    Agent->>Kernel: tool_call_request
    Kernel->>Kernel: validate capability + policy
    Kernel->>Tool: invoke tool
    loop optional streaming
        Tool-->>Kernel: stream chunk
        Kernel-->>Agent: tool_call_chunk
    end
    Tool-->>Kernel: terminal output or failure
    Kernel->>Kernel: sign ChioReceipt
    Kernel-->>Agent: tool_call_response { result, receipt }
```

### 6.5 Revocation Propagation

```mermaid
sequenceDiagram
    participant Operator
    participant Trust as chio trust serve
    participant Store as Revocation Store
    participant Kernel
    participant Agent

    Operator->>Trust: POST /v1/revocations { capability_id, reason }
    Trust->>Store: record the capability_id entry
    Trust-->>Operator: { entry, newly_revoked, roots_matched, roots_revoked }
    Kernel->>Store: consult revocation state on next use
    alt proactive notification
        Kernel-->>Agent: capability_revoked
    else next attempted invocation
        Agent->>Kernel: tool_call_request
        Kernel-->>Agent: tool_call_response { status: err, code: capability_revoked, receipt }
    end
```

### 6.6 Error Handling

```mermaid
sequenceDiagram
    participant Sender
    participant Receiver

    alt oversized frame
        Sender->>Receiver: length prefix > 16 MiB
        Receiver-->>Sender: reject frame as message_too_large
        Receiver->>Receiver: close/reset transport
    else truncated frame
        Sender->>Receiver: partial prefix or partial payload
        Receiver-->>Sender: connection_closed
        Receiver->>Receiver: discard partial message
    else policy denial
        Sender->>Receiver: tool_call_request
        Receiver-->>Sender: tool_call_response { status: err, code: policy_denied, receipt }
    end
```

## 7. HTTP Substrate Surface

The HTTP substrate is a fourth cooperating protocol surface alongside the
native Chio transport (Section 2), the hosted MCP edge (Section 3), and the
trust-control lifecycle APIs (Section 4). It enables Chio to evaluate and
sign receipts for arbitrary HTTP API requests, not only agent-protocol
traffic.

The normative specification for the HTTP substrate lives in
[`spec/HTTP-SUBSTRATE.md`](HTTP-SUBSTRATE.md). That document defines the
sidecar evaluation protocol, the typed request and receipt models, and the
deterministic mapping from `HttpReceipt` to the core `ChioReceipt` type.

### 7.1 Sidecar Evaluation Protocol

The HTTP substrate uses a sidecar model. An Chio kernel runs as a local
process and exposes three HTTP endpoints on localhost:

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/chio/evaluate` | POST | Evaluate an HTTP request against loaded policy |
| `/chio/verify` | POST | Verify a receipt signature |
| `/chio/health` | GET | Sidecar health check |

Language-specific middleware (chio-tower for Rust, chio-spring-boot for JVM,
ChioMiddleware for .NET, and the Python/TypeScript/Go substrate SDKs)
intercepts incoming HTTP requests, constructs an `ChioHttpRequest`, sends it
to `POST /chio/evaluate`, and enforces the returned verdict.

### 7.2 Relationship to Language SDKs

All language-specific SDKs consume this surface. They are thin HTTP clients
over the sidecar evaluation protocol, not independent policy engines. The
kernel remains the single trust anchor for capability validation, guard
evaluation, and receipt signing.

Platform-level SDK documentation lives in `docs/sdk/PLATFORM.md`.

## 8. Schemas And Conformance

Versioned native message schemas live under:

- `spec/schemas/chio-wire/v1/agent/`
- `spec/schemas/chio-wire/v1/kernel/`
- `spec/schemas/chio-wire/v1/result/`
- `spec/schemas/chio-wire/v1/error/`

Normative requirements:

- Schema files in that directory are the machine-readable contract for the
  native Chio message families.
- Implementations **MUST** continue to serialize the native message variants in
  a form accepted by those schemas.
- Schema validation **MUST** be exercised against live Rust serialization,
  not handwritten examples alone.

The shipped validation harness for this document is
`crates/core/chio-core-types/tests/wire_protocol_schema.rs`.
