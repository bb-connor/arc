# A8j: cluster peer credential moves from headers into a signed request envelope

Tags: **[V]** read on arc `origin/main` at `2949907fc5`. **[U]** not read, or a design choice the author must confirm against the code.

## 1. Goal

Every trust-control cluster peer request is a `POST` whose body is one bounded envelope: the peer authentication fields, the signature and the exact inner request bytes. The only peer header left is `x-chio-cluster-node-id`; the five `x-chio-cluster-auth-*` headers and the code that reads them are gone, and a request that still sends one is refused. The signature scheme, schema id, signed payload shape, key type and replay rules do not change: this card moves the credential, nothing else.

Why now: at wave 1 the signature text grows from 128 hex characters to 6,175 characters (`sig1.`). A header of that size sits at or over common proxy and server header limits. A body has an explicit cap that this card sets.

## 2. Branch

`pq/a8j`, from `main`.

## 3. Files and crates

All paths are under arc. `C` = `crates/platform/chio-control-plane/src/trust_control`.

### The envelope (design the author implements)

A peer request is:

```
POST <path>?<query>
content-type: application/json
x-chio-cluster-node-id: <sender node id>

{"nodeId":"<sender node id>","issuedAt":<i64>,"nonce":"<64 lowercase hex>","term":<u64 or null>,"signature":"<hex>","body":"<base64url, no padding, of the inner request bytes>"}
```

- The envelope is JSON with exactly these six members. Decode it from the original bytes through `chio_core::canonical::UntrustedJsonText::from_wire(bytes, cap)` and `decode_signed` (the pair `json_ingress.rs` already uses [V]) into a `#[serde(deny_unknown_fields)]` struct, so a duplicate key, an unknown member or a missing member refuses. `term` is required and may be `null`.
- `body` is the inner request bytes, base64url without padding (`base64` 0.22 is already a dependency, `Cargo.toml:99` [V]). An inner request without a body carries `"body":""`.
- The signed payload is unchanged: `peer_signature_payload` (`caller_credentials.rs:1383-1400` [V]) over `{scheme, deployment, recipient, nodeId, method, path, query, bodySha256, nonce, issuedAt, term}`. `bodySha256` is the SHA-256 of the decoded inner bytes, computed by each side. The receiver never re-serialises the inner request: it hashes the decoded bytes and hands those same bytes to the handler.
- `method`, `path` and `query` are not envelope members. The receiver takes them from the request line, as today (`route_authorization.rs:511-516` [V]), so the signature binds the request that was actually routed. `method` is always `POST` after this card. `deployment` and `recipient` come from the receiver's own configuration, as today.
- `signature` is `Signature::to_hex()` of `keypair.sign_wrapped(CLUSTER_PEER_SIGNATURE_SCHEME, &payload)`, as today (`caller_credentials.rs:1436-1455` [V]).
- No claimed body digest travels any more. The `x-chio-cluster-auth-body-sha256` comparison and `PeerAuthError::BodyMismatch` are deleted; changed inner bytes fail the signature (`BadSignature`).

Caps:

| Constant | Value | Where | Meaning |
|---|---|---|---|
| `PEER_ENVELOPE_MAX_BYTES` (new) | `96 * 1024` = 98,304 bytes | `route_authorization.rs` | Largest request body a peer route reads. One byte over refuses with 413 before any parsing. |
| `PEER_ROUTE_MAX_BODY_BYTES` (kept, `route_authorization.rs:633` [V]) | `64 * 1024` = 65,536 bytes | same | Largest decoded inner body. Checked after base64 decoding, before signature verification. Over refuses with 413. |

Arithmetic for the envelope cap: 65,536 inner bytes are 87,382 base64 characters; that leaves 10,922 bytes for the other five members. At wave 1 the signature is 6,175 characters, which leaves about 4,700 bytes for node id, nonce, numbers and JSON syntax. The cap therefore does not change at the cutover.

Receiver order of checks (each refuses with its own error; nothing later runs after a refusal):

1. An `Authorization` header: `CallerCredentialOnPeerRoute` (today, `route_authorization.rs:524-529` [V]).
2. Any of the five deleted header names present: new `PeerAuthError::HeaderCredentialRefused`, status 401.
3. `x-chio-cluster-node-id` missing, repeated or not UTF-8: `Unauthenticated`. Not pinned, or this node has no cluster identity: `BadSignature` (as `precheck` today, `caller_credentials.rs:1023-1029` [V]).
4. Read at most `PEER_ENVELOPE_MAX_BYTES`. More: 413 `cluster peer request envelope exceeds its bound`.
5. Decode the envelope. Any failure, a nonce that fails `is_lowercase_hex_32`, a signature that fails `Signature::from_hex`, or `body` that is not canonical unpadded base64url: `Unauthenticated`.
6. Envelope `nodeId` not byte-equal to the header value: new `PeerAuthError::NodeIdMismatch`, status 401.
7. Decoded inner body longer than `PEER_ROUTE_MAX_BODY_BYTES`: 413.
8. Today's `verify` steps 2 and 4 to 6 unchanged (`caller_credentials.rs:1031-1110` [V]): signature under the pinned key, freshness window and restart floor, scope, nonce single use and high-water mark.
9. On success the middleware replaces the request body with the decoded inner bytes, sets `content-length` to their length, and runs the next layer. `json_ingress::validate` and the handler see only the inner request.

### `chio-control-plane` (source)

| File | Change |
|---|---|
| `C/caller_credentials.rs` | Delete `CLUSTER_AUTH_BODY_SHA256_HEADER` (:52) and `CLUSTER_AUTH_NONCE_HEADER` (:56) and the four header imports (:25-26; keep `CLUSTER_NODE_ID_HEADER`) [V]. Delete `struct PeerHeaders` and `PeerHeaders::parse` (:1117-1160) [V]. Add `PeerEnvelope` (the six members above; `Serialize` and `Deserialize`, `deny_unknown_fields`, `rename_all = "camelCase"`) with `PeerEnvelope::decode(bytes: &[u8]) -> Result<(Self, Vec<u8>), PeerAuthError>` returning the parsed envelope and the decoded inner bytes. `ClusterPeers::precheck(headers)` (:1023) keeps its name and now does checks 2 and 3. `ClusterPeers::verify` (:1050) takes `header_node_id: &str, envelope: &PeerEnvelope, request: &PeerRequestTarget<'_>, now_secs, required_scope, nonces`; it does check 6, then the existing steps; delete the claimed-digest comparison. Rewrite the doc comment list on `verify` (:1031-1049) to the order above. `PeerRequestSignature` (:1405) is deleted; `sign_cluster_peer_request` (:1423) is renamed `seal_cluster_peer_request` and returns `Result<Vec<u8>, TrustAccessError>`: the serialised envelope bytes. `TrustAccess::sign_peer_request` (:544) is renamed `seal_peer_request` and returns `(String, Vec<u8>)`: the node id for the header and the envelope bytes. `PeerAuthError` (:1457-1520): delete `BodyMismatch`; add `HeaderCredentialRefused` ("cluster peer authentication headers are not accepted") and `NodeIdMismatch` ("cluster peer node id header does not match the signed envelope"), both 401 in `status()`. `PeerRequestTarget` (:1366), `PeerAddressing`, `peer_signature_payload`, `PeerNonceCache`, the freshness constants (:38, :48) and `CLUSTER_PEER_SIGNATURE_SCHEME` (:33) are untouched. |
| `C/route_authorization.rs` | Route table :214-223 [V]: the nine `Get` peer rows become `Post` (list below). Imports :24-25: drop the two deleted constants. `authorize` (:430) and `authorize_peer` (:495): replace the `headers, body` pair for the peer arm with the parsed envelope and inner bytes. `authorize_route` (:640-680): for a peer row run `precheck_peer`, read with `axum::body::to_bytes(body, PEER_ENVELOPE_MAX_BYTES)`, decode, apply check 7, authorize, then forward the inner bytes and fix `content-length`. Update the 413 message and the doc comments at :631-632 and :635-637. Add `pub const PEER_ENVELOPE_MAX_BYTES`. `carries_peer_authentication` (:575-586): it must still refuse a caller-route request that presents peer material. Replace the six constants with `CLUSTER_NODE_ID_HEADER` plus a private `const REFUSED_PEER_HEADERS: [&str; 5]` holding the five literal names (`x-chio-cluster-auth-issued-at`, `x-chio-cluster-auth-signature`, `x-chio-cluster-auth-term`, `x-chio-cluster-auth-nonce`, `x-chio-cluster-auth-body-sha256`). This list exists only to refuse; `precheck` uses the same list for check 2 (export it `pub(crate)` from whichever of the two files the author prefers, once). |
| `C/service_types/paths.rs` | Delete `CLUSTER_AUTH_ISSUED_AT_HEADER`, `CLUSTER_AUTH_SIGNATURE_HEADER`, `CLUSTER_AUTH_TERM_HEADER` (:162-164). Keep `CLUSTER_NODE_ID_HEADER` (:161) [V]. |
| `C/service_types.rs` | Re-export list :75-76 [V]: drop the three deleted names. |
| `C/service_runtime/router.rs` | `build_internal_router` (:668-715) [V]: nine `get(..)` become `post(..)`. `INTERNAL_CLUSTER_PARTITION_PATH` is already `post`. `INTERNAL_ADMISSION_AUTHORITY_PATH` is not a peer route and does not change. Layer order does not change. |
| `C/service_runtime/client/auth.rs` | `build_internal_get_request` (:9-56) [V] is replaced by `build_internal_peer_request(&self, client, url, request_path, inner_body: &[u8], term) -> Result<(ureq::Request, Vec<u8>), CliError>`: split path and query as today, `PeerRequestTarget { method: "POST", path, query, body: inner_body }`, nonce from `rand_core::OsRng` as today, `seal_peer_request`, then `client.post(url)` with `content-type: application/json` and `x-chio-cluster-node-id`; the caller sends the returned envelope bytes. The six `.set(..)` calls (:46-55) become two. Fix the doc comment (:7-8). |
| `C/service_runtime/client/transport.rs` | `request_internal_get_json` (:236-272) [V] is renamed `request_internal_peer_json`; line 256 calls the new builder with an empty inner body and line 257 becomes `request.send_bytes(&envelope)`. The wrappers at :11 and :28 are renamed `peer_internal_json` and `peer_internal_json_with_query` [U: their current names are `get_internal_json` and `get_internal_json_with_query`, taken from the callers in `cluster.rs`; the definitions were not read]. Response handling, endpoint order and `MAX_PEER_RESPONSE_BYTES` do not change. |
| `C/service_runtime/client/cluster.rs` | Nine call sites (:17, :23, :28, :33, :40, :47, :54, :61, :68) [V] take the renamed wrappers. No other change. |

Peer routes that change method, all on the internal listener (`route_authorization.rs:214-223`, `service_types/paths.rs:150-160`) [V]:

| Constant | Path | Handler | Before | After |
|---|---|---|---|---|
| `INTERNAL_AUTHORITY_SNAPSHOT_PATH` | `/v1/internal/authority/snapshot` | `cluster/snapshots.rs:48` | GET | POST |
| `INTERNAL_AUTHORITY_STATUS_PATH` | `/v1/internal/authority/status` | `cluster/snapshots.rs:30` | GET | POST |
| `INTERNAL_BUDGETS_DELTA_PATH` | `/v1/internal/budgets/delta` | `cluster/deltas.rs:153` | GET | POST |
| `INTERNAL_CLUSTER_SNAPSHOT_PATH` | `/v1/internal/cluster/snapshot` | `cluster/snapshots.rs:9` | GET | POST |
| `INTERNAL_CLUSTER_STATUS_PATH` | `/v1/internal/cluster/status` | `cluster/consensus.rs:3` | GET | POST |
| `INTERNAL_LINEAGE_DELTA_PATH` | `/v1/internal/lineage/delta` | `cluster/deltas.rs:231` | GET | POST |
| `INTERNAL_CHILD_RECEIPTS_DELTA_PATH` | `/v1/internal/receipts/children/delta` | `cluster/deltas.rs:121` | GET | POST |
| `INTERNAL_TOOL_RECEIPTS_DELTA_PATH` | `/v1/internal/receipts/tools/delta` | `cluster/deltas.rs:89` | GET | POST |
| `INTERNAL_REVOCATIONS_DELTA_PATH` | `/v1/internal/revocations/delta` | `cluster/deltas.rs:32` | GET | POST |
| `INTERNAL_CLUSTER_PARTITION_PATH` | `/v1/internal/cluster/partition` | `cluster/partition.rs:3` | POST | POST (body now inside the envelope) |

The delta handlers read their cursor with `Query<..>` (`cluster/deltas.rs:34` [V]); the query stays on the URL and stays signed, so the ten handler files do not change. A `GET` to any of the nine paths now answers 405 through `serves_path` (`route_authorization.rs:421-427, 440-444` [V]).

Client call sites: there is exactly one request builder (`client/auth.rs:9`), one caller of it (`client/transport.rs:256`) and nine users of that path (`client/cluster.rs`) [V: `git grep` for `build_internal_get_request`, `request_internal_get_json`, `sign_peer_request` and the header constants over `crates/platform/chio-control-plane/src`]. No client under `src` sends the partition `POST` [V: the only non-test references to `INTERNAL_CLUSTER_PARTITION_PATH` are the route table, the router and `json_ingress.rs:123`].

### `chio-control-plane` (tests in the crate)

| File | Change |
|---|---|
| `C/caller_credentials_tests.rs` | 19 lines use the header constants [V]. Port every peer test to build an envelope with `seal_cluster_peer_request` and call the new `verify`. The golden payload test at :1752 keeps its expected bytes (the payload did not change); only how the test obtains the signature changes. New tests in section 7. |
| `C/route_authorization_tests.rs` | 5 lines use the header constants; `RouteCredential::Peer => CLUSTER_PEER_SIGNATURE_SCHEME` at :975 stays [V]. Port the peer-route cases to envelopes and `POST`. New tests in section 7. |
| `C/service_runtime/router_tests.rs` | :1121-1138 reference `INTERNAL_CLUSTER_STATUS_PATH` in a route-rule case [V the lines exist; U what method they assert]. Change `GET` to `POST` there if asserted. |
| `C/cluster_and_reports_tests/authority_replication.rs` | The stub peer server at :28-44 and the assertion `headers.starts_with("GET {INTERNAL_AUTHORITY_SNAPSHOT_PATH} ")` at :265 [V] become `POST`. |
| `C/cluster_and_reports_tests/authority_sync_isolation.rs` | The stub router at :151-162 [V] uses `get(..)`; change to `post(..)`. |

### `chio-cli` (tests only)

| File | Change |
|---|---|
| `crates/products/chio-cli/tests/trust_cluster/peer_identity.rs` | `signed_internal_headers` (:71-112) [V] becomes `signed_internal_request(base_url, sender, path, query, inner_body, term) -> (Vec<(&'static str, String)>, Vec<u8>)`: the node id header (plus `content-type`) and the envelope bytes from `seal_cluster_peer_request`. Imports :3-4 follow. |
| `crates/products/chio-cli/tests/trust_cluster.rs` | Delete the three local `CLUSTER_AUTH_*` constants (:47-49; keep :46) [V]. The three users of `signed_internal_headers` and the requests at :252, :268, :1748-1768 become `POST` with an envelope. The case at :1765-1768 that sends `x-chio-cluster-auth-signature: deadbeef` is kept and now asserts the header-credential refusal (401). |

### Docs and inventory

| File | Change |
|---|---|
| `docs/reference/TRUST_CONTROL_ACCESS.md` | Section "Cluster peer authentication" (:137-156) [V]: say every peer request is a `POST` whose body is the envelope, list the six members, both caps, that only `x-chio-cluster-node-id` is a header and must equal the envelope `nodeId`, and that a request carrying any `x-chio-cluster-auth-*` header is refused. The list of signed fields and the replay paragraphs stay. Change "an altered body" wording only if needed; it is still refused. |
| `spec/PROTOCOL.md` | Section 9.2 (:5211-5217) [V]: add the same transport statement in normative form (`MUST` be a `POST`; the receiver `MUST` refuse an envelope over 98,304 bytes before parsing, a header and envelope node id mismatch, and any `x-chio-cluster-auth-*` header). The freshness text does not change. |
| `docs/security/http-ingress-contracts.json` | Entry for `handle_internal_cluster_partition` (:483-495) [V]: rewrite `authentication` to describe the envelope (98,304-byte envelope cap, 65,536-byte inner cap, node id header equals envelope node id). `max_bytes`, `reader`, `method` and `route` stay. Then refresh the pinned digest of `build_internal_router` (:1691-1694) [V] with `python3 scripts/check-trust-boundaries.py --refresh-ingress-digests` (`scripts/check-trust-boundaries.py:485-499` [V]); this card authorises that one regeneration (ruled 2026-12-11: every PR on `main` must leave main's checkers green). The worker pastes the diff of this file into the PR text. The refresh must change only the `build_internal_router` hash; the only other change in the file is the `authentication` text above. If any other digest moves, stop and report. |

No file under `deploy/` names any of the six headers or a `/v1/internal/` peer path [V: `git grep` over `deploy`, `.github`, `config`, `scripts`, `examples`]. Under `sdks/` the only hits are the generated schema-id lists (`sdks/go/chio-go/invariants/signed_artifact_schemas_gen.go`, `sdks/python/chio-py/src/chio/invariants/_generated_signed_artifact_schemas.py`, `sdks/typescript/chio-ts/src/invariants/_generated/signed_artifact_schemas.ts`), which name the schema id, not the headers, and do not change [V]. `docs/superpowers/plans/2026-10-20-m1-item2-committed-receipts.md` is a dated plan and is left alone.

File count: 18 (8 source, 5 crate tests, 2 `chio-cli` tests, 3 docs and inventory).

## 4. Plan corrections that apply

- Master plan section 2a decisions: pure PQ, no hybrid, no compatibility. This card ships no dual reader: the header path is deleted in the same commit that adds the envelope.
- chio-lead ruling of 2026-12-11 on the cluster peer header trace: the credential moves into a signed request envelope as a Phase A card; only the node id stays a header; peer `GET` routes become `POST`.
- `AuthorityRole` is closed at 28 and includes `ClusterPeer`. This card does not add, rename or use a role; roles arrive with the keyset work (`w1b`).
- Master plan section 3 sizes (`sig1.` is 6,175 characters) are the reason for the caps in section 3 above.

## 5. Dependencies and overlaps

Must merge first: none. The card starts from `main` and needs nothing from `pq/a1a` or `pq/a2`.

| Other card | Shared files | Owner and order |
|---|---|---|
| `a7h-ureq3-direct-users.md` | `C/service_runtime/client/auth.rs`, `C/service_runtime/client/transport.rs` | a8j merges first; a7h rebases. After the rebase a7h's row for `auth.rs` covers `build_internal_peer_request` (two `.header(..)` calls, a request with a body), and its row for `transport.rs` covers `send_bytes` becoming the ureq 3 `send(..)`. a7h's "must not change" line about request methods, headers and bodies of the trust-control client then refers to the state after a8j. |
| `a1a-delete-floors-features.md` | none (it edits `router_tests/recovery_rpc_tests/retained_requests.rs`, a different file) | no order. |
| `a2-route-signers.md` | none (`caller_credentials.rs` is not in A2) | no order. `seal_cluster_peer_request` keeps `&Keypair`. |
| Wave 1 keyset and wrapper v2 | `C/caller_credentials.rs` | Wave work later changes the signature text inside the envelope and the pinned key type. It must not move the credential back into headers. |

`Cargo.lock` does not change (no new dependency) and no workspace `.rs` file is added or removed, so the lockfile-pin rule in `cards/README.md` does not fire. If the author adds a new `.rs` file instead of editing the existing ones, that rule applies and all three pins move on this branch.

## 6. Must not change

- **The scheme.** Still Ed25519 and wrapper v1 on `main`. `CLUSTER_PEER_SIGNATURE_SCHEME` and the schema id `chio.cluster.peer-signature.v1`, the signed payload members and their canonical JSON, `spec/schemas/chio-wire/v1/trust-control/cluster-peer-request-body.schema.json`, the two captured examples under `spec/schemas/signed-artifact-examples/chio.cluster.peer-signature.v1/`, `spec/schemas/registry.json`, `spec/schemas/signed-artifact-schemas.json`, `spec/wire-schemas.lock`, `tests/bindings/vectors/signing/wrapper/v1.json` and the three generated SDK schema lists. The captured examples show `"method": "GET"`; they are examples of the payload shape and stay as they are.
- **The role.** `ClusterPeer`; no role or keyset code in this card.
- **Replay protection.** Single-use 32-byte nonce per `(node id, nonce)`, `CLUSTER_PEER_SIGNATURE_MAX_AGE_SECS = 60`, `CLUSTER_PEER_SIGNATURE_MAX_LEAD_SECS = 5`, the per-peer durable high-water mark and restart floor, the 65,536-entry nonce cache and its per-peer quota, `--cluster-peer-replay-db`, `SqliteClusterPeerReplayStore`, and every 503 path.
- Peer pinning (`[[cluster.peers]]`), scopes, the deployment and recipient checks, and that an unpinned node id refuses exactly as a bad signature does.
- Paths, query parameters, response bodies and handler code of the ten peer routes. Response size limits of the client.
- `INTERNAL_ADMISSION_AUTHORITY_PATH` and every caller-credential route. `x-chio-forwarded-authority-term` (`report_validation.rs:189`) is a different header and is untouched.
- `json_ingress.rs`: the partition row (`:123`) and its 1 MiB contract stay; the effective bound on that route remains the 64 KiB inner cap.
- No compatibility switch, no config flag, no second accepted form.

## 7. Tests

Add in `C/caller_credentials_tests.rs` (unit, against `ClusterPeers::verify` and `PeerEnvelope::decode`):

| Name | Asserts |
|---|---|
| `peer_envelope_round_trips_and_verifies` | A sealed envelope for a pinned peer verifies; the returned inner bytes equal the bytes sealed. |
| `peer_envelope_tampered_inner_bytes_refuse_as_bad_signature` | Flip one byte of the decoded body, re-encode, keep the signature: `BadSignature` (ruled 2026-12-11: there is no separate body-mismatch error). |
| `peer_envelope_node_id_mismatch_refuses` | Header names pinned peer A, envelope `nodeId` is pinned peer B (signed by B): `NodeIdMismatch`. Also the reverse. |
| `peer_envelope_unknown_node_refuses` | Header and envelope name an unpinned node: `BadSignature`. |
| `peer_envelope_replayed_nonce_refuses` | The same envelope twice: second is `ReplayedNonce`. |
| `peer_envelope_stale_issued_at_refuses` | `issuedAt` 61 seconds behind: `Stale`. |
| `peer_envelope_future_issued_at_refuses` | `issuedAt` 6 seconds ahead: `Stale`. 5 seconds ahead is accepted. |
| `peer_envelope_wrong_term_refuses` | Sealed with term 7, envelope edited to term 8 (and to `null`): `BadSignature`. |
| `peer_envelope_wrong_method_path_or_query_refuses` | Sealed for one path and query, verified against another target, and against `method: "GET"`: `BadSignature`. |
| `peer_envelope_rejects_unknown_duplicate_and_missing_members` | Extra member, duplicated `nonce`, missing `term`: `Unauthenticated`. |
| `peer_envelope_rejects_padded_or_standard_base64_body` | `body` with `=` padding or `+`/`/`: `Unauthenticated`. |

Add in `C/route_authorization_tests.rs` (through `authorize_route` on an internal router):

| Name | Asserts |
|---|---|
| `peer_route_envelope_at_cap_is_read_and_one_byte_over_is_413` | A body of exactly 98,304 bytes is read and reaches parsing (it refuses there, not with 413); 98,305 bytes answers 413 and the nonce cache is untouched. |
| `peer_route_inner_body_over_64k_is_413` | A well-formed envelope whose decoded body is 65,537 bytes: 413. |
| `peer_route_refuses_each_deleted_auth_header` | For each of the five names, a valid envelope plus that header: 401 with the `HeaderCredentialRefused` text; the body is not read (stream a body that would error if polled, or assert the nonce was not recorded). |
| `caller_route_refuses_each_deleted_auth_header` | The same five names on a caller route: `PeerAuthenticationOnCallerRoute`, as today for the six. |
| `peer_route_get_is_405` | `GET` to each of the nine changed paths: 405. |
| `every_peer_row_is_post` | Every `ROUTE_TABLE` row with `RouteCredential::Peer` has method `Post`. |
| `peer_route_handler_receives_exact_inner_bytes` | The handler behind the middleware sees the inner bytes and a matching `content-length`, not the envelope. |
| `peer_route_missing_node_id_header_refuses` | Valid envelope, no header: 401, body not read. |

Change in `crates/products/chio-cli/tests/trust_cluster.rs`: the existing forged-signature case (:1765-1768) asserts the header-credential refusal; the three signed-request cases use `POST` and the envelope. No test is deleted outright; header-form tests are ported. No guarded `regression_*.rs` file is touched, so no `#2054` citation is needed [U: the author confirms with `scripts/check-regression-tests.sh` that none of the edited test files is guarded].

## 8. Acceptance evidence

The build lane runs these on the branch (not on the Mac).

1. `git grep -nE 'x-chio-cluster-auth' -- crates docs/reference spec/PROTOCOL.md`
   Expected: hits only in `C/route_authorization.rs` (or `caller_credentials.rs`) inside `REFUSED_PEER_HEADERS`, in test files that send the headers to prove refusal, and in the two doc sentences that say such a request is refused.
2. `git grep -nE 'CLUSTER_AUTH_[A-Z0-9_]*HEADER|PeerHeaders|PeerRequestSignature|BodyMismatch|build_internal_get_request|request_internal_get_json' -- crates`
   Expected: no output.
3. `git grep -nE 'route!\(Get, INTERNAL_' -- crates/platform/chio-control-plane/src/trust_control/route_authorization.rs`
   Expected: no output.
4. `git grep -cE 'get\(handle_internal_' -- crates/platform/chio-control-plane/src/trust_control/service_runtime/router.rs`
   Expected: no output (count 0).
5. `cargo test -p chio-control-plane --lib -- trust_control::caller_credentials trust_control::route_authorization trust_control::service_runtime trust_control::cluster_and_reports`
   Expected: all pass, including the 19 tests named in section 7.
6. `cargo test -p chio-cli --test trust_cluster`
   Expected: all pass.
7. `python3 scripts/check-trust-boundaries.py`
   Expected: exit 0.
8. `git diff --stat main -- Cargo.lock spec/schemas tests/bindings sdks`
   Expected: no output.
9. `cargo clippy -p chio-control-plane -p chio-cli --all-targets -- -D warnings`
   Expected: clean.

## 9. Unverified

- The definitions of `get_internal_json` and `get_internal_json_with_query` in `client/transport.rs` (:1-30) were not read; their names come from the callers.
- What `service_runtime/router_tests.rs:1121-1138` asserts about the cluster status rule.
- **Stop and report.** Whether `scripts/check-trust-boundaries.py` requires an inventory entry for a `POST` route with no `json_ingress` contract row. The nine converted routes carry an empty inner body and have no contract row; `validate` passes a request with no row straight through [V: `request_contract` returns `None`], but the script's own rule was not read in full. If it demands entries, the worker adds nine entries with the same `authentication` text as the partition entry and says so in the PR. This does not hold the card.
- Whether any test regenerates the two captured examples under `spec/schemas/signed-artifact-examples/chio.cluster.peer-signature.v1/` from a live request; if one does, it must keep producing the same payload shape and the examples are regenerated only by that test.
- **Stop and report.** Whether `spec/PROTOCOL.md` is hashed anywhere. If it is, the worker regenerates that hash with the repo's own generator and names the generator in the PR. This does not hold the card.
- The exact test names and module paths accepted by the `cargo test` filter in step 5; the build lane adjusts the filter, not the tests.
- `UntrustedJsonText::decode_signed` into a typed struct with `deny_unknown_fields` rejects unknown members: `decode_signed::<T>` is generic at `json_ingress.rs:215-216` [V], the serde attribute behaviour is assumed.
- That the internal listener has no body or header limit below 98,304 bytes: `service_runtime/init.rs:353, 360` use plain `axum::serve` [V], and no `DefaultBodyLimit` is set on the peer routes [V], but axum's default 2 MiB extractor limit applies only to extractors, which the middleware does not use.

## Found by the worker (2026-12-12), accepted by the plan steward

- `scripts/check-trust-boundaries.py` also reads `docs/security/trust-boundary-inventory.json`, which this card did not name. The card's new `PeerEnvelope::decode` site and its rename of `request_internal_get_json` to `request_internal_peer_json` require four lines there: one constructor, one decoding contract, one census entry added, one census key renamed. No digest in that file changes.
- In `docs/security/http-ingress-contracts.json` only the `build_internal_router` digest moves.
- The nine routes converted to POST need no ingress entries: the checker keys request entries on body extractors in handlers, not on the route method.
