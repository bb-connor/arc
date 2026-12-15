# W6 protocol | Hosted MCP authority and storage

ARC #2054. Two packages, one owner. Split into four layers. The first three share `chio-mcp-remote` and use the same stack. Layer 4 owns `chio-hosted-mcp` and the conditional conformance rerun. Gate each layer separately against section 9. No implementation result is claimed.

## 1. Goal

Separate the hosted edge's local record signer, external issuer verification, operator approvals, execution nonces and session identity. A stored result is replayable only for the original authenticated caller and request with independently verified evidence. The local authorization server retains opaque handles and the facade exports only the supported serving interface and control-plane helpers.

## 2. Branch

Start `pq/w6-protocol-1` from the integrated `project/pq-cutover` after section 5. Branch `pq/w6-protocol-2`, `-3` and `-4` from the previous accepted layer. Refresh each parent on the reviewed integration head. Single writer for shared modules and imports. Group interdependent crate changes on one testable head if a public API change prevents independent compilation. Do not add an intermediate compatibility alias. No merge, release or unrelated edits.

## 3. Files and crates

[V] Scoped inspection at ARC `2949907fc5` unless a separate commit is named. [R] Project rulings and named cards. The phase A refs below are evidence of work on those branches, not proof of integration. [U] Section 9. Use `skel-w6-protocol.md` sections 2 and 5 for the complete site and documentation inventory. RM below is `crates/protocol/chio-mcp-remote/src/remote_mcp`, and paths in layers 1 to 3 are relative to RM unless stated otherwise.

### w6-protocol-1 | Kernel, custody and session identity

- [V] `session_core/factory.rs:154-212,283-292,396,425-474,632-698` constructs kernels, generates a key when durable admission is off, issues capabilities and reconstructs a public key from the stored agent id. Replace all constructors and resume calls with the reviewed w3a authority snapshot and w5-control-plane provider. Receipt signs local evidence, Dispatch signs nonces and Capability issues grants. Require distinct enrolled keys, tenant and issuer pins and an atomic configuration snapshot. Fail on a missing required role, duplicate key, absent runtime in a required mode or incompatible durable state. No generated kernel key. Resolve the externally enrolled Capability handle by verified generation and KeyId, never a stored signing seed. Use a fresh verified head for each batch and never cache the handle across rotation. AuthorityRecovery stays offline. Preserve authorized off-mode semantics only under B3.
- `session_core.rs`, `session_core/authority_mode.rs:94-105`, `admin.rs:188-250,927-950`: parse public keys as canonical `pk1.`, resolve by KeyId and role, sort on KeyId, reject duplicates and validate the current key against configured trust. Keep remote and local control modes distinct. The local admin path may invoke only the approved rotation protocol with authenticated caller, enrollment, atomic generation and KeyId replacement and readback. Remove local seed replacement if no such protocol exists, pending B3. Never report rotation success on a partial write. Preserve authenticated remote forwarding and existing error redaction.
- `session_identity.rs`, `session_resume.rs:354-396,428-448`, `session_core/factory.rs:679`: persist the subject KeyId and recover its actual key only from the authenticated session binding, trusted directory or reproducible a8f identity derivation. Verify equality before using it. Recheck issuer, policy and auth-contract fingerprints, subject, lifetime, revocation, scope and current trust before restoring capabilities. Reject substituted or unknown ids and stale pre-cutover records. Keep resume and terminal HMAC domains, private file checks and constant-time verification. An authenticated resume record cannot promote a stale capability.
- [V] `473a7334c4` implements the dedicated federation secret in `session_identity.rs:690-793`. This is a derivation secret, never the authority seed. Preserve HKDF separation. `6a6b277f6e` uses `random_32()` at factory line 396 and in `session_credentials.rs:767,813`. Keep entropy failures fatal. Do not manufacture keys for random ids. `root_exchange/exchange.rs:721-724` creates a public key without retaining its private counterpart on the no-sender path. See B3. The presence of such an identifier never proves possession.

### w6-protocol-2 | Three signed rows and completion evidence

[V] At `c18fb537ed`, `crates/core/chio-core-types/src/signed_artifact/roles.rs:27-33,173` assigns the three MCP ids to Receipt, both nonce ids to Dispatch and `chio.governed-approval-token.v1` to Subject. Use the **local** edge's enrolled Receipt key for each row. Other hosts' valid Receipt keys do not qualify. Apply `f2-edge-guards.md` 3.4 to 3.6 exactly: fixed schema constants, canonical wrapper v2, strict closed fields, no inline key table, `sig1.` signatures, KeyId subjects. Reject legacy rows. No automatic data conversion, embedded-key trust or implicit acceptance after a failed lookup.

| Record | Baseline sources | Required change |
|---|---|---|
| `chio.mcp.operator-approval.v1` | `approvals.rs:44-68,94-170,307-338`, `approvals/records.rs:31-55`, `approvals/validation.rs:75-98`, `approvals/redemption.rs:60-97` | Recompute the locator from canonical session and request ids. Check row id, session, tenant context, subject, capability, policy, runtime contract, intent and expiry. Preserve uniqueness. Store a separately verified decision token beside the signed row and only its body digest in the row. Read, compare and update both atomically. |
| `chio.mcp.session-credential.v1` | `session_credentials.rs:67-82,121-167,198-220,269-275,325-400,437` | Keep the SHA-256 token locator. Compare the signed locator with the lookup and the session index. Check expected server, path, subject, policy, auth mode, exact capability set and sorted unique tool set. Enforce frozen cardinalities and TTL, revocation and no-store response. |
| `chio.mcp.session-credential-call.v1` | `session_credentials.rs:42-60,127-129,576-630,734-895` | Bind session and request, request and parameter hashes, subject, capabilities, server, tool and reservation. Validate the closed state and corresponding response and ack fields. Preserve immediate transactions, fencing and replay isolation. Pending can become completed-unacknowledged only on verified completion. Acknowledgement requires the matching stored delivery fields. No state regression or second dispatch on an uncertain outcome. |

- The old table's “signed, never verified” description is false. `approvals/records.rs:45-55` verifies on read [V]. Preserve that check and verify again on redemption. Decision digest is SHA-256 over `chio.governed-approval-token-digest.v2`, zero byte and canonical token body excluding the signature [R, f1-approval]. Reject digest without token, token without digest, substituted token, mismatched subject, wrong or unlisted approver, unexpected threshold proposal, expired or extended decision and unverified denial. Pending has neither field. Only a verified positive decision can redeem. Compare the configured Subject approver set independently of the Receipt signer.
- `session_credentials/completed_result.rs:16-152`: verify the edge Receipt key and allow decision, canonical output hash, request and operation ids, terminal dispatch state, server, tool, subject, capability, parameter hash and expected output kind before constructing a response. Rebuild both receipt copies and ids from this one verified value. Preserve tool errors. Discard worker-supplied authority metadata. An invalid optional nonce cannot be projected as verified. A required nonce must verify under the corresponding Dispatch pin, expected binding, signed admission time and correct operation or execution domain. No fresh authority from historical evidence.
- [V] `session_credentials.rs:795-813,858-895` uses receipt id and content hash for delivery, not a hash of signed output. Preserve that identity. `chio.mcp.delivery-ack.v1` and `chio.mcp.execution-evidence.v1` are nested data, not independent signed statements. Neither is a signing id in the inspected registry. Reject an ack copied to another request or reservation. Never derive a deduplication key from the response's embedded signatures.
- Require a fresh row store or explicit refusal of the old layout. Do not erase replay state to get through startup. Keep the `src/input.rs:40-41` auth and session budgets, and test maximum supported signatures and payloads against the actual stored row sizes. See B4 for rollback.

### w6-protocol-3 | OAuth and issuer boundary

- [V] `e043b7f508` supplies `oauth/token_store.rs`, the local handle verifier in `oauth/bearer_auth.rs`, and store-resolved subject tokens in `root_exchange/kinds/local_as.rs`. Preserve these changes through `http_service_auth.rs`, `oauth/{helpers,local_server}.rs`, `session_core.rs` and `session_resume.rs`. Local tokens are opaque 32-byte handles. Require current store membership, expiry, audience, scope and sender constraints at every lookup and exchange. Preserve the explicit unbound policy and denial by default. Restart invalidates local handles. No local signing seed, local JWT or JWKS, local introspection route, stored JWS or retry as an external token. Keep the distinct third-party introspection client.
- [V] The baseline has two algorithm dispatchers, `oauth/jwt_support.rs:12-181` with `session_identity.rs:11-63,250-320`, and `root_exchange/jws.rs:115-325`. Consolidate verification at the latter, used by `oauth/bearer_auth.rs:405-425`, `idp_keys/document.rs`, `root_exchange/{exchange,id_jag}.rs` and `root_exchange/kinds/bearer_jws.rs`. Resolve only against the pinned provider identity, issuer, expected audience, explicit algorithm set and matching key use, kid and key type. Reject ambiguity, duplicate members, unknown critical parameters, stale key sources, mixed algorithm/key material and algorithm fallback. Bound input before decoding. Verify the exact original compact signing input. Internal ML-DSA-87 JWS verification uses the exempt JWS path, never a wrapper or Receipt key. No native signer or RSA private operation in this layer.
- Restrict third-party algorithms to register row 14 and B1. For classical evidence apply the additional root TTL cap (WS4 3.3 default 900 seconds) inside the minimum of policy lifetime, assertion expiry and grant TTL at `root_exchange/exchange.rs:711-714`. Refuse expired or zero lifetime. Preserve algorithm provenance as authentication metadata, outside native signature selection. Require independently verified holder ML-DSA proof for any durable authority beyond the session. Preserve replay and holder constraints and the refusal of DPoP-required grants without proof. Fetch provider metadata and JWKS under the External transport profile.
- **Step 1, `chio.idp-key-snapshot.v1` [V].** At baseline `idp_keys/lookup.rs:43-69` builds `PinnedIdpKeys`. The only `IdpKeySources::from_providers` invocation found under RM, CLI source and control-plane source was `idp_keys/tests.rs:794`. But `idp_keys/source.rs:346-375` signs and records each changed key set before publishing it. `idp_keys/lookup.rs:123-135` supplies its digest to `root_exchange/exchange.rs:626` and `root_exchange/kinds/bearer_jws.rs:93`. That provenance field is required by core for verified JWS. Lead 23:44 ET requires verified binding or refusal. Retain the binding through refresh and consumption, and refuse publication and exchange whenever verification is unavailable. No empty digest, bypass, silently unsigned history or replacement signer invented here.
- `root_exchange/kinds/operator_key.rs:5-6,60-77` names `chio.operator-root-request.v1` in prose. The verified constructor there is test-only. No production constructor was found in the scoped RM read. Do not expose the constructor, authorize from parsed JSON, or register a new role based on the comment. If a live consumer exists, require a separate reviewed schema, signer, verifier and replay gate before enabling it.

### w6-protocol-4 | Facade and consumers

[V] `crates/protocol/chio-hosted-mcp/src/lib.rs:4-10` exports the remote configuration and server, plus control-plane helpers. Remove `authority_public_key_from_seed_file`, `load_or_create_authority_keypair` and `rotate_authority_keypair` with their callers. Retain only the supported typed entry points. `tests/facade.rs` must still assert exactly two normal dependencies. `crates/products/chio-cli/Cargo.toml:52` depends on the facade. Coordinate config construction and removal of stale public flags with w6-cli on the same stack. Document removed exports and flags for the operator guide and OQ 19. No extra CLI parsing or cryptography in the facade.

## 4. Plan corrections that apply

- [R] MASTER-PLAN sections 3, 5.1, 5.2, 5.4, 7 row 14 and 12 govern. WS4's local signed-token, stored JWT, introspection endpoint, ML-DSA-44/65 and temporary classical exception designs are superseded. Classical verification has no path to native Chio artifact acceptance. For the frozen Chio codecs check total encoded length, exact label, canonical base64url and tail bits, decoded size and key validity, in order. No text normalization.
- [R] The 23:43 ET EconomicAnchor ruling brings the target to 40 roles. It adds no MCP-specific role. Check the other 39 roles against each of the three row ids. Keep the 39-role registry at `c18fb537ed` as a separate checkpoint. Do not use the receipt key for Dispatch, Subject or Capability. Respect operation-specific pinned key sets across reload. Do not treat a different host's valid signature as local.
- [R] Use the committed `../tools/codemods/backend_to_signer.py`, `ed25519_predicates.py` and `key_hex.py` with `--check --repo <cutover-worktree> <owned-crate-path>` first. Review refusals manually. No whole-tree scans, dual decoders, fallback authority, hex public-key parsing, old persisted state import or feature gates to bypass a test.

## 5. Dependencies and overlaps

| Layer | Required first | Ownership and transfer |
|---|---|---|
| 1 | w1a/b, w1-sweep (file custody, HTTP serve, secure IPC, security types, errors, metrics, redaction, test support), w2-sweep egress, w3a kernel authorities, w3-sweep manifest, w4-protocol MCP adapter, w4-sweep SIEM, w5-store-sqlite and w5-control-plane | Reconcile a1a, a7c, a8b, a8c, a8f, a8k and a8ab on the actual parent. w8k supplies custody behavior, this owner changes the two packages here. |
| 2 | Layer 1, f1-kernel-artifacts, f1-approval, f2-edge-guards 3.4 to 3.6, schema and storage decisions | Keep RM-local DB definitions in this card, store library code in w5-store-sqlite. Alert the schema owner if sizes or fingerprint forms disagree with the freeze. |
| 3 | Layers 1 and 2 plus B1 and IdP-D1 for the external path | Core owner supplies root authority types. Freeze owner changes the schemas. Docs updates provider policy and operator examples. |
| 4 | Accepted remote layers and control-plane exports | w6-cli consumes the facade. The later of this card and w6-products reruns every committed `chio-conformance` target once API Protect and MCP Remote are both integrated. Record the handoff if this card lands first. |

The w8k addendum lists six old call sites and facade exports. Reconcile in the PR: a8b removes local seed reads at `http_service_auth.rs:509,709` and `session_resume.rs:355`. a8f removes signing-seed derivation at `session_identity.rs:684`. This card changes `admin.rs:242,936`, the kernel constructors and facade re-exports. w8k owns the new control-plane API, operator provisioning, CLI surface and final cross-crate grep. Confirm the source API exists before applying callers. Do not reintroduce a seed dependency for either a8b or a8f.

## 6. Must not change

Keep caller isolation, authenticated admin routing, tenant and provider pinning, private key custody, durable admission, policy and manifest rechecks, receipt content binding, replay and terminal fences, HMAC domain separation, TLS listener boundaries and a8k proxy trust policy. Keep auth material out of errors, logs, CLI output and snapshots. Do not widen input budgets, restore inactive authority paths or advertise database rollback protection without evidence. Only the wave 8 worker regenerates baselines. Follow the cards README lock and source coverage pin rule.

## 7. Tests

RM paths except where qualified. Add the named cases unless already present. These names specify intended tests. Only tests identified with a source revision below are claimed as observed.

| File | Required tests |
|---|---|
| `hosted_tests/auth_config.rs`, `hosted_tests/revocation_admin.rs` | `remote_mcp_without_seed_refuses_to_start`, `kernel_roles_cannot_share_a_key`, `failed_rotation_preserves_prior_authority_and_reports_failure` |
| `tests/resume_record.rs`, `tests/session_recovery/provider_registry_binding.rs` | `resume_refuses_changed_subject_or_provider_binding`, `resume_rechecks_revocation_and_policy`, `bad_terminal_mac_cannot_reopen_session` |
| `hosted_tests/operator_approvals.rs`, `hosted_tests/operator_approvals/redemption.rs` | All five exact cases in f2-edge-guards 3.4(g), `approval_sidecar_and_digest_must_be_present_together`, `approval_resign_preserves_decision_digest`, `unlisted_subject_cannot_redeem_a_valid_row`, `concurrent_redemption_commits_once` |
| `session_credentials.rs` test module and `session_credentials_tests/durable_bounds.rs` | All eight exact cases in f2-edge-guards 3.5(g) and 3.6(g), `local_record_refuses_other_host_receipt_key`, `delivery_ack_is_bound_to_the_active_reservation`, `storage_codec_rejects_wrong_length_before_wrong_label`, `frozen_row_limits_accept_max_and_reject_max_plus_one` |
| `session_credentials/completed_result_tests.rs` | `receipt_and_dispatch_keys_cannot_be_swapped`, `receipt_copies_are_rebuilt_from_verified_output`, `cross_session_result_cannot_be_replayed`. Retain `optional_nonce_rejects_wrong_binding_issuer_and_operation_signature_domain` and `a_signed_denial_relabeled_as_a_value_output_is_rejected` [V, Linux]. |
| `hosted_tests/auth_flows.rs`, `tests/local_as_redemption.rs` | Retain `local_handle_authenticates_an_mcp_session`, `eddsa_jwt_with_the_old_local_key_shape_is_refused`, `sender_bound_redemption_carries_the_bound_cnf` [V, `e043b7f508`]. Add `restarted_store_and_external_verifier_refuse_local_handle`. |
| `tests/bearer_verifier.rs`, `root_exchange/tests/kinds.rs` | `bearer_and_exchange_share_the_same_provider_policy`, `wrong_issuer_kid_type_algorithm_or_audience_fails`, `classical_evidence_cannot_grant_durable_authority`, `classical_root_expiry_is_the_earliest_limit`, `operator_json_alone_never_becomes_verified`. Include accepted vectors for each permitted algorithm and refusals for every excluded family. |
| `idp_keys/tests.rs` | `failed_refresh_cannot_publish_unbound_keys`, `substituted_source_or_provider_digest_is_refused`. Preserve cancellation, fetch and malformed document rejection. |
| `crates/protocol/chio-hosted-mcp/tests/facade.rs` | Retain `hosted_mcp_normal_dependencies_are_reexport_boundary_only` [V]. Add `remote_config_and_serve_entry_are_reexported` as a compile-time use of the typed interface. |

#2054 `crates/protocol/chio-mcp-remote/src/remote_mcp/idp_keys/tests.rs`: only after IdP-D1 closes, replace signing and recording failure cases tied exclusively to a retired snapshot with fail-closed publication tests. The core owner accounts for its own fixtures. Record every other removed or renamed guarded test with #2054 on the file line before editing.

## 8. Acceptance evidence

Use the assigned workstation2 build lane on the integrated head. Record commit, target, toolchain, command exits, nonzero test counts, exclusions and downstream results. Run the matching package for a layer and both packages for final closeout.

```bash
set -euo pipefail
for package in chio-mcp-remote chio-hosted-mcp
do
  cargo fmt -p "$package" -- --check
  cargo test --locked -p "$package" --all-features
  cargo clippy --locked -p "$package" --all-targets --all-features -- -D warnings
done
cargo test --locked -p chio-hosted-mcp --test facade
cargo test --locked -p chio-core-types --test role_signer
cargo test --locked -p chio-core-types --test signed_artifact_registration
python3 scripts/gen-signed-artifact-schemas.py --check
python3 scripts/check-schema-examples.py
python3 scripts/check-security-ci-contract.py
```

Run the following after both conformance dependencies land. Run the CLI command on the w6-cli consumer head. A missing target is a held consumer gate.

```bash
set -euo pipefail
cargo test --locked -p chio-conformance --all-targets
cargo test --locked -p chio-conformance --doc
cargo test --locked -p chio-cli --test mcp_auth_server
```

Require exit zero on applicable commands and actual execution of section 7 including Linux completion tests. Record Apple custody tests separately on an authorized Apple lane. No heavy Mac builds. Confirm every old helper and local JWT producer absent in production code, old input negatives still present in tests, all signature domains and role refusals exercised and no unexplained filtered cases. Compare exact D1 caller inventory with the registry, generated schemas, fixtures and tombstones. Do not infer hosted CI, deployment or release acceptance from these commands.

## 9. Unverified and decisions required

- **B1, provider policy and core types.** WS4 3.3 requires an exception for ES256 and EdDSA. MASTER-PLAN section 12 drops that mechanism. The spec branch's CHIO-PQ-1 section 18 rejects Ed25519. Apply the 23:43 ET lead ruling to follow the master boundary. Deny both, reject static Ed25519 `--auth-jwt-public-key`, allow only explicitly pinned ML-DSA-87, ES384 and RS/PS 256, 384 and 512 external providers. Default RSA floor 3072, minimum 2048 with explicit policy. No implicit permissive set. Confirm administrative flag removal and bounded algorithm labels in core. [V] At `c18fb537ed`, `crates/core/chio-core-types/src/root_authority/{jwk,delegation_context,root_policy}.rs` still reference `JwsAlgorithm`. Move dispatch to the boundary without a core-to-edge dependency. Require reviewed typed policy and provenance representation before changing the wire.
- **IdP-D1, snapshot provenance.** `cutover-wave-items.md` preserves an exact signed snapshot digest, but D1 removes the signer. Core `root_authority/delegation_context.rs:103-112` requires the snapshot digest on JWS evidence. Inspect every caller of the source, builder, sink, verifier and aliases, including test-only and external consumers, SDKs, demos, release scripts and workflows per README Step 1. Coordinate core, generator, registration and consumer changes atomically. A production signer or verifier stops D1. If the source is dormant, remove it and the core verifier together. Hold any surviving resolver until its authenticated provenance contract is frozen. No invented signing id or zero placeholder.
- **B3, subject and custody.** Confirm the off-mode profile, permitted no-sender session class and approved local rotation API with w3a, w5 and w8k. The lead ruled at 23:43 ET that a missing kernel authority refuses even in off mode. Use preprovisioned per-process directories and independent revocation roots. A non-possessing, ephemeral identity cannot satisfy holder proof or resume as established authority. No durable privileges based solely on a random public key. Confirm a8f creation policy separately from role seed provisioning.
- **B4, durable rows.** f2-edge-guards E-S4 identifies rollback by a database writer. Row signatures and uniqueness cannot detect complete restoration of an old valid database. Obtain lead acceptance of the storage boundary or an independently anchored monotonic state design before claiming rollback resistance. Confirm record validity through key rotation, capability count and fingerprint bounds, and the intended epoch reset before signing off on persistence.
- **[U]** Branch integration, all remaining external consumers, exact final control-plane signatures, provider metadata freeze, schema examples and all build and test results. Document missing evidence and hold the affected acceptance gate.
