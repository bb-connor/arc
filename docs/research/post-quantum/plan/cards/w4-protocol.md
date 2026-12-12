# W4 protocol adapters, edges and HTTP middleware

Owner card for the 20 packages assigned to `w4-protocol` (370 map hits, L). [V] means a source or manifest check at ARC `2949907fc5`, or the exact branch commit cited. [R] refers to the [inventory](skel-w4-protocol.md), [migration map](../crate-migration-order.md), [freeze](f2-edge-guards.md) and lead decisions. Changes below are implementation requirements. No builds or hosted validations are claimed.

## 1. Goal

All 20 crates compile on the cutover graph with role-bound authority and the frozen capability, proof, manifest, receipt and compliance contracts. A valid signature alone cannot authorize a request. Every reported receipt and certificate must correspond to the evidence verified and used by the operation.

## 2. Branch

Use `pq/w4-protocol-N` from the lead-selected `project/pq-cutover` integration head, one branch per numbered part. Keep the frontier row for each crate with its migration. Parts 2, 3 and the OpenAI adapter depend on part 1. Part 4 needs 3. Part 7 needs 5 and 6. Part 8's bridge needs 3 and its OpenAPI library. Other components can proceed as their dependencies clear.

## 3. Files and crates

All package paths below are relative to `crates/protocol/`. Each row was checked against its Cargo manifest and file list at the pinned base [V]. Normal columns include optional workspace dependencies. Every package has a library. Additional targets name `tests/<name>.rs`, explicit binaries and benches. The table records the input graph. Bedrock's direct attestation edge is removed by a8s.

| Part | Package | Normal Chio dependencies | Dev Chio dependencies | Additional targets |
|---|---|---|---|---|
| 1 | `chio-cross-protocol` | `chio-core-types`, `chio-kernel`, `chio-manifest` | none | none |
| 1 | `chio-edge-metrics` | `chio-kernel`, `chio-metrics-spec` | none | none |
| 1 | `chio-a2a-adapter` | `chio-core-types`, `chio-egress-contract`, `chio-kernel`, `chio-manifest`, `chio-security-types` | none | `integration_smoke` |
| 2 | `chio-acp-proxy` | `chio-core-types`, `chio-cross-protocol`, `chio-kernel`, `chio-kernel-core`, `chio-manifest`, `chio-security-types` | none | none |
| 3 | `chio-mcp-edge` | `chio-core-types`, `chio-cross-protocol`, `chio-edge-metrics`, `chio-kernel`, `chio-manifest`, `chio-security-types` | `chio-store-sqlite`, `chio-test-support` | `integration_smoke` |
| 4 | `chio-a2a-edge` | `chio-core-types`, `chio-cross-protocol`, `chio-edge-metrics`, `chio-kernel`, `chio-manifest`, `chio-mcp-edge`, `chio-security-types` | `chio-test-support` | none |
| 4 | `chio-acp-edge` | `chio-core-types`, `chio-cross-protocol`, `chio-edge-metrics`, `chio-kernel`, `chio-manifest`, `chio-mcp-edge`, `chio-security-types` | `chio-store-sqlite`, `chio-test-support` | none |
| 4 | `chio-mcp-adapter` | `chio-cage`, `chio-core-types`, `chio-kernel`, `chio-manifest`, `chio-mcp-edge`, `chio-security-types` | `chio-test-support` | `integration_smoke` |
| 5 | `chio-anthropic-tools-adapter` | `chio-core-types`, `chio-manifest`, `chio-provider-adapter-core`, `chio-tool-call-fabric` | none | `batch`, `error_taxonomy_doctest`, `server_tools`, `streaming` |
| 5 | `chio-cohere-tools-adapter` | `chio-core-types`, `chio-manifest`, `chio-provider-adapter-core`, `chio-tool-call-fabric` | `chio-test-support` | `error_taxonomy_doctest`, `live_transport`, `registry_security`, `bench:verdict_latency` |
| 5 | `chio-gemini-tools-adapter` | `chio-core-types`, `chio-manifest`, `chio-provider-adapter-core`, `chio-tool-call-fabric` | none | `error_taxonomy_doctest`, `bench:verdict_latency` |
| 5 | `chio-groq-tools-adapter` | `chio-core-types`, `chio-manifest`, `chio-provider-adapter-core`, `chio-tool-call-fabric` | `chio-test-support` | `error_taxonomy_doctest`, `http_transport_replay`, `registry_security`, `bench:verdict_latency` |
| 5 | `chio-mistral-tools-adapter` | `chio-core-types`, `chio-manifest`, `chio-provider-adapter-core`, `chio-tool-call-fabric` | `chio-test-support` | `error_taxonomy_doctest`, `live_transport`, `registry_security`, `bench:verdict_latency` |
| 5 | `chio-ollama-tools-adapter` | `chio-core-types`, `chio-manifest`, `chio-provider-adapter-core`, `chio-tool-call-fabric` | none | `error_taxonomy_doctest`, `localhost_replay`, `bench:verdict_latency` |
| 5 | `chio-openai-adapter` | `chio-core-types`, `chio-cross-protocol`, `chio-kernel`, `chio-manifest`, `chio-provider-adapter-core`, `chio-security-types`, `chio-tool-call-fabric` | none | `adapter_lift`, `adapter_lower`, `error_taxonomy_doctest`, `streaming`, `transport`, `bench:verdict_latency` |
| 6 | `chio-bedrock-converse-adapter` | `chio-attest-verify`, `chio-core-types`, `chio-manifest`, `chio-provider-adapter-core`, `chio-tool-call-fabric` | none | `batch`, `error_taxonomy_doctest`, `principal`, `sdk_transport`, `streaming`, `bench:verdict_latency` |
| 7 | `chio-provider-conformance` | `chio-anthropic-tools-adapter`, `chio-bedrock-converse-adapter`, `chio-cohere-tools-adapter`, `chio-core-types`, `chio-gemini-tools-adapter`, `chio-groq-tools-adapter`, `chio-manifest`, `chio-mistral-tools-adapter`, `chio-ollama-tools-adapter`, `chio-openai-adapter`, `chio-provider-adapter-core`, `chio-tool-call-fabric` | none | `cross_provider_equality`, `producer_numbers`, `replay_anthropic`, `replay_bedrock`, `replay_cohere`, `replay_gemini`, `replay_groq`, `replay_mistral`, `replay_ollama`, `replay_openai`, `bin:record` |
| 8 | `chio-openapi` | `chio-core-types`, `chio-http-core`, `chio-log-redact` | none | `extension_contract` |
| 8 | `chio-tower` | `chio-core-types`, `chio-http-core`, `chio-kernel`, `chio-metrics-spec`, `chio-security-types` | `chio-store-sqlite` | `axum_integration`, `load_shed_overloaded`, `per_tenant_concurrency_limit`, `tonic_integration` |
| 8 | `chio-openapi-mcp-bridge` | `chio-core-types`, `chio-egress-contract`, `chio-kernel`, `chio-manifest`, `chio-mcp-edge`, `chio-openapi` | none | none |

### Cross-cutting contract

Use the live schema-to-role map and dedicated operations. The stack at `9897f9d648` has 36 roles, including the CR-7 split. Lead B3 adds ChannelFunding, ChannelReservation and ChannelReleasePublisher at the 39-role checkpoint `c18fb537ed`. B2 separately adds EconomicAnchor for 40. No channel role inherits authority here. No new role is needed for these 20 crates. At the selected base, verify each row, especially Bedrock.

1. Validate the operation's expected role and schema before resolving the key. Resolve `(role, KeyId)` against one immutable independently pinned policy snapshot. An unknown id and an id enrolled under another role both produce `UnresolvedSigner { role }` internally (lead W1A). Never search other roles or invoke signature verification on either miss. Map both to the same public refusal. A forbidden schema for a role fails at the schema gate. A bad signature under a resolved key fails separately.
2. Parse key ids as 64 lowercase hex. Apply the core text decoder in order: total encoded byte length, exact label, canonical unpadded base64url including trailing bits, decoded length, key validity. An untrusted side table is for key transport only. Reject duplicate keys or an id not derived from its bytes. Use the validated value for subsequent scope, decision and payload checks. No second parse after verification.
3. Pass role-specific signers and typed verified records to callers. Keep private key material out of edge configuration, logs, errors and Debug. Use core entropy, constant-time secret operations and zeroization. No deterministic production signing. Use the canonical body and approved signer bindings for identity, with no signature blobs or side tables in digest preimages. Reject replay using operation, scope, nonce and session bindings. Never imply archive verification from a signature-only check.
4. Update constructors, call sites, inline tests, integration fixtures, fuzz-only sources, benches and rustdoc examples in every owned package. Replace full-key hex placeholders with valid test key ids. Inject distinct fixture signers and a policy that cannot be populated from the presented record. Keep deliberate invalid fixtures as negative controls. Use the skeleton's per-file test inventory in section 2 and reconcile it with the selected head.

### Part 1. Shared routing, metrics and outbound A2A

- `chio-cross-protocol/src/capability_bridge.rs:10` carries the cross-protocol shape tag. Preserve attenuation and the original subject and issuer bindings. `src/orchestrator.rs:208-224` calls the kernel to sign a planned route denial. Require the kernel Receipt authority for `chio.receipt.v1`, the verified manifest registry, same request and actual route decision. Never fabricate evidence on signing failure or invoke the denied provider. Keep the shape tag outside the signing registry.
- `chio-edge-metrics` has no independent signer [R]. Consume the migrated kernel sink API. A failed append must remain observable without exposing key material or fabricating a successful write.
- `chio-a2a-adapter/src/config.rs:138,158-162`, `src/invoke.rs:70`, `src/mapping.rs:243,277`: carry the configured Manifest signer id through card mapping into the tool manifest. The remote agent card cannot supply an authority. Keep the task registry tag in `src/lib.rs:50` as a storage tag. Retain URL, egress, task limits, scope checks and the invocation's existing kernel boundary.

### Part 2. ACP proxy

The production sink uses one keypair for receipt signing and checkpoint creation at the baseline. The skeleton missed the delegated checkpoint signer [V]. Split these operations.

| Source under `chio-acp-proxy/src/` | Change |
|---|---|
| `attestation.rs:29`, `interceptor.rs:621,641,791-804`, `kernel_checker.rs:358` | Route both session update paths through the typed receipt signer. Bind the authenticated subject id and actual session, tool, caller and argument commitment. No edge-local signing fallback. |
| `kernel_signer.rs:43-83,106-226,436-552` | Accept separate Receipt and Checkpoint signers. Require a verified local receipt authority for the live authorization receipt. Resolve Receipt before verification, enforce the local signer match, request, session, tenant, tool, action, time and parameter bindings, then sign the authorized event as `chio.receipt.v1`. Replace the key field with the frozen signer id and remove the obsolete BBS projection. |
| `kernel_signer.rs:386,555-603` | Pass Checkpoint alone for `chio.checkpoint_statement.v1` through the w3a receipt-store trait, with the independently trusted `receipt_key_log` coordinate required by S-S4. Reject shared role keys. Commit receipt and authorization consumption atomically. Failed append fails the operation. Checkpoint failure after a durable append updates checkpoint health without inventing a new append, undoing consumption or claiming archive evidence. |
| `compliance.rs:339-419,451-521,536-618` | Port both certificate constructors and all verifier entry points to f2-edge-guards 3.3. Validate each receipt with the Receipt resolver and recompute its body id. Only the same Receipt signer may certify this session under `chio.compliance.certificate.v1`. Require `signer == body.receipt_signer`, closed `{body, signer, signature}`, no carried signer key. Keep lightweight, full-set and archive claims distinct. Certificate identity uses the frozen body domain. |
| `compliance/bundle.rs:120-154,234-302` | The old set hash includes the serialized signature. Keep the profile commitment. Use SHA-256 over `chio.acp.compliance-receipt-set.v2` plus NUL, count u64 BE and, in validated order, sequence u64 BE, one presence byte, optional entry sequence u64 BE and the 32-byte recomputed receipt id. Preserve coverage, ordering and duplicate checks. |
| `compliance/bundle/coverage.rs:10-49` | Replace the embedded signed checkpoint with its frozen body digest. Require the separately supplied checkpoint for retained coverage, validated under Checkpoint, never the receipt key. Check the trusted log id, checkpoint hash, positive u53 tree size, receipt-key history, session, tenant, batch boundary and time. Enforce log-scoped delegation and revocation when proving an archive seal. A signed snapshot reference alone cannot prove completeness. |
| `telemetry.rs:169-211` | Use evidence already verified by the operation or explicitly resolve Receipt and verify. A caller without trust may display unverified diagnostics only. No embedded-key promotion or raw-key telemetry. |

### Part 3. MCP edge

`chio-mcp-edge/src/ingress.rs:16-52` retains the original proof slice, input bounds and duplicate rejection before any unsigned JSON projection. Pass the frozen Subject proof and capability context to the kernel. Keep `src/runtime.rs:108` and `src/runtime/requests.rs:26-34,237` as schema and discovery metadata. The subject key field denotes the authenticated id. Reject empty or ambiguous server selection at the consumer. In `src/runtime/protocol/tool_results.rs:102-123` overwrite both upstream metadata namespaces with the same kernel receipt. Check id, request context, signer and decision consistency. The terminal-state projection is diagnostic. Do not sign a second receipt or promote connector output to evidence.

### Part 4. Edges and the MCP adapter

- `chio-a2a-edge/src/edge.rs:109-128`: replace the test-only 256-seed search with an explicit Manifest fixture signer and policy. At line 287 the old generated key is a task namespace only. Take a8c `6a6b277f6e`'s `random_hex_32()?` (line 304 there). Preserve restart uniqueness, counter bounds and refusal on entropy failure. Require a verified server registry before execution.
- `chio-acp-edge/src/edge.rs:264-279,311-380,871-881`: replace embedded capability verification plus separate issuer membership with the kernel's pinned Capability verification of `chio.capability.v1` and its chain. Use the verified subject id for the agent comparison, actual kernel time, tool, server, arguments and model metadata. Require Subject for `chio.dpop_proof.v1` (`9897f9d648` roles line 164). `kernel/dispatch/dpop_verification.rs:30` delegates preview to operation-owned verification. Keep preview non-authorizing, never reuse it as dispatch approval. Enforce execution-time checks and nonce consumption at the kernel. Invalid, missing required or replayed proofs must never grant execution.
- `chio-mcp-adapter/src/adapter.rs:41,280-295`, `src/manifest.rs:25`, `src/native.rs:242-261,352`: carry a Manifest signer id through both remote and native builders. Producing an unsigned description does not authenticate it. Verify registration through the w3-sweep-2 manifest API and keep native cage evidence bound to the same server and runtime.

### Part 5. Provider manifest bindings

No production wrapper signing site in these seven adapters [R]. Each must consume a verified manifest and compare its signer id to independent provider configuration together with server and provider identity. No selection by caller-supplied key. Remove the full-key field from the native manifest construction path. Keep provider transport credentials and payload dialects outside the Chio wrapper. Preserve actual provider name, version, tool constraints and provenance boundaries.

| Adapter | Source [V] |
|---|---|
| Anthropic | `chio-anthropic-tools-adapter/src/lib.rs:54,70-77,134`, fixture construction 287-326 |
| Cohere | `chio-cohere-tools-adapter/src/lib.rs:56,71-78,121` |
| Gemini | `chio-gemini-tools-adapter/src/adapter.rs:42,106` |
| Groq | `chio-groq-tools-adapter/src/lib.rs:63,129` |
| Mistral | `chio-mistral-tools-adapter/src/lib.rs:57,176` |
| Ollama | `chio-ollama-tools-adapter/src/lib.rs:64,129` |
| OpenAI | `chio-openai-adapter/src/lib.rs:171,256` and the cross-protocol bridge configuration |

### Part 6. Bedrock

At the pinned base `chio-bedrock-converse-adapter/src/iam_principals.rs:214` calls the bundle verifier. Require a8s content before this conversion. On `a6a9ab074b`, `src/iam_principals.rs:103-123,228-259` has a bounded JSON loader and pinned keys. Its full-key verification is an intermediate form. At `9897f9d648` the OperatorConfig wrapper row for `chio.bedrock.iam-principals.v1` is missing. Registration on a8s does not supply the cutover role.

- Require the integrated schema, w1b OperatorConfig assignment, f2-edge-guards 3.9 and w3-sweep-1's `chio-tool-call-fabric/src/bedrock_iam.rs`. Keep CLI signing in the CLI lane. This adapter verifies only.
- In `src/lib.rs:47,359` apply part 5 manifest checks. On a8s update all loaders (including `src/lib.rs:177-261`). Require nonempty `trusted_iam_principals_keys` before reading, preserve the 1 MiB strict decode and reject inconsistent or duplicate pins. Resolve the envelope signer against operator policy before signature verification. Validate and use exactly the verified mapping. Preserve the distinct empty-policy and untrusted-signer variants without distinguishing wrong role from missing signer. At a6a9ab074b lines 164-186 the Display strings lack the a8s card prefixes. Check the integrated version and supply those prefixes if still missing. Lines 103-115 silently deduplicate trusted keys. Validate duplicates before this information is lost. Record E-S4 and E-S5 rollback residuals for signed configuration and manifests. No freshness claim follows from either signature. Keep signing configuration separate from AWS SigV4 and STS identities.
- Remove the direct `chio-attest-verify` dependency and Sigstore bundle path as in a8s. Do not reintroduce that dependency to support tests. Report any surviving transitive path independently.

### Part 7. Provider conformance

`chio-provider-conformance/src/replay.rs:160-225` and `src/replay/anthropic.rs:108-125,192-194` sign fixture manifests. The old seed-byte and repeated-byte constructors must not supply real authority. Use explicit replay-only Manifest signers and independent matching fixture pins, with distinct provider fixtures. Keep ordinary signing hedged. Gate exact deterministic output behind the isolated KAT writer. Keep fixed seeds out of release consumers. `chio-manifest/src/lib_parts/part_01.inc:20,568-578` uses `CHIO_TOOL_MANIFEST_SCHEMA`, defined in core-types `src/signed_artifact.rs:304` as `chio.manifest.v1`. Register and use the verified manifest under Manifest. Compare semantic replay results independently of signature bytes. `src/bin/record/cli.rs:69,115-135` reads a scenario seed from a fixture file, not a cryptographic seed. Do not record live provider calls to update tests.

### Part 8. HTTP and OpenAPI

- `chio-openapi` consumes the migrated HTTP types without its own signing role. Preserve extension validation. `chio-openapi-mcp-bridge/src/lib.rs:121,258` must bind the generated tool manifest to the configured signer id. Keep egress and operation mapping checks before execution.
- `chio-tower/src/layer.rs:31-50`, `src/evaluator.rs:55-119,346,419-444`: replace the shared keypair with the w4-platform authority inputs. Configure Receipt for HTTP and core receipts and a distinct Capability signer for nonce-retry issuance. Require caller-supplied role pins. Preserve explicit ephemeral mode separately from durable configuration. Never create a fallback credential.
- `src/evaluator.rs:169,225-254`, `src/service.rs:185-207,268-299`: signing delegates to HTTP core under `chio.http-receipt.v1`. Preserve the distinct decision, terminal and transport-denial records. Bind final status and route to the prepared request. For a valid oversize request preserve the denial and never invoke the inner service. Replace the silent signing-error collapse at line 289 with an explicit refusal or audit failure. Missing caller identity cannot justify a fabricated signed denial.
- **Durability defect [V].** `src/evaluator.rs:297-318` currently returns success after a failed conversion when a sink exists. This permits the pre-dispatch path to proceed without the requested durable record. The receipt is generated locally. No remote trigger is established. Use the role-checked replacement for `chio-http-core/src/receipt.rs:358`. Verify the same Receipt signer, convert and re-sign under the distinct core schema `chio.receipt.v1`, then append. Propagate conversion, signing and store errors before forwarding. After the inner call, report persistence failure without claiming the effect rolled back or attempting automatic replay. Never report a receipt id for an uncommitted durable record.

## 4. Plan corrections that apply

Apply master §§3.1, 5.1, 5.2 and 12 (WS1 and WS2). Use core-owned roles, `signer`, SHA-256 body identities and the current log and revocation rules. Dispatch owns caller dispatch authorization and execution nonces. Capability owns reissued tokens. Apply §§5.4 and 12 (WS4 and WS5) to transport and presenter-bound random handles. Never use a token hash as a handle or a provider credential as a Chio pin. WS7's original schedule yields to the migration map and wave gates. W1A and B3 apply as in section 3.

## 5. Dependencies and overlaps

- Wait for all normal dependencies in each row, including optional ones. Use w1a/w1b for signer, role and registry APIs, w2c for the chain and checkpoint contract, w3a-0 and w3a for kernel APIs. Require f2-edge-guards §§3.2, 3.3, 3.8 and 3.9 for their affected parts. Recheck the pinned contracts after integration.
- **Part 2 hold** until the kernel owner supplies the split checkpoint interface at `crates/kernel/chio-kernel/src/receipt_store.rs:806` and the f1-kernel-artifacts S-S4 coordinate. The proxy cannot repair shared signer custody inside its caller.
- w3-sweep-1 owns the provider core, tool-call fabric and obsolete AG-UI and provenance tag removal. w3-sweep-2 owns Manifest and cage. Require a8c namespace changes for part 4. **Part 6 hold** until a8s and the Bedrock OperatorConfig row both land. w6-cli owns `--trusted-bedrock-iam-principals-key` and signing. Check the consumer again on that head.
- **Part 8 hold** for w4-platform's `chio-http-core` authority and verified conversion API. Coordinate the durability correction with lead. Keep the regression even if a preparatory fix lands first.
- Amended rule 4 defers the entire committed test graph of ACP edge, MCP edge and Tower to w5-store-sqlite. Record the section 7 targets and isolated probe outcomes in the ledger. This owner clears the `chio-weights` row after part 7. Observe the README lock and proof repin rule on any qualifying change. Serialize lock updates with lead.

## 6. Must not change

Keep protocol framing, egress controls, attenuation, task limits, provider dialects, route and tenant isolation, diagnostics without secrets, and replay semantics. Preserve existing distinctions between denial, append failure and failure after an effect. No downgrade readers, legacy aliases, permissive parse fallback, untrusted registration, provider API requests or recording. No edits to other owners' crates. Leave generated baselines and fixture hashes to wave 8 except required repins. Stop and report a genuine contract conflict.

## 7. Tests

Add or retain these named cases. Paths are under their package from section 3. No guarded test removals or renames. Keep the existing suites including negative fixtures.

| Part | File | Required cases |
|---|---|---|
| 1 | `chio-cross-protocol/src/orchestrator.rs` | `route_denial_binds_original_request_and_never_calls_provider`, `denial_signing_failure_returns_no_evidence` |
| 1 | `chio-edge-metrics/src/lib.rs` and `chio-a2a-adapter/tests/integration_smoke.rs` respectively | `failed_append_is_observable_without_key_material`, `agent_card_cannot_replace_manifest_signer` |
| 2 | `chio-acp-proxy/src/kernel_signer.rs` | `append_consumes_authorization_once`, `failed_append_does_not_consume_authorization`, `receipt_key_cannot_checkpoint`, `checkpoint_failure_after_append_does_not_repeat_effect` |
| 2 | `chio-acp-proxy/src/compliance.rs` | `certificate_signed_by_an_untrusted_key_is_refused_before_signature_verification`, `certificate_whose_signer_differs_from_receipt_signer_is_refused`, `certificate_with_a_nonempty_anomalies_list_is_refused`, `certificate_with_signer_key_member_is_refused`, `wrong_role_and_missing_id_skip_verifier`, `resolved_invalid_signature_fails_verification`, `future_or_cross_session_certificate_is_refused` |
| 2 | `chio-acp-proxy/src/compliance/bundle.rs` | `receipt_set_digest_is_unchanged_when_a_receipt_is_resigned`, `receipt_set_digest_changes_when_a_receipt_body_changes`, `entry_presence_order_and_count_are_bound`, `coverage_checkpoint_whose_body_digest_differs_is_refused`, `coverage_refuses_wrong_log_or_revoked_checkpoint`, `verified_set_and_checkpoint_prove_only_the_declared_range` |
| 3 | `chio-mcp-edge/tests/integration_smoke.rs` | `duplicate_proof_member_is_refused_before_projection`, `kernel_receipt_replaces_both_upstream_evidence_fields` |
| 4 | `chio-a2a-edge/src/edge.rs` and `chio-acp-edge/src/edge.rs` respectively | `task_namespace_is_64_hex_and_unique_per_edge`, `preview_does_not_authorize_dispatch_or_allow_nonce_reuse` and `issuer_and_subject_substitutions_fail_before_dispatch` |
| 4 | `chio-mcp-adapter/tests/integration_smoke.rs` | `native_and_remote_registration_refuse_substituted_manifest_signer` |
| 5, 6 | Each provider source in part 5 and Bedrock `src/lib.rs` | `verified_manifest_matches_configured_provider`, `manifest_signer_or_provider_substitution_is_refused`. Exercise mutation between verification and use using a replaced configuration snapshot. |
| 6 | `chio-bedrock-converse-adapter/tests/principal.rs` | Keep a8s positive signed loading, notes, STS exact, wildcard, assumed-role and unmapped cases. Keep empty trust before read, swapped and untrusted keys, changed body, other schema, unknown field and TOML refusals. Use another surviving OperatorConfig schema for the wrong-domain case. Add `iam_principals_signed_under_another_role_is_refused`, `iam_principals_envelope_with_signer_key_member_is_refused`, `iam_principals_with_config_version_2_is_refused`, `wrong_role_matches_untrusted_signer_diagnostic`, `oversize_or_duplicate_iam_mapping_is_refused`. |
| 7 | `chio-provider-conformance/tests/cross_provider_equality.rs` | `resigned_fixture_preserves_semantic_result`, `fixture_signer_cannot_cross_provider_boundary` |
| 8 | `chio-openapi/tests/extension_contract.rs` and `chio-openapi-mcp-bridge/src/lib.rs` respectively | `malformed_security_extension_is_refused`, `bridge_rejects_mismatched_manifest_signer` |
| 8 | `chio-tower/src/evaluator.rs` and `src/service.rs` | `http_and_core_receipts_have_distinct_verified_domains`, `nonce_retry_requires_capability_authority`, `conversion_failure_prevents_dispatch`, `append_failure_prevents_dispatch`, `denial_signing_failure_is_reported`, `finalization_failure_never_replays_inner_service` |

Instrument verifier and effect call counts on both success and refusal. Force conversion failure with a local test double or incompatible fixture. Check the a8s card Bedrock error prefixes `bedrock_iam_principals_trusted_signers_unconfigured` and `bedrock_iam_principals_signer_untrusted`. Include malformed id, label, padding, lengths, duplicate side keys, old full-key field, wrong role, wrong schema, independent signature corruption and unchanged-body re-signing in the applicable verification cases. Review secret handling at the core boundary. Inspect errors and Debug for leaks. No new secret types or local comparison routines.

## 8. Acceptance evidence

On the workstation build lane only, run the relevant part at its exact commit. Use Bash from the checkout root. Set `part` to the selected number. Part 7 includes the committed weights rerun (lib, doc, `bundle_verify`, `canonical_json`, `equivalence`, `hash_binding`, `lineage_anchor`). Use `sqlite` only after the deferred dependency lands.

```bash
set -euo pipefail
git rev-parse HEAD
python3 scripts/check-pq-cutover-frontier.py validate
defer=()
full=()
case "$part" in
  1) full=(chio-cross-protocol chio-edge-metrics chio-a2a-adapter) ;;
  2) full=(chio-acp-proxy) ;;
  3) defer=(chio-mcp-edge) ;;
  4) full=(chio-a2a-edge chio-mcp-adapter)
     defer=(chio-acp-edge) ;;
  5) full=(chio-{anthropic,cohere,gemini,groq,mistral,ollama}-tools-adapter chio-openai-adapter) ;;
  6) full=(chio-bedrock-converse-adapter)
     direct=$(cargo tree --locked -p chio-bedrock-converse-adapter --edges normal --depth 1)
     printf '%s\n' "$direct"
     [[ "$direct" != *chio-attest-verify* ]] ;;
  7) full=(chio-provider-conformance chio-weights)
     for provider in openai anthropic bedrock cohere gemini groq mistral ollama; do
       cargo test --locked -p chio-provider-conformance --no-default-features \
         --features "fixtures-$provider" --test "replay_$provider"
     done ;;
  8) full=(chio-openapi chio-openapi-mcp-bridge)
     defer=(chio-tower) ;;
  sqlite) full=(chio-acp-edge chio-mcp-edge chio-tower) ;;
  *) exit 2 ;;
esac
for pkg in "${defer[@]}"; do
  cargo build --locked -p "$pkg" --lib --all-features
  cargo clippy --locked -p "$pkg" --lib --all-features -- -D warnings
done
for pkg in "${full[@]}"; do
  cargo check --locked -p "$pkg" --all-targets --all-features
  cargo clippy --locked -p "$pkg" --all-targets --all-features -- -D warnings
  cargo test --locked -p "$pkg"
  cargo test --locked -p "$pkg" --all-features
done
git diff --check
```

Require frontier validation success, no direct Bedrock attestation dependency, clean diff check and successful builds, checks and clippy. Capture every test summary, executed case names, ignored counts and exit codes. Zero failures. A filtered or empty run cannot prove a required case. Confirm all eight individual replay targets plus `producer_numbers` and `cross_provider_equality` in the all-features run. Compile benches. Keep ignored live tests offline. Include default and enabled modes for `otel`, `fuzz`, `computer-use` and `provider-adapter` where defined.

For the isolated probe use a disposable checkout at the same SHA with only the blocking SQLite dev edge removed from the relevant manifest. Record any scratch lock resolution. Run `cargo test -p "$pkg" --all-features --test "$target"` per independent integration target, `cargo test -p "$pkg" --all-features --doc` and `cargo test -p "$pkg" --all-features --lib` where independent. At the pinned base the deferred targets are lib and doc for each of the three packages plus MCP `integration_smoke` and Tower `axum_integration`, `load_shed_overloaded`, `per_tenant_concurrency_limit` and `tonic_integration`. Tower lib tests use SQLite directly in `src/evaluator.rs:621-630` and `src/kernel_service.rs:900,992`. Record blockers without deleting test code. No probe clears a committed test obligation. Link the exact committed rerun SHA and result to each ledger row.

Review the domain and body preimages, signer custody, entropy and secret lifetime, refusal paths, negative controls, verified types, snapshot consistency and replay context against sections 3 and 7. Supply source and test references for each. Record subsequent CLI and archive integration evidence separately.

## 9. Unverified

Source and manifest review only. The selected integration graph, a8s uptake, final role assignments, kernel checkpoint and HTTP interfaces, downstream consumer behavior, test execution, SQLite reruns and hosted gates require fresh evidence. Reconcile drift against the exact integration head before implementation. No runtime acceptance or release claim.
