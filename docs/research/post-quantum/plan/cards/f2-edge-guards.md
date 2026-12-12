# F2 edge-guards: body freeze, tranche 2

- **Covers freeze-README rows:** T2-9 (`chio-wire/v1/mcp/`, the `chio-anchor` discovery question) in full for these ids; part of T2-6 (`chio-wire/v1/receipt/http-receipt`, see For the steward, E-S1); part of T2-10 (`chio-wire/v1/security/` tool manifest); part of T2-11 (`chio-wire/v1/runtime/wasm-module`, `chio.bedrock.iam-principals.v1`); `chio-wire/v1/compliance/` (not named in the T2 table; T2-12 lists `compliance/` under wave 6, but its signer is wave 4).
- **Waves served:** 4 (protocol adapters, guards, `chio-http-core`, `chio-anchor`) and 6 (`chio-mcp-remote`, `chio-cli` as manifest signer).
- **Owning crates (production signing call):** `chio-http-core` (http receipt), `chio-acp-proxy` (compliance certificate), `chio-mcp-remote` (three storage records), `chio-cli` guard publish (wasm module statement) [R cutover-wave-items Sigstore item (c)], `chio-cli` mcp provision (tool manifest), `chio-cli` runtime signing (Bedrock IAM principals, per a8s) [R].
- **Ref:** arc `origin/main` at `2949907fc5`. Evidence tags: **[V]** read with `git show` / `git grep` on that ref; **[R]** from a ruling or card in this folder, named; **[U]** not verified.
- **Status:** Final per author; not yet reviewed by the steward.
- **Ids (8):** `chio.http-receipt.v1`, `chio.compliance.certificate.v1`, `chio.mcp.operator-approval.v1`, `chio.mcp.session-credential.v1`, `chio.mcp.session-credential-call.v1` (Receipt); `chio.wasm-module.v1` (GuardModule); `chio.manifest.v1` (Manifest); `chio.bedrock.iam-principals.v1` (OperatorConfig). Plus one freeze decision with no id: the anchor discovery artifact (section 3.10).

## 1. Goal

Every signed body and envelope of the eight ids above is frozen as a schema file with closed members, bounded lengths, `keyId` signers and `sig1.` signatures, no algorithm member and no full public key inside a signed body. Each id has a named body-digest domain that never covers a signature, and its negative tests are named for the wave card that changes the Rust. The anchor discovery artifact has a ruled fate.

## 2. Branch

`pq/freeze-f2-edge-guards`, from `project/pq-cutover` after the freeze-README section 4 shared step (encodings table, site map, markers, example harness). One PR. It may land before or after the tranche 1 cards, except that its `$ref`s into f1-kernel-artifacts (receipt `ActorRef`, `GuardEvidence`, kernel checkpoint) and f1-approval (governed approval token, transaction intent) need those cards merged first (section 5).

## 3. Files and crates

### 3.0 Files touched

All paths under `spec/schemas/`. "Gen-owned" means the body schema is written by `scripts/gen-signed-artifact-schemas.py` from examples and `overrides` (freeze-README rule 8); the card edits the `overrides` entry and the examples only.

| File | Id | Change |
|---|---|---|
| `signed-artifact-schemas.json`, artifact `chio.http-receipt.v1` | http receipt | Add `overrides` for every member in 3.2 (gen-owned body `chio-wire/v1/receipt/http-receipt.schema.json`) |
| `signed-artifact-examples/chio.http-receipt.v1/captured-1..8.json` | http receipt | Delete (Ed25519 hex `kernel_key`); add `freeze-1.json` (mediated allow), `freeze-2.json` (deny with details), `freeze-3.json` (advisory observation) |
| `signed-artifact-schemas.json`, artifact `chio.compliance.certificate.v1` | compliance | `overrides` per 3.3; add `envelopeSchemaFile` `chio-wire/v1/compliance/certificate-envelope.schema.json` |
| `chio-wire/v1/compliance/certificate-envelope.schema.json` (new, hand-written) | compliance | Envelope `{body, signer, signature}` |
| `signed-artifact-examples/chio.compliance.certificate.v1/captured-1..3.json` | compliance | Delete; add `freeze-1.json` (supplied set), `freeze-2.json` (retained snapshot reference) |
| `signed-artifact-schemas.json`, three `chio.mcp.*` artifacts | mcp | `overrides` per 3.4 to 3.6; the existing four open pointers of `session-credential-call` stay (S1 list) |
| `signed-artifact-examples/chio.mcp.operator-approval.v1/captured-1..2.json`, `.../chio.mcp.session-credential.v1/captured-1.json`, `.../chio.mcp.session-credential-call.v1/captured-1..5.json` | mcp | Delete; add `freeze-1.json` each (call: `freeze-1` pending, `freeze-2` completed_unacknowledged, `freeze-3` acknowledged) |
| `signed-artifact-schemas.json`, artifact `chio.wasm-module.v1` | wasm module | `overrides` per 3.7; add `envelopeSchemaFile` `chio-wire/v1/runtime/wasm-module-sidecar.schema.json` |
| `chio-wire/v1/runtime/wasm-module-sidecar.schema.json` (new, hand-written) | wasm module | The `.wasm.sig` sidecar |
| `signed-artifact-examples/chio.wasm-module.v1/captured-1.json` | wasm module | Delete; add `freeze-1.json` |
| `chio-wire/v1/security/tool-manifest-v1.schema.json` (hand-written; registry `payloadSchemaFile`) | manifest | Members per 3.8 |
| `chio-wire/v1/security/signed-tool-manifest-v1.schema.json` (hand-written; registry `schemaFile`) | manifest | Envelope `{manifest, signature}`; `signer_key` deleted; the inline hybrid/P-256 patterns go (site map remaps to `signature`) |
| `signed-artifact-examples/chio.manifest.v1/captured-1..8.json` | manifest | Delete; add `freeze-1.json`, `freeze-2.json` (with `required_permissions` and `server_tools`) |
| `signed-artifact-schemas.json` row and body schema for `chio.bedrock.iam-principals.v1` (registered on main by a8s [R]; path chosen by a8s, expected `chio-wire/v1/runtime/bedrock-iam-principals-body.schema.json` with envelope `chio-runtime/v1/bedrock-iam-principals.schema.json` [U]) | bedrock | `overrides` per 3.9; envelope per 3.1 |
| `signed-artifact-examples/chio.bedrock.iam-principals.v1/*` (a8s writes one) | bedrock | Replace with `freeze-1.json` |
| `chio-wire/v1/{receipt,compliance,mcp,runtime,security}/examples/` with `schemas.json` | all | Valid and invalid examples named in section 7, with `invalid-expectations.json` pins |
| `scripts/schema-encoding-sites.json` | all | Remap every site of these files to `keyId` or `signature` (shared step item 2) |
| `COVERAGE.md` | all | One row per added envelope file (S2 option (b)) |

Generated outputs (registry rows, `MANIFEST.sha256`, codegen) follow from freeze-README section 5. No Rust, Go, TypeScript or Python source is edited by hand.

### 3.1 Shared envelope rules for this family

- **`SignedExportEnvelope<T>`** (Bedrock IAM principals; compliance certificate keeps its own type with the same shape): `{ "body": T, "signer": keyId, "signature": signature }`, `deny_unknown_fields`, camelCase is not used for these three members. `signerKey` (main: `crates/core/chio-core-types/src/receipt/lineage.rs:466-476` [V]) is deleted. The verifier resolves `signer` through its pinned `RoleKeyResolver` for the schema's role, refuses an unknown id before any signature work, and verifies wrapper v2 of the canonical `body` under `T::SCHEMA_ID`.
- **Flat signed structs** (http receipt, wasm sidecar): the wire object is the body members plus one `signature` member. The body is exactly the wire object without `signature`. The embedded signer key becomes `signer: keyId` (MASTER-PLAN 5.2).
- **Self-attested storage rows** (the three `chio.mcp.*` ids): `{record, signature}` rows in the edge's own SQLite, signed and verified with the edge's kernel key. The `signature` column changes from hex to `sig1.` text.
- **`keys` placement for all eight:** none. Every verifier in this family already holds a pinned key or set: receipt keys (`trusted_kernel_keys`, the HTTP authority's own key), the edge's own kernel key, the host's `trusted_guard_module_keys`, the manifest registry's `registered_key` (`crates/platform/chio-manifest/src/admission.rs:449` [V]), `TrustedIamPrincipalsKeys` [R a8s]. No member of any body names a key the verifier does not already pin, so no full key travels.
- **Hashes:** every digest member is SHA-256, 64 lowercase hex, `^[0-9a-f]{64}$`. No 128-hex validator remains.
- **Codegen:** typify emits `String` newtypes for `signature` text; per cutover-wave-items "Generated wire types over signature text derive Hash and Ord", the generator must not derive `Hash`, `Ord` or `PartialOrd` on them, and each Rust type below that holds a `Signature` gets `static_assertions::assert_not_impl_any!(T: Hash, Ord, PartialOrd)`.

### 3.2 `chio.http-receipt.v1`

**(a)** Role `Receipt` [R role-table-ruled row `chio.http-receipt.v1`]. Signed by the HTTP authority's kernel receipt key: `HttpReceipt::sign` (`crates/platform/chio-http-core/src/receipt.rs:193-226` [V]) called from `authority.rs:969, 995, 1135` [R]; built by `chio-tower` and `chio-api-protect` [R].

**(b) Frozen body** (`HttpReceiptBody`, `receipt.rs:127-160` [V]; wire `HttpReceipt`, `:37-122` [V]). Body and wire type gain `#[serde(deny_unknown_fields)]` (absent on main: finding F-E1).

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `id` | string | `^[0-9a-f]{64}$` | yes | Was untyped; now the body digest of (d) |
| `request_id` | string | 1..256 | yes | Cap added |
| `route_pattern` | string | 1..2048 | yes | Cap added |
| `method` | string enum | `GET`,`POST`,`PUT`,`PATCH`,`DELETE`,`HEAD`,`OPTIONS` (`method.rs:8-16` [V]) | yes | Enum closed in schema |
| `caller_identity_hash` | string | `^[0-9a-f]{64}$` | yes | Pattern added |
| `session_id` | string | 1..256 | no (absent, never null) | Cap added |
| `verdict` | object, tagged on `verdict` | `allow` (no other member); `deny` {`reason` 1..4096, `guard` 1..256, `http_status` integer 400..599, `details` optional `DenyDetails`}; `cancel` {`reason` 1..4096}; `incomplete` {`reason` 1..4096} (`verdict.rs`, enum `Verdict` [V]) | yes | Closed one-of, `additionalProperties: false` per arm |
| `verdict.details` (`DenyDetails`) | object | `tool_name`, `tool_server`, `requested_action`, `required_scope`, `granted_scope`, `reason_code`, `receipt_id` each string 1..256; `hint` 1..4096; `docs_url` 1..2048; all optional, none null (`verdict.rs` `DenyDetails` [V]) | no | Caps added |
| `receipt_kind` | string enum | `mediated_decision`, `trace_observation`, `advisory_evaluation` (`chio-core-types/src/receipt/kinds.rs:43-47` [V]) | yes | Closed |
| `boundary_class` | string enum | `prevent`, `detect_only`, `advisory_only`, `cannot_see` (`kinds.rs:64-69` [V]) | yes | Closed |
| `observation_outcome` | string enum | `observed`, `evaluated`, `dropped` (`kinds.rs:87-90` [V]) | no | Closed |
| `tool_origin` | string enum | `caller_executed`, `chio_internal`, `host_executed_provider_reported`, `host_executed_unmediated` (`kinds.rs:107-112` [V]) | yes | Closed |
| `redaction_mode` | string enum | `none`, `summary`, `redacted` (`kinds.rs:130-134` [V]) | yes | Closed |
| `actor_chain` | array of `ActorRef` | `$ref` f1-kernel-artifacts receipt def; maxItems 16 | no (omitted when empty) | maxItems added [U the 16: no cap on main] |
| `evidence` | array of `GuardEvidence` | `$ref` f1-kernel-artifacts receipt def; maxItems 64 | no (omitted when empty) | maxItems added [U the 64] |
| `response_status` | integer | 100..599 | yes | Range added |
| `timestamp` | integer | 0..9007199254740991, unix seconds | yes | Range added |
| `content_hash` | string | `^[0-9a-f]{64}$` | yes | Pattern added; main writes `""` when the request had no content hash (`authority.rs` `input.content_hash.unwrap_or_default()` [V, near :962]); the wave writes SHA-256 of the empty content instead (F-E2) |
| `policy_hash` | string | `^[0-9a-f]{64}$` | yes | Pattern added |
| `trust_level` | string enum | `mediated`, `verified`, `advisory` (`kinds.rs:11-25` [V]) | yes | Closed |
| `capability_id` | string | 1..256 | no | Cap added |
| `metadata` | any JSON (null allowed and signed, `receipt.rs:109-115` [V]) | open by design, S1 list pointer `/metadata`; the Rust reader caps the whole receipt at the HTTP body limit | no | Unchanged; S1 |
| `signer` | string | `keyId` | yes | **Was `kernel_key: PublicKey`** (`:117-118`, `:159` [V]) |
| `signature` (wire only) | string | `signature` def (`sig1.`, 6175) | yes | Was Ed25519 hex; not part of the body |

**(c) `keys`:** none. The verifier resolves `signer` through its pinned `Receipt` `RoleKeyResolver`. `verify_integrity_embedded_key` (`receipt.rs:260-278` [V]) is deleted; its callers `evaluation.rs:50` and `chio-control-plane/src/evidence_export.rs:589` [V] take the resolver (F-E3).

**(d) Identity:** `id` = SHA-256(`"chio.http.receipt.body-digest.v1"` || 0x00 || canonical JSON of the body with the `id` member removed). Main computes the same shape with no domain string (`compute_http_receipt_id`, `receipt.rs:395-405` [V]); the domain string is the change. The id covers `signer` and never `signature`. `finalize_decision_receipt` (`authority.rs` near :980-1000 [V]) keeps linking the final receipt to the decision receipt by this id inside `metadata`.

**(e) Binding members.** Audience: absent; a receipt is evidence for any verifier, and confused deputy is stopped by the wrapper schema id and the `Receipt` role. Purpose: carried by `receipt_kind`, `boundary_class`, `trust_level` (main already refuses any combination other than mediated or observation, `validate_authority_semantics`, `:170-189` [V]). Subject KeyId: absent; HTTP callers need not hold a Chio key, so the caller is bound by `caller_identity_hash`. Expiry: absent; a receipt records a past event, and replay of a receipt asserts nothing new. Sequence: absent; ordering comes from the receipt log and checkpoint (f1-kernel-artifacts). Replay of a decision receipt as a final receipt is stopped by `metadata.chio_http_status_scope` (`receipt.rs:27-31` [V]) which is inside the signed body.

**(f) Wire type:** `HttpReceipt` and `HttpReceiptBody` get `#[serde(deny_unknown_fields)]`; `HttpReceipt` holds a `Signature` and must not derive `Hash`, `Ord`, `PartialOrd` (`assert_not_impl_any!`). The gen-owned schema today types every member as bare `string` (`chio-wire/v1/receipt/http-receipt.schema.json` [V]); the overrides above replace that.

**(g) Negative tests** (wave 4 card for `chio-http-core`): `http_receipt_with_unknown_member_is_refused`; `http_receipt_signed_by_a_key_outside_the_receipt_resolver_is_refused`; `http_receipt_whose_id_is_not_the_domain_separated_body_digest_is_refused`; `http_receipt_id_does_not_change_when_resigned` (two hedged signatures, one id); `http_receipt_signature_under_chio_receipt_v1_does_not_verify_as_http_receipt`; `http_receipt_with_empty_content_hash_is_refused`; `http_receipt_with_kernel_key_member_is_refused` (old form). Schema: invalid examples `http-receipt-kernel-key.json` (`{path: "", keyword: "additionalProperties"}`), `http-receipt-bad-signer.json` (`/signer`, `pattern`), `http-receipt-status-600.json` (`/response_status`, `maximum`).

### 3.3 `chio.compliance.certificate.v1`

**(a)** Role `Receipt` [R w1b 3.4, chio-lead ruling: the verifier requires the signer to be the kernel key that signed the session receipts]. Signed at `crates/protocol/chio-acp-proxy/src/compliance.rs:512` [V] (generation refuses unless the signer equals the receipts' kernel key, `:486` [V]); called by `chio-cli/src/cert.rs:80` [V]. Verified at `compliance.rs:599-625` [V].

**(b) Frozen body** (`ComplianceCertificateBody`, `compliance.rs:246-285` [V], already `deny_unknown_fields`). Envelope `ComplianceCertificate` (`:288-297` [V]) becomes `{body, signer, signature}`.

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.compliance.certificate.v1` | yes | const added |
| `session_id` | string | 1..1024 (the code's id cap, `bundle.rs:122` [V]) | yes | Cap added |
| `issued_at` | integer | 0..2^53-1 | yes | |
| `receipt_count` | integer | 1..2^53-1 | yes | |
| `first_receipt_at`, `last_receipt_at` | integer | 0..2^53-1 | yes | |
| `all_signatures_valid` | boolean | const `true` (generation writes only `true`, `:497` [V]) | yes | const added |
| `chain_continuous` | boolean | const `true` (`:499` [V]) | yes | const added |
| `scope_compliant`, `budget_compliant`, `guards_compliant` | boolean | | yes | |
| `anomalies` | array of string | maxItems 0 (generation writes `Vec::new()`, `:503` [V]) | yes | Closed to empty |
| `receipt_signer` | string | `keyId` | yes | **Was `kernel_key: PublicKey`** (`:273-274` [V]) |
| `receipt_set_digest` | string | `^[0-9a-f]{64}$` | yes | **Domain and input change**, see (d) and F-E4 |
| `compliance_profile_digest` | string | `^[0-9a-f]{64}$` | yes | Unchanged (SHA-256 over canonical `ProfileCommitment` whose `schema` member is `chio.acp.compliance-profile.v1`, `bundle.rs:120-154` [V]; no signature input) |
| `invocation_count` | integer | 0..`receipt_count` | yes | |
| `checks` | object | 4 members `tool_targets`, `required_guards`, `allowed_mediated_receipt_limit`, `tenant`, each enum `not_evaluated`, `not_applicable`, `passed` (`bundle.rs:32-47` [V]) | yes | Closed |
| `coverage` | object, tagged on `kind` | `supplied_receipt_set` (no other member) or `retained_snapshot_reference` {`session_id` 1..1024, `tenant_id` optional 1..1024, `snapshot_end_entry_seq` 1..2^53-1, `archived_through_entry_seq` 0..`snapshot_end_entry_seq`, `checkpoint_digest` 64-hex} (`bundle/coverage.rs:10-20` [V]) | yes | **`checkpoint` (a whole signed `KernelCheckpoint`) becomes `checkpoint_digest`**, the f1-kernel-artifacts checkpoint body digest; the checkpoint travels in the certificate bundle beside the envelope, unsigned by this certificate (F-E5) |

Envelope: `signer` (`keyId`, must equal `body.receipt_signer`), `signature` (`signature` def). `signer_key` deleted.

**(c) `keys`:** none. `ComplianceConfig::trusted_kernel_keys` (`compliance.rs:242`, a `BTreeSet<String>` of hex keys [V]) becomes a `Receipt` `RoleKeyResolver` over `KeyId`; the trust check runs before signature verification (main verifies first, `:600-608` [V]).

**(d) Identity:** certificate id = SHA-256(`"chio.compliance.certificate.body-digest.v1"` || 0x00 || canonical body). `receipt_set_digest` = SHA-256 of `"chio.acp.compliance-receipt-set.v2"` || 0x00 || count (u64 BE) || per entry (`seq` u64 BE, entry-seq presence byte, optional entry-seq u64 BE, the receipt's 32-byte body-digest id). Main's v1 hashes `canonical_json_bytes(&entry.receipt)` with the signature inside (`bundle.rs:234-302` [V]).

**(e) Binding members.** Audience: absent; the certificate is a public statement about one session. Purpose: the schema id. Subject: `receipt_signer` binds the certificate to the kernel whose receipts it covers; `session_id` binds the session. Expiry: absent (historical attestation); freshness is `issued_at`, checked `<= now` (`:735-740` [V]). Sequence: absent; ordering of the covered set is inside `receipt_set_digest`. Confused deputy (a receipt key certifying another kernel's receipts) is stopped by `signer == receipt_signer`.

**(f) Wire type:** both types keep `deny_unknown_fields`; `ComplianceCertificate` holds a `Signature`: no `Hash`/`Ord`/`PartialOrd`.

**(g) Negative tests** (wave 4 card for `chio-acp-proxy`): `certificate_signed_by_an_untrusted_key_is_refused_before_signature_verification`; `certificate_whose_signer_differs_from_receipt_signer_is_refused`; `receipt_set_digest_is_unchanged_when_a_receipt_is_resigned`; `receipt_set_digest_changes_when_a_receipt_body_changes`; `coverage_checkpoint_whose_body_digest_differs_is_refused`; `certificate_with_a_nonempty_anomalies_list_is_refused`; `certificate_with_signer_key_member_is_refused`.

### 3.4 `chio.mcp.operator-approval.v1`

**(a)** Role `Receipt` [R role-table-ruled]. Signed by the remote MCP runtime's kernel key at `crates/protocol/chio-mcp-remote/src/remote_mcp/approvals.rs:147-155` [V]. The ruled table says "signed, never verified"; that is wrong: `load_record` verifies it under the same key on every read (`approvals/records.rs:31-56` [V]). Role unchanged; see E-S3.

**(b) Frozen body** (`ApprovalRecord`, `approvals.rs:44-61` [V], `deny_unknown_fields`). Row envelope `SignedRecord {record, signature}` (`:63-68` [V]).

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.mcp.operator-approval.v1` | yes | const added |
| `id` | string | `^approval-[0-9a-f]{64}$` (locator, `record_id`, `:157-160` [V]) | yes | Pattern added |
| `session_id` | string | 1..256 | yes | Cap added |
| `capability_id` | string | 1..256 | yes | Cap added |
| `subject` | string | `keyId` | yes | **Was `PublicKey`** (`:51` [V]) |
| `policy_fingerprint`, `runtime_contract_fingerprint` | string | `^[0-9a-f]{64}$` [U the form on main; read as SHA-256 hex] | yes | Pattern added |
| `request_id` | string | 1..256 (`:198-199` [V]) | yes | |
| `arguments` | object | open by design (S1 pointer `/arguments`); must be an object (`:197` [V]) | yes | S1 |
| `intent` | object | `$ref` f1-approval `GovernedTransactionIntent` | yes | Follows f1-approval |
| `created_at`, `expires_at` | integer | 0..2^53-1; `expires_at - created_at` 1..3600 (`:195-196` [V]) | yes | |
| `decision_digest` | string | `^[0-9a-f]{64}$`, the f1-approval token body digest | no | **Was `decision: GovernedApprovalToken`** (a signed token inside this signed body, `:59-60` [V]); the token is stored in its own column beside the row (F-E6) |

Row: `signature` changes from Ed25519 to `sig1.`.

**(c) `keys`:** none; the record key is the edge's own kernel key (`storage`, `:144` [V]).

**(d) Identity:** no artifact id is computed over the record on main; the row is located by `id` = `"approval-"` || SHA-256(canonical `[session_id, request_id]`) (`:157-160` [V]), which takes no signed bytes and stays. Reserved body digest, if one is ever needed: SHA-256(`"chio.mcp.operator-approval.body-digest.v1"` || 0x00 || canonical record).

**(e) Binding members.** Audience: the edge's own key; nothing leaves the edge signed. Purpose: schema id and `intent`. Subject: `subject` KeyId binds the approval to the capability subject. Expiry: `expires_at`, capped at the capability's expiry (`:84` region [V]). Sequence: absent; `UNIQUE(session_id, request_id)` (`:140` [V]) stops a second record. Residual: a party with write access to the session database can restore an older signed row (E-S4).

**(f) Wire type:** `SignedRecord` holds a `Signature`: no `Hash`/`Ord`.

**(g) Negative tests** (wave 6 card for `chio-mcp-remote`): `approval_row_signed_by_another_key_is_refused`; `approval_row_moved_to_another_id_is_refused`; `approval_row_with_an_embedded_token_member_is_refused`; `approval_decision_token_whose_digest_differs_from_decision_digest_is_refused`; `approval_with_subject_public_key_member_is_refused`.

### 3.5 `chio.mcp.session-credential.v1`

**(a)** Role `Receipt` [R]. Signed at `crates/protocol/chio-mcp-remote/src/remote_mcp/session_credentials.rs:330-334` (call `keypair.sign_wrapped` near `:331` [V]); verified on lookup at `:398-400` [V].

**(b) Frozen body** (`SessionCredential`, `:67-82` [V], `rename_all = "camelCase"`, `deny_unknown_fields`).

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.mcp.session-credential.v1` | yes | |
| `tokenHash` | string | `^[0-9a-f]{64}$` (SHA-256 of the bearer secret, `:273` [V]) | yes | Pattern added; see F-E7 |
| `sessionId` | string | 1..256 | yes | |
| `subject` | string | `keyId` | yes | **Was `subjectKey`, the hex of the agent's public key** (`:73`, `:275` [V]) |
| `capabilityIds` | array of string | items 1..256, maxItems 64, unique | yes | Caps added [U the 64] |
| `serverId` | string | 1..256 | yes | |
| `endpointPath` | string | 1..2048 | yes | |
| `authModeFingerprint`, `policyFingerprint` | string | `^[0-9a-f]{64}$` [U form] | yes | |
| `allowedTools` | array of string | items 1..256, 1..128 items, sorted, unique (`:198-220` [V]) | yes | |
| `issuedAt`, `expiresAt` | integer | 0..2^53-1; `expiresAt - issuedAt` 1..3600 (`MAX_TTL_SECONDS`, `:15` [V]) | yes | |

Row: `signature` column changes from hex (`signature.to_hex()`, near `:339` [V]) to `sig1.` text.

**(c) `keys`:** none (edge's own kernel key).

**(d) Identity:** none computed on main; the row is located by `tokenHash`. Reserved domain `"chio.mcp.session-credential.body-digest.v1"`.

**(e) Binding members.** Audience: `serverId` and `endpointPath` bind the credential to this edge's endpoint. Subject: `subject` KeyId. Expiry: `expiresAt`. Purpose: `allowedTools`. Sequence: absent; one row per `sessionId` (primary key, `:121` [V]), revocation deletes it.

**(f)** As 3.4.

**(g) Negative tests:** `session_credential_row_signed_by_another_key_is_refused`; `session_credential_with_subject_key_hex_member_is_refused`; `session_credential_row_whose_token_hash_differs_from_lookup_is_refused`; `session_credential_with_more_than_128_tools_is_refused`.

### 3.6 `chio.mcp.session-credential-call.v1`

**(a)** Role `Receipt` [R]. Signed near `session_credentials.rs:626` (`keypair.sign_wrapped(CALL_SCHEMA, ..)` [V]); verified near `:588` [V].

**(b) Frozen body** (`CredentialCall`, `:42-60` [V], camelCase, `deny_unknown_fields`).

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.mcp.session-credential-call.v1` | yes | |
| `sessionId` | string | 1..256 | yes | |
| `subject` | string | `keyId` | yes | **Was `subjectKey` hex** (`:47` [V]) |
| `capabilityIds` | array of string | as 3.5 | yes | |
| `serverId` | string | 1..256 | yes | |
| `requestId` | string | 1..256 | yes | |
| `requestHash`, `parameterHash` | string | `^[0-9a-f]{64}$` | yes | |
| `toolName` | string | 1..256 | yes | |
| `startedAt` | integer | 0..2^53-1 | yes | |
| `state` | string enum | `pending`, `completed_unacknowledged`, `acknowledged` (`:734, 760, 888` [V]) | yes | **Closed** (main: free `String`) |
| `response` | any JSON or null | open by design; the four S1 pointers already in `overrides` stay; a JSON-RPC response that may hold whole receipts | yes (nullable) | S1 |
| `deliveryAck` | object | `schema` const `chio.mcp.delivery-ack.v1`, `requestId` 1..256, `requestHash`, `resultHash` 64-hex, `receiptId` 64-hex (f1 receipt id), `acknowledgement` 1..256 (`:31-40` [V]) | no | Caps added |
| `reservationId` | string | 1..256 | yes | |

**(c) `keys`:** none. **(d) Identity:** none computed on main; row keyed `(session_id, request_id)` (`:127-129` [V]). Reserved domain `"chio.mcp.session-credential-call.body-digest.v1"`. The `response` member can hold signed receipts; no digest or id is taken over it, and none may be added without moving the receipts out first.

**(e) Binding members.** Subject and audience as 3.5. Sequence: `state` only moves forward (`:795, 885-895` [V]); rollback of a row by a database writer is the E-S4 residual. Expiry: inherited from the credential.

**(f)** As 3.4. **(g) Negative tests:** `credential_call_with_unknown_state_is_refused`; `credential_call_row_signed_by_another_key_is_refused`; `credential_call_with_subject_key_hex_member_is_refused`; `acknowledged_call_cannot_be_rewritten_to_pending`.

### 3.7 `chio.wasm-module.v1`

**(a)** Role `GuardModule` [R w1b 3.4]. Signer: the guard publisher through `crates/products/chio-cli/src/guards/sign.rs:35`. The CLI publication path `src/guard/publish.rs:33-56` must bind and transport the sidecar. Lines 183-235 concern pull. Verifier: `verify_signed_module` (`crates/guards/chio-wasm-guards/src/manifest.rs:278-339` [V]).

**(b) Frozen body** (the statement built in `signed_module_message`, `manifest.rs:194-211` [V]) and sidecar (`SignedWasmModule`, `:102-114` [V], no `deny_unknown_fields` on main: F-E1).

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `module_hash` | string | `^[0-9a-f]{64}$`, SHA-256 of the `.wasm` bytes | yes | Main accepts `0x` and upper case at compare time but signs the raw text (`:263-266, 291-292, 325-330` [V]); frozen to lowercase, no prefix |
| `module_name` | string | 1..256 | yes | |
| `version` | string | 1..64 | yes | |
| `signer` | string | `keyId` | yes | **Was `signer_public_key`, Ed25519 hex** (`:110-111, 203` [V]) |
| `signature` (sidecar only) | string | `signature` def | yes | Was Ed25519 hex |

The `GuardManifest` YAML (`manifest.rs:56-92` [V]) is an unsigned operator file and is not frozen here; its `signer_public_key` becomes a `keyId` and `allow_unsigned` is deleted by the wave card [R cutover-wave-items (c)].

**Descriptor transport (23:43 ET, G1 approved).** Require the exact five-member `SignedWasmModule` object above as `module_signature` in the closed `chio.guard.config.v2` OCI config. Keep the top-level `signer` KeyId equal to the nested signer and manifest pin. Preserve the three layers and the config descriptor digest. The cached `config.json` carries the same object. Reject missing, duplicate, unknown or legacy members. Only the four-member statement enters the signature preimage. The registry (w2-sweep-3) transports the descriptor, the CLI (w6) verifies publication inputs and the loader (w4-guards) re-verifies the actual immutable module bytes, name, version and authorized signer before every local, pulled, offline, reloaded or restored instantiation.

**(c) `keys`:** none. The host holds `trusted_guard_module_keys` [R]; a manifest pin outside that set is refused.

**(d) Identity:** module statement digest = SHA-256(`"chio.guard.wasm-module.body-digest.v1"` || 0x00 || canonical statement). Nothing on main computes one; the module itself is identified by `module_hash`, which is over the module bytes, not over any signature.

**(e) Binding members.** Purpose: schema id. Subject: `module_hash` (the bytes) plus `module_name` and `version`, which the loader compares with the manifest. Audience: absent; a publisher signature is meant for every host that pins the publisher. Expiry: absent. Sequence: absent; residual downgrade to an older signed version of the same module is possible wherever the operator's manifest names that older version (E-S5).

**(f) Wire type:** `SignedWasmModule` gains `deny_unknown_fields`; holds a `Signature`: no `Hash`/`Ord`.

**(g) Negative tests:** the required tests of cutover-wave-items (c) (`correctly_signed_module_is_admitted`, unsigned module, empty trusted set, signer outside the set, changed bytes, changed name or version, other role, leftover `sigstore-bundle.json`), plus `registry_descriptor_without_module_signature_is_refused`, `descriptor_signer_mismatch_is_refused`, `cached_signature_swap_is_refused_on_reload`, `wasm_sidecar_with_unknown_member_is_refused`, `wasm_sidecar_with_signer_public_key_member_is_refused`, `wasm_statement_with_uppercase_or_0x_module_hash_is_refused`.

### 3.8 `chio.manifest.v1`

**(a)** Role `Manifest` [R w1b 3.4]. Not in tranche 1 (freeze-README section 3) [V]. Production signers: `chio-cli` `mcp provision` (`crates/products/chio-cli/src/cli/mcp/provision.rs:898`, `provision/discovery/launch.rs:57` [V]) through `chio_manifest::sign_manifest` (`crates/platform/chio-manifest/src/lib_parts/part_01.inc:568-584` [V]); `chio-a2a-edge/src/edge.rs:124` is a test helper (`test_registry_from_unverified_manifests`, `:110` [V]). Verifier: `verify_manifest` (`chio-manifest/src/lib.rs`, after `include!` [V]) against the registry's `registered_key` (`admission.rs:449` [V]) and in `chio-cage` [V `lib.rs:1651`, test].

**(b) Frozen body** (`ToolManifest`, `part_01.inc:54-103` [V], `deny_unknown_fields`; hand-written schema `chio-wire/v1/security/tool-manifest-v1.schema.json` [V]).

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.manifest.v1` | yes | |
| `server_id` | string | 1..256 | yes | Cap added |
| `name` | string | 1..256 | yes | Cap added |
| `description` | string | 1..4096, never null | no | Cap added |
| `version` | string | 1..64 | yes | Cap added |
| `tools` | array of `toolDefinition` | 1..512 items, unique `name` [U the 512] | yes | maxItems added |
| `tools[].name` | string | 1..256 | yes | |
| `tools[].description` | string | 0..4096 | yes | |
| `tools[].input_schema`, `tools[].output_schema` | object | open by design (S1 pointers `/tools/*/input_schema`, `/tools/*/output_schema`) | in yes / out no | S1 |
| `tools[].pricing`, `annotations`, `latency_hint`, `flow` | object | unchanged `$defs` of the hand-written schema; no key or signature inside [V] | as main | None |
| `server_tools` | array of enum | `computer_use`, `bash`, `text_editor`; 1..3 unique (`part_01.inc:131-140` [V]) | no | |
| `required_permissions` | object | `read_paths`, `write_paths` arrays of string 1..4096, maxItems 256; `network_destinations` maxItems 256; `environment_variables` maxItems 256; `native_syscall_profile` enum from `chio-cage-plan` (`part_01.inc:285-330` [V]) | no | Caps added [U the 256s] |
| `signer` | string | `keyId` | yes | **Was `public_key`, Ed25519 hex** (`:101-102` [V]); `validate_manifest` accepts any non-empty text today (test `validate_allows_unsigned_demo_public_key`, `:699-701` [V]): F-E8 |

Envelope `SignedManifest` (`:513-523` [V]): `{manifest, signature}`. `signer_key` deleted (its equality check with `public_key`, `:586-600` [V], becomes `manifest.signer == resolved key id`).

**(c) `keys`:** none; the registry pins `registered_key` per server.

**(d) Identity:** `manifest_digest` = SHA-256(`"chio.manifest.tool-manifest.body-digest.v1"` || 0x00 || canonical manifest). Main computes `manifest_digest` over `signed.manifest` with no domain (`admission.rs:450-451` [V]) and also `signed_manifest_digest` over the whole `SignedManifest`, signature included (`admission.rs:342-343, 387-388` [V]), which feeds `registry_digest` and `authorization_digest` (`:344-360, 365-400` [V]). F-E9: `signed_manifest_digest` is deleted and the two digests that consumed it take `manifest_digest` and the signer `KeyId`.

**(e) Binding members.** Audience: absent; a tool server's manifest is for any host that pins it. Subject: `server_id` and `signer`. Purpose: schema id. Expiry: absent. Sequence: `version` is descriptive only; the registry refuses a second manifest for one server (`admission.rs:452-455` [V]); downgrade to an older signed manifest of the same server is the E-S5 residual.

**(f) Wire type:** `SignedManifest` holds a `Signature`: no `Hash`/`Ord`; `ToolManifest` keeps `deny_unknown_fields`.

**(g) Negative tests** (wave 5 card for `chio-manifest`, wave 6 for `chio-cli`): `manifest_whose_signer_is_not_the_registered_key_is_refused`; `manifest_with_public_key_member_is_refused`; `manifest_with_non_key_id_signer_text_is_refused` (replaces `validate_allows_unsigned_demo_public_key`, delete with #2054); `registry_digest_is_unchanged_when_a_manifest_is_resigned`; `manifest_signature_under_another_schema_id_is_refused`.

### 3.9 `chio.bedrock.iam-principals.v1`

**(a)** Role `OperatorConfig` [R CR-5, w1b section 11]. Registered on main by card a8s; body from a8s section 5 (`IamPrincipalsConfig` in `chio-tool-call-fabric/src/bedrock_iam.rs`, new) [R], not from main's TOML type (`crates/protocol/chio-bedrock-converse-adapter/src/iam_principals.rs:89-111` [V]). Signer: `chio runtime bedrock-iam-principals sign` [R a8s].

**(b) Frozen body.**

| Member | JSON type | Bound | Req | Change from main / a8s |
|---|---|---|---|---|
| `config_version` | integer | const 1 | yes | |
| `default_action` | string | const `deny` | yes | |
| `mapping` | array | 1..1024 items [U the 1024] | yes (no default, a8s) | maxItems added |
| `mapping[].match` | string | 1..2048, an ARN or `*` pattern | yes | Cap added |
| `mapping[].owner` | string | 1..256 | yes | Cap added |
| `mapping[].notes` | string | 1..4096, absent rather than null | no | Cap added |

Envelope per 3.1: `{body, signer, signature}`.

**(c) `keys`:** none. `TrustedIamPrincipalsKeys` holds `KeyId` values [R a8s section 10 row 4].

**(d) Identity:** SHA-256(`"chio.bedrock.iam-principals.body-digest.v1"` || 0x00 || canonical body). Nothing computes one today.

**(e) Binding members.** Purpose: schema id. Audience: absent; one operator file may serve several adapter hosts by design. Subject: n/a. Expiry and sequence: absent, matching the other `OperatorConfig` files; a party able to write the config path can restore an older signed file (E-S4). The wave keeps the a8s order: empty trusted set refuses before the file is read.

**(f)** `IamPrincipalsConfig` and `IamPrincipalMapping` keep `deny_unknown_fields` [R a8s]; the envelope holds a `Signature`: no `Hash`/`Ord`.

**(g) Negative tests:** a8s section 7 set [R], plus `iam_principals_signed_under_another_role_is_refused`, `iam_principals_envelope_with_signer_key_member_is_refused`, `iam_principals_with_config_version_2_is_refused`.

### 3.10 Anchor discovery artifact (decision, no id)

`AnchorDiscoveryArtifact` (`crates/economy/chio-anchor/src/discovery.rs:123-131` [V]) carries schema text `chio.anchor-discovery.v1` (`:13` [V]) but is not a registered wrapper id and has no signature. It embeds an Ed25519 `SignedWeb3IdentityBinding`, EVM addresses and a `solana_cluster` member (`:18-41` [V]). `build_anchor_discovery_artifact`, `build_anchor_discovery_artifact_with_runtime` and `verify_proof_bundle_with_discovery` are exported (`chio-anchor/src/lib.rs:69-71` [V]) and called only by the crate's own tests (`lib.rs:742-857` [V]); `git grep` in `crates/products`, `crates/platform`, `crates/protocol`, `crates/economy`, `crates/trust`, `crates/kernel` finds no other caller [V]. The only other reference is `docs/standards/CHIO_ANCHOR_DISCOVERY_EXAMPLE.json` [V].

**Recommendation: delete, do not sign.** By the lead's criterion (nothing signs or verifies it in production) it is a library-only path, the D1 rule of role-table-ruled. The wave 4 card for `chio-anchor` deletes `discovery.rs`, its re-exports, the three tests, and the standards example; freshness stays with the caller of `verify_proof_bundle` (pinned by a8u). No schema id is registered. If the steward wants it kept, the alternative is a new id under `OperatorConfig` (the operator declares its service inventory and lane policy, and no kernel key may sign it), verified against the pinned operator `KeyId`; that needs a registration and is listed as E-S2.

Required in the wave card either way: `git grep -n 'verify_proof_bundle_with_discovery\|AnchorDiscoveryArtifact' -- crates docs` prints nothing (delete), or `discovery_artifact_not_signed_by_the_pinned_operator_cannot_change_the_result` (keep).

## 4. Plan corrections that apply

- MASTER-PLAN 3 (one suite, no algorithm member, `KeyId` 64 hex, `sig1.`), 3.1 (roles enforced where trust is decided; `RoleSigner` refuses other schemas), 5.2 (signer member named `signer`), 5.5 (no algorithm fields in Chio-native evidence).
- Role-table-ruled rows for `chio.http-receipt.v1` and the three `chio.mcp.*` ids (Receipt), and the lead's D1 criterion used in 3.10; w1b 3.4 rows `Receipt` (compliance certificate), `Manifest`, `GuardModule`; w1b section 11 CR-5 row.
- cutover-wave-items: Sigstore item (c) (guard modules) and (b) (Bedrock); "Hedged signing breaks identity hashes"; "Generated wire types over signature text derive Hash and Ord"; "Body freeze questions from card a8u" (3.10).
- freeze-README rules 1 to 9 and S1 (open members listed above by pointer).

## 5. Dependencies and overlaps

- **Must merge first:** freeze-README section 4; f1-kernel-artifacts (receipt `ActorRef`, `GuardEvidence`, receipt body-digest id used by 3.3 and 3.6, checkpoint body digest used by 3.3); f1-approval (`GovernedTransactionIntent`, token body digest used by 3.4).
- **Overlaps:** T2-6 lists `chio-wire/v1/receipt/` including the http receipt (E-S1). The f2 CLI and operator-config card freezes the other `OperatorConfig` files; 3.9 uses the same envelope and the same absent-expiry choice and must stay consistent with it. a8s registers `chio.bedrock.iam-principals.v1` on main; this card only freezes the body.
- **Wave cards that change the Rust:** wave 4 (`chio-http-core`, `chio-tower`, `chio-api-protect`, `chio-acp-proxy`, `chio-wasm-guards`, `chio-guard-registry`, `chio-bedrock-converse-adapter`, `chio-tool-call-fabric`, `chio-anchor`), wave 5 (`chio-manifest`, `chio-cage`, `chio-control-plane` evidence export), wave 6 (`chio-mcp-remote`, `chio-cli` guard publish, cert, mcp provision, runtime signing).

## 6. Must not change

- Wrapper v2 layout, the encodings defs, and the role rows of these ids.
- The http receipt authority-semantics rule (`validate_authority_semantics`), the status-scope metadata keys, and the decision-to-final link by receipt id.
- `compliance_profile_digest` and its `chio.acp.compliance-profile.v1` commitment.
- The MCP rows' table layout, uniqueness constraints and locator ids.
- The tool-manifest flow and permission semantics; only caps and the signer member change.
- Bedrock resolution semantics (a8s section 6).

## 7. Tests

Per id, as listed under (g) in 3.2 to 3.10. Schema examples (valid ones validate; each invalid one is pinned by `{path, keyword}`):

| Dir | Valid | Invalid (pin) |
|---|---|---|
| `receipt/examples/` | `http-receipt-allow.json`, `http-receipt-deny.json` | `http-receipt-kernel-key.json` (`""`, `additionalProperties`), `http-receipt-bad-signer.json` (`/signer`, `pattern`), `http-receipt-status-600.json` (`/response_status`, `maximum`) |
| `compliance/examples/` | `certificate-supplied.json`, `certificate-snapshot.json` | `certificate-anomaly.json` (`/body/anomalies`, `maxItems`), `certificate-signer-key.json` (`""`, `additionalProperties`), `certificate-embedded-checkpoint.json` (`/body/coverage`, `additionalProperties`) |
| `mcp/examples/` | `operator-approval.json`, `session-credential.json`, `session-credential-call-pending.json` | `operator-approval-token.json` (`""`, `additionalProperties`), `session-credential-subject-key.json` (`""`, `additionalProperties`), `session-credential-call-state.json` (`/state`, `enum`) |
| `runtime/examples/` | `wasm-module-sidecar.json`, `bedrock-iam-principals.json` | `wasm-module-0x-hash.json` (`/module_hash`, `pattern`), `bedrock-version-2.json` (`/body/config_version`, `const`) |
| `security/examples/` | `signed-tool-manifest.json` | `signed-tool-manifest-signer-key.json` (`""`, `additionalProperties`), `tool-manifest-demo-key.json` (`/manifest/signer`, `pattern`) |

w1b `tests/role_signer.rs` additions: `receipt_role_signs_http_receipt_compliance_certificate_and_mcp_records`; `capability_and_operator_config_roles_refuse_the_http_receipt`; `guard_module_role_signs_only_the_wasm_module_statement`; `manifest_role_refuses_guard_modules_and_guard_module_refuses_tool_manifests`; `operator_config_signs_the_bedrock_iam_principals` (already in a8s/w1b as `bedrock_iam_principals_is_refused_by_every_role_but_operator_config` [R]).

Deleted with #2054 in the wave cards: `validate_allows_unsigned_demo_public_key` (`chio-manifest`), the three discovery tests in `chio-anchor/src/lib.rs:740-900` if 3.10 is ruled delete.

## 8. Acceptance evidence

The lane runs freeze-README section 5 in order; each must exit 0 and `gen-signed-artifact-schemas.py --check` must print nothing. Then these must print nothing:

```sh
git grep -nE '"(kernel_key|signer_key|signerKey|signer_public_key|subjectKey|public_key)"' -- spec/schemas/chio-wire/v1/receipt/http-receipt.schema.json spec/schemas/chio-wire/v1/compliance spec/schemas/chio-wire/v1/mcp spec/schemas/chio-wire/v1/runtime/wasm-module.schema.json spec/schemas/chio-wire/v1/runtime/wasm-module-sidecar.schema.json spec/schemas/chio-wire/v1/security/tool-manifest-v1.schema.json spec/schemas/chio-wire/v1/security/signed-tool-manifest-v1.schema.json
git grep -nE 'ed25519|p256:|p384:|hybrid:|mldsa65|\{128\}' -- spec/schemas/chio-wire/v1/security/signed-tool-manifest-v1.schema.json spec/schemas/chio-wire/v1/mcp spec/schemas/chio-wire/v1/compliance
ls spec/schemas/signed-artifact-examples/chio.http-receipt.v1/captured-* spec/schemas/signed-artifact-examples/chio.manifest.v1/captured-* 2>/dev/null
```

## 9. Unverified

- The maxItems numbers marked [U] (actor chain 16, evidence 64, capability ids 64, tools 512, permission lists 256, IAM mappings 1024): main has no cap; the numbers are the author's and the wave may tighten them.
- The form of `policy_fingerprint`, `runtime_contract_fingerprint`, `auth_mode_fingerprint` (read as SHA-256 hex, not checked at their producers).
- How `content_hash` is computed in `chio-tower` and `chio-api-protect`.
- The exact schema paths a8s chooses for the Bedrock body and envelope.
- Whether `crate::input::decode` in `chio-wasm-guards` refuses unknown members already (F-E1 assumes not).
- Line numbers for the session-credential sign and verify calls are offsets read from a partial dump (`:331`, `:398-400`, `:588`, `:626`); the names are [V].

## Findings on main

- **F-E1.** `HttpReceipt`, `HttpReceiptBody` (`chio-http-core/src/receipt.rs:36-37, 126-127` [V]) and `SignedWasmModule` (`chio-wasm-guards/src/manifest.rs:102` [V]) lack `deny_unknown_fields`; unknown members are dropped silently on read. Fix: add it (3.2, 3.7).
- **F-E2.** An http receipt can carry `content_hash: ""` (`authority.rs` `unwrap_or_default`, near :962 [V]). Fix: hash of empty content; schema pattern refuses `""`.
- **F-E3.** Http receipts are verified only under their embedded key (`receipt.rs:260-278`; callers `evaluation.rs:50`, `chio-control-plane/src/evidence_export.rs:589` [V]); trust is "established separately" (`:371-372` [V]). Fix: verification takes the `Receipt` resolver; embedded-key verify is deleted.
- **F-E4.** Compliance `receipt_set_digest` hashes each full signed receipt, signature included (`chio-acp-proxy/src/compliance/bundle.rs:282-302` [V]). With hedged signing, the same receipt set re-signed gives a different digest. Fix: commit receipt body-digest ids under domain v2 (3.3 (d)).
- **F-E5.** The compliance certificate body embeds a whole signed `KernelCheckpoint` (`bundle/coverage.rs:13-19` [V]), so any body digest of the certificate covers the checkpoint's signature. Fix: `checkpoint_digest` in the body, checkpoint beside it.
- **F-E6.** The MCP approval record embeds a signed `GovernedApprovalToken` inside its own signed body (`approvals.rs:59-60` [V]). Fix: `decision_digest` in the body; token in its own column.
- **F-E7.** `tokenHash` is SHA-256 of the bearer secret with no domain (`session_credentials.rs:273` [V]). Not a signature input; kept, but the wave may add a domain (`"chio.mcp.session-credential.token-hash.v1"`) at no cost since rows do not survive the cutover. Recorded, not required.
- **F-E8.** `validate_manifest` accepts any non-empty `public_key` text, including a demo string (`chio-manifest/src/lib_parts/part_01.inc:699-701` [V]). The `keyId` pattern closes it.
- **F-E9.** `signed_manifest_digest` is SHA-256 over the whole `SignedManifest`, signature included (`chio-manifest/src/admission.rs:342-343, 387-388` [V]), and it feeds `registry_digest` and `authorization_digest`. Re-signing an identical manifest changes the authorization digest. Fix in 3.8 (d).
- **F-E10.** The http-to-core receipt projection copies the whole signed http receipt, signature included, into the core receipt's `metadata.chio_http_receipt_v1`, then overwrites `content_hash` with SHA-256 of that body (`receipt.rs:345-354` [V]). The core receipt's id therefore depends on the http receipt's signature, and `content_hash` stops meaning request content. Fix (wave 4 with f1-kernel-artifacts): the projection carries the http receipt id (body digest) and its body, not its signature; `content_hash` keeps the request content hash.
- **F-E11.** `verify_chio_receipt_projection` calls `verify_signature_with_floor(.., ReceiptCryptoFloor::AllowHybrid)` (`receipt.rs:381` [V]); the floor enums are deleted by a1a. Listed for the wave card.
- **F-E12.** The compliance verifier computes the signature check before the trust check (`compliance.rs:600-608` [V]). Fix: trust first (3.3 (c)).
- **F-E13.** The ruled table's note for `chio.mcp.operator-approval.v1`, "signed, never verified", is wrong: `approvals/records.rs:45-55` verifies every read [V].

## For the steward

- **E-S1. http receipt directory overlap.** `chio.http-receipt.v1`'s body lives in `chio-wire/v1/receipt/`, which freeze-README T2-6 assigns to wave 3. Its signer is `chio-http-core` (wave 4). This card freezes it; please confirm and remove it from T2-6, or move 3.2 there.
- **E-S2. Anchor discovery.** Recommendation: delete (3.10). If kept, a new id `chio.anchor-discovery.v1` under `OperatorConfig` needs your registration; the author did not register it.
- **E-S3. Ruled-table note.** F-E13: the approval row is verified on read. No role change.
- **E-S4. Rollback of self-attested and operator files.** The three MCP rows and the Bedrock file carry no sequence; a party with write access to the database or config path can restore an older validly signed copy. The author left sequence absent because the edge has no independent high-water store and the operator files have none on main. Confirm, or rule a `sequence` member with a stored high-water mark for all `OperatorConfig` files (to be consistent with the CLI operator-config card).
- **E-S5. Downgrade of manifests and guard modules.** Neither body carries a monotonic version; an older signed manifest or module of the same name stays valid. Confirm that operator pinning of the version is the control.
- **E-S6. Compliance `compliance/` directory** is not in any T2 row's wave 4 list (T2-12 puts `compliance/` at wave 6). Confirm this card owns it.
- **E-S7. S1 additions** from this card: `/metadata` (http receipt), `/arguments` (approval), `/response` (session credential call, four pointers kept), `/tools/*/input_schema`, `/tools/*/output_schema` (manifest).

## Review bar

1. **Domain separation:** every id has a versioned schema id; every digest names its domain (3.2 to 3.9 (d)); new domains `chio.http.receipt.body-digest.v1`, `chio.acp.compliance-receipt-set.v2`, `chio.manifest.tool-manifest.body-digest.v1` and the reserved ones are listed.
2. **Identity over bodies:** F-E4, F-E5, F-E6, F-E9, F-E10 remove every id or digest over signature bytes found in these crates; no type holding a `Signature` derives `Hash`/`Ord` (each (f)).
3. **Hedged signing:** tests `http_receipt_id_does_not_change_when_resigned`, `receipt_set_digest_is_unchanged_when_a_receipt_is_resigned`, `registry_digest_is_unchanged_when_a_manifest_is_resigned`; no test compares signatures.
4. **Constant-time and secrets:** the only secret-derived member is `tokenHash`; main compares tokens with `subtle::ConstantTimeEq` (`session_credentials.rs:9` [V]); no secret enters a signed body. Otherwise n/a.
5. **Fail closed:** unknown members, unknown signers, empty trusted sets and old key members all refuse (each (g)); no default accepts.
6. **Negative test per property:** each (g) and section 7.
7. **Illegal states unrepresentable:** closed enums for `state`, `verdict`, receipt kinds, checks, coverage; consts for always-true booleans and the empty anomalies list; `keyId` replaces free key text.
8. **No TOCTOU:** the verified record is the one used (MCP rows decode then verify then return the same value, `records.rs:44-56` [V]); compliance trust check moves before verification and the verified body is the one reported.
9. **Replay, downgrade, confused deputy:** considered per id in each (e); residuals E-S4 and E-S5 are sent to the steward.
