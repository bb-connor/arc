# F2 proof bundles: body freeze, tranche 2

- **Freeze-README rows:** T2-8 (`chio-transaction/`, `chio-wire/v1/transaction/`), T2-11 (`chio-proof-room/`, `chio-wire/v1/proof-room/`), T2-12 (`chio-risk/`, `chio-wire/v1/risk/`, `chio-wire/v1/workflow/`).
- **Waves served:** 5 (`chio-transaction-passport`, `chio-workflow`, `chio-risk-comptroller`, `chio-trust-market-context`, `chio-enterprise-export`, `chio-proof-room`) and 6 (`chio-cli` `proof collect`, `proof assemble`, `proof export`).
- **Owning crates (production signing call):** `crates/products/chio-cli` (passport and trust roots, through `chio-transaction-passport::sign_transaction_passport` and the CLI's own artifact signer); `crates/platform/chio-workflow` (`WorkflowReceipt::add_vendor_signature`).
- **Ref read:** arc `origin/main` at `2949907fc5`, with `git show` and `git grep` in named folders only. Nothing built or run.
- **Evidence tags:** [V] read on `origin/main`; [R] from a ruling or card in this folder, named; [U] not verified.
- **Status:** Final per author; not yet reviewed by the steward.

Abbreviations: `TP` = `crates/platform/chio-transaction-passport/src`; `EG` = `TP/evidence_graph.rs`; `PF` = `crates/products/chio-cli/src/cli/dispatch/proof`; `WF` = `crates/platform/chio-workflow/src`; `BC` = `crates/trust/chio-attest-buyer-core/src`.

## 1. Goal

The three ids of this family that keep a role and have a production signer have frozen v2 bodies, envelopes, examples and registry rows on the freeze branch: `chio.transaction-passport.v1` and `chio.proof.first-run.trust-roots.v1` under `ProofBundleIssuer`, and `chio.workflow-receipt.v1` under `Subject` with vendor co-signatures only (CR-2). The other nine ids briefed to this card (five `chio.transaction.*`, four `chio.risk.*`) have no production signer on main; they are sent back to the steward as DELETE proposals and are not frozen (section "For the steward", item P1).

## 2. Branch

`pq/freeze-f2-proof-bundles`, from `project/pq-cutover` after the freeze-README section 4 shared step. One PR into `project/pq-cutover`. No Rust, TypeScript, Go or Python source is edited by hand (freeze-README section 1).

## 3. Files and crates

### 3.0 Files touched

| Path | Change |
|---|---|
| `spec/schemas/chio-transaction/v1/transaction-passport.schema.json` | Hand-written envelope schema (registry `schemaFile` [V]). Rewritten to section 3.2: `issuer` pattern `^did:chio:[0-9a-f]{64}$`, `signature` `$ref` the `signature` def, every string capped, `omission_policy` `maxItems` 256. |
| `spec/schemas/chio-wire/v1/transaction/transaction-passport-body.schema.json` | Generator-owned body (`payloadSchemaFile` [V]). Changed only through examples and `overrides` in `spec/schemas/signed-artifact-schemas.json`. |
| `spec/schemas/chio-proof-room/v1/first-run-trust-roots.schema.json` | Hand-written envelope. Rewritten to section 3.3: `signer` added, `authority` and `key_digest` removed, `key_id` becomes `keyId`, `roots` `maxItems` 16. |
| `spec/schemas/chio-wire/v1/proof-room/proof-first-run-trust-roots-body.schema.json` | Generator-owned. Today it admits `authority` and `root_id`, which the hand-written schema refuses [V]. Changed through examples and overrides so that the two agree. |
| `spec/schemas/chio-wire/v1/workflow/workflow-receipt.schema.json` | Generator-owned body (no `envelopeSchemaFile` on main [V]). `kernel_key` leaves `required` (line 13) and `properties` (line 37) [V]. The outcome becomes a `oneOf` on `status`. The step digests and currency get patterns. |
| `spec/schemas/chio-wire/v1/workflow/workflow-receipt-envelope.schema.json` (new) | The receipt as it travels: the body members plus `vendor_signatures` (section 3.4). Listed as `envelopeSchemaFile` for the id. |
| `spec/schemas/signed-artifact-schemas.json` | `overrides` for the three ids (sections 3.2 to 3.4). Add `envelopeSchemaFile` for the workflow receipt. |
| `spec/schemas/signed-artifact-examples/chio.transaction-passport.v1/freeze-1.json` | New valid body. |
| `spec/schemas/signed-artifact-examples/chio.proof.first-run.trust-roots.v1/freeze-1.json` | New valid body. |
| `spec/schemas/signed-artifact-examples/chio.workflow-receipt.v1/freeze-1.json`, `freeze-2.json` | New valid bodies: one completed run, one `step_failed` run. The four `captured-*.json` carry `kernel_key` and are deleted here. Wave 8 may capture new ones. |
| `spec/schemas/chio-transaction/v1/examples/`, `chio-proof-room/v1/examples/`, `chio-wire/v1/workflow/examples/` (each with `schemas.json`) | Valid and invalid examples of section 7, under the freeze-README section 4 step 4 harness. Each invalid file has its `{path, keyword}` pin in `invalid-expectations.json`. |
| `spec/schemas/registry.json`, `spec/schemas/MANIFEST.sha256` | Regenerated only (rule 8). |
| `spec/schemas/COVERAGE.md` | One row per added file, by hand, if the steward rules S2 option (b). |
| `scripts/schema-encoding-sites.json` | Remap the sites in the files above: passport `signature` and trust-roots `signature` to `signature`, trust-roots `key_id` and `signer` to `keyId`. |

Not touched here: the nine sent-back ids keep their files until the steward rules (rule 7). `crates/core/chio-core-types/src/signed_artifact/roles.rs` gets no row from this card: the three rows exist already (w1b 3.4 `Subject` for the workflow receipt; role-table-ruled for the two `ProofBundleIssuer` ids) [R].

### 3.1 Shared envelope facts for the family

- None of the three uses `SignedExportEnvelope`. Each has its own shape on main, and the shape stays. The signature sits in the object as a `signature` member or a `vendor_signatures` list. The signed body is the canonical JSON of the object without those members [V `TP/minimal.rs:281-294`; `PF/collect.rs:1339-1360`; `WF/receipt.rs:211-229`].
- **Signer naming.** No full `PublicKey` stays in any signed body. The passport names its signer as `issuer = "did:chio:" + KeyId` (MASTER-PLAN 5.4: `did:chio:<KeyId>` is the only DID form [R]). The trust roots gain a `signer: keyId` member. Each vendor co-signature carries `signer: keyId` beside it.
- **Key resolution.** The verifier resolves the signer `KeyId` through its pinned `RoleKeyResolver` for the role and refuses an unknown id. For `ProofBundleIssuer` the pin is today's `CHIO_TRANSACTION_TRUSTED_ROOT_KEYS` set (`PF/env.rs:18` [V]; `crates/products/chio-proof-room/src/lib.rs:144` [V]), whose values become `pk1.` text. Nothing in these artifacts makes the key travel, so none of the three has a `keys` table.
- **Wrapper.** Each signature is ML-DSA-87 over wrapper v2 of the canonical body, under the artifact's schema id [R w1a 3.1].
- **One key per role.** `chio proof collect` signs both the trust roots (wrapper, `ProofBundleIssuer`) and the bundle manifest DSSE (`ExemptDsse`) with one seed (`PF/collect.rs:338, 395, 436, 1263-1287` [V]). `chio proof export` does the same (`PF/export.rs:344, 711-731` [V]). After the freeze these are two keys. See Findings F3.

### 3.2 `chio.transaction-passport.v1`

**(a) Id and role.** `chio.transaction-passport.v1`, role `ProofBundleIssuer` (role-table-ruled, row and section 3 [R]). Signed by `sign_transaction_passport` (`TP/minimal.rs:155-168` [V]). The callers are `chio proof assemble` (`PF/assemble.rs:120-137` [V]) and `chio proof export` (`PF/export.rs:586-610` [V]). The seed comes from `CHIO_PROOF_COLLECT_BUNDLE_SIGNER_SEED_HEX` (`PF/collect.rs:1289-1310` [V]) or `CHIO_PROOF_EXPORT_BUNDLE_SIGNER_SEED_HEX` (`PF/export.rs:7, 434-456` [V]). Verified by `verify_transaction_passport_signature` (`TP/minimal.rs:170-207` [V]) against `trusted_root_signer_keys`, and an empty set is refused (`:174-176` [V]).

**(b) Frozen body.** The source is `TransactionPassport` (`TP/types.rs:5-25` [V], `deny_unknown_fields`) and `TransactionOmissionPolicyEntry` (`:27-33` [V]). The signed body is the passport without `signature` (`TP/minimal.rs:281-294` [V]).

| Member | JSON type | Bound | Required | Change from main |
|---|---|---|---|---|
| `schema` | string | `const "chio.transaction-passport.v1"` | yes | none |
| `id` | string | 1..256 | yes | cap added (main: `minLength 1`) |
| `issued_at` | string | RFC 3339 UTC, 20..64 | yes | cap added. The format is checked in Rust; main does not check `issued_at` (`TP/minimal.rs:51-56` checks non-empty only [V]). The wave adds the parse. |
| `not_before` | string | RFC 3339 UTC, 20..64 | no | cap added |
| `expires_at` | string | RFC 3339 UTC, 20..64; after `not_before` (Rust, `TP/minimal.rs:106-131` [V]) | no | cap added |
| `issuer` | string | `^did:chio:[0-9a-f]{64}$`; the hex part is the signer's `KeyId` | yes | **was `did:chio:` plus the 64-hex Ed25519 key** (`TP/minimal.rs:296-307` [V]). Now a `KeyId`, resolved through the pinned resolver and never decoded as a key. |
| `evidence_graph_sha256` | string | `^[0-9a-f]{64}$`, SHA-256 of the graph file bytes | yes | none |
| `evidence_graph_path` | string | bundle-relative path def, 1..1024 | yes | cap added |
| `claim_set_sha256` | string | 64 hex | yes | none |
| `claim_set_path` | string | path def, 1..1024 | yes | cap added |
| `verifier_policy_sha256` | string | 64 hex | yes | none |
| `verifier_policy_path` | string | path def, 1..1024 | yes | cap added |
| `omission_policy` | array of entry | `maxItems 256` (one entry per claim; claim sets are bounded by the policy's claim list [U count]); strictly ascending by `claim_id`, so unique | no | `maxItems` and the order rule added (main: `uniqueItems` only, not checked in Rust [U]) |
| `omission_policy[].claim_id` | string | 1..256 | yes | cap added |
| `omission_policy[].status` | string | closed enum: `omitted_no_join_path`, `omitted_privacy_policy`, `omitted_external_protocol_lacks_slot`, `omitted_not_applicable`, `omitted_unsupported_current_version` | yes | none (the Rust type is `String`; the wave makes it a closed enum) |
| `omission_policy[].reason` | string | 1..4096 | yes | cap added |

Envelope member: `signature`, `$ref` the `signature` def (`sig1.`, 6175 characters). Main has `^[0-9a-f]{128}$` (`transaction-passport.schema.json` [V]). The body and the envelope are both closed (`additionalProperties: false`, `deny_unknown_fields`). No `algorithm` member exists today.

**(c) `keys` placement.** None. The signer `KeyId` in `issuer` is resolved through the pinned `RoleKeyResolver` for `ProofBundleIssuer`.

**(d) Identity rule.** Passport id for reference = SHA-256(`"chio.transaction.passport.body-digest.v1"` || 0x00 || canonical body). The body excludes `signature`. The `id` member stays a caller label and is not an identity. The bundle manifest and the export path pin the passport by the SHA-256 of its file bytes, signature included (Findings F1). That pin is kept with a reason, not used as an identity.

**(e) Binding members.**
- **Audience:** absent. A passport is public evidence for any verifier, and nothing grants access on its strength.
- **Purpose:** the schema id in the wrapper. A `ProofBundleIssuer` key also signs the trust roots, and the wrapper schema digest separates the two.
- **Subject KeyId:** absent. The passport is about a transaction graph, not a key holder.
- **Expiry:** `not_before` and `expires_at` stay optional, as on main. An archived proof does not expire. A verifier that needs freshness sets it in its policy.
- **Sequence:** absent. Replaying a passport re-presents the same evidence, so there is nothing to replay against. Downgrade is closed by the single suite and the fixed schema id.
- **Confused deputy:** the signer must equal `issuer` (`TP/minimal.rs:159-164` [V]; after the freeze: `issuer` KeyId equals `signer.public_key().id()`).

**(f) Generated wire type.** `TransactionPassport` keeps `#[serde(deny_unknown_fields)]` (`TP/types.rs:6` [V]). It holds signature text, so it derives no `Hash`, `Ord` or `PartialOrd` (it derives none today [V]), and the wave adds `assert_not_impl_any!(TransactionPassport: Hash, Ord, PartialOrd)`. The `signature` member becomes the core `Signature` type, not `String`. Typify: the generated `TransactionPassportSignature` newtype must not derive `Hash`/`Ord` (cutover-wave-items, "Generated wire types over signature text" [R]).

**(g) Negative tests.** Listed in section 7.1.

### 3.3 `chio.proof.first-run.trust-roots.v1`

**(a) Id and role.** `chio.proof.first-run.trust-roots.v1`, role `ProofBundleIssuer` [R role-table-ruled]. Signed by `sign_collected_json_artifact` in `chio proof collect` (`PF/collect.rs:1313-1337, 1339-1360` [V]) and re-signed by `sign_export_json_artifact` in `chio proof export` (`PF/export.rs:469-500, 516-536` [V]). Verified as the `TrustRoot` node of the minimal governed action (`EG:722-729`, schema list `EG:1153-1154` [V]). The signer must be in `trusted_root_signer_keys` (`EG:1058-1078` [V]).

**Consequence of the lead rulings applied here.** With the capability proof, guard decision and receipt-evidence nodes deleted (role-table-ruled section 8, accepted [R]), the trust roots lose the two consumers of their content: `ensure_trust_root_authorizes_issuer` and `ensure_trust_root_authorizes_signer` (`EG:1053-1092` [V]). They also lose the way the signer was found, which went through the capability issuer (`trust_root_signer_identity`, `EG:1094-1145` [V]). The frozen body therefore names its signer directly (`signer`) and drops `authority`. What the `roots` list still means after the cut is open question P4.

**(b) Frozen body.** Main reads the body as untyped JSON (`MinimalTrustRoot`, `EG:882-895`, no `deny_unknown_fields` [V]). The producer builds it with `json!` (`PF/collect.rs:1319-1330` [V]). The two schemas on main disagree: the hand-written one has no `authority`, and the generated one admits `authority` and `root_id` [V]. The frozen body is:

| Member | JSON type | Bound | Required | Change from main |
|---|---|---|---|---|
| `schema` | string | `const "chio.proof.first-run.trust-roots.v1"` | yes | none |
| `id` | string | 1..256 | yes | cap added |
| `trust_domain` | string | `^chio-proof-room:[A-Za-z0-9._:-]{1,240}$` | yes | **was `did:chio:proof-room-collected:<passport id>`** (`PF/collect.rs:1322` [V]). That is a `did:chio:` string whose tail is not a `KeyId`, which MASTER-PLAN 5.4 forbids. It becomes a plain label. |
| `signer` | string | `keyId` def | yes | **new**. It replaces the indirect signer lookup through `authority` or the capability issuer. |
| `roots` | array | 1..16 items, strictly ascending by `key_id` | yes | `maxItems` and the order rule added |
| `roots[].label` | string | 1..256 | yes | **renamed from `subject`.** Main puts `did:chio:proof-room-collector` there (collect) or a hex key (export, `PF/export.rs:486-492` [V]). Neither is a `did:chio:<KeyId>`. |
| `roots[].key_id` | string | `keyId` def | yes | **was the 64-hex Ed25519 public key** (`PF/collect.rs:1318, 1326` [V]). Now a `KeyId`. |
| `roots[].key_digest` | n/a | n/a | n/a | **deleted.** It was SHA-256 of the hex key text (`PF/collect.rs:1327` [V]) and is redundant with a `KeyId`. |
| `authority` | n/a | n/a | n/a | **deleted** (generated schema only). |
| `root_id` | n/a | n/a | n/a | **deleted** (generated schema only; nothing writes it [V `PF/collect.rs:1319-1330`]). |

Rule: `signer` must equal the `key_id` of one entry in `roots` (Rust check; typify drops conditionals, so the schema cannot carry it). Envelope member: `signature`, `$ref` `signature` (main: free string, hex in practice). Body and envelope are closed.

**(c) `keys` placement.** None. `signer` and every `roots[].key_id` resolve through the pinned `ProofBundleIssuer` resolver. A root `key_id` that is not pinned grants nothing (security-properties row 6 [R]).

**(d) Identity rule.** Id = SHA-256(`"chio.proof.first-run-trust-roots.body-digest.v1"` || 0x00 || canonical body without `signature`). The evidence graph node and the manifest pin the file bytes, signature included (Findings F1).

**(e) Binding members.**
- **Audience:** absent. It is public evidence.
- **Purpose:** the schema id.
- **Subject KeyId:** the `roots[].key_id` list is the content; no separate subject.
- **Expiry:** absent. The passport's window governs the bundle.
- **Sequence:** absent. There is one trust-roots file per bundle. Its binding to the bundle is the evidence-graph node digest, which the passport signs through `evidence_graph_sha256`.
- **Confused deputy:** main's producer signs under whatever `schema` member the JSON object carries (`PF/collect.rs:1349-1353`, `PF/export.rs:525-531` [V]); see Findings F2. After the freeze the CLI signs this id through a `RoleSigner` for `ProofBundleIssuer` with the schema id fixed at the call site.

**(f) Generated wire type.** A typed `FirstRunTrustRoots` struct with `#[serde(deny_unknown_fields)]` replaces `MinimalTrustRoot` and the `json!` producers. It holds a `Signature`, so it carries `assert_not_impl_any!(FirstRunTrustRoots: Hash, Ord, PartialOrd)`.

**(g) Negative tests.** Section 7.2.

### 3.4 `chio.workflow-receipt.v1`

**(a) Id and role.** `chio.workflow-receipt.v1`, role `Subject`, vendor co-signatures only, no kernel signature (CR-2, MASTER-PLAN 3.1; w1b 3.4 [R]). The vendor signs through `WorkflowReceipt::add_vendor_signature` (`WF/receipt.rs:251-265` [V]). The vendor signatures are verified by `verify_vendor_signatures` (`WF/receipt.rs:268-305` [V]), called from the buyer verifier (`BC/report.rs:175` [V]). The only callers of `add_vendor_signature` on main are the loopback harness, with seeds compiled in (`crates/trust/chio-attest-loopback/src/lib.rs:92, 116, 746-756`; `src/package.rs:268` [V]). See P2.

**(b) Frozen body.** The source is `WorkflowReceiptBody` (`WF/receipt.rs:56-73` [V]; no `deny_unknown_fields` on main), with `WorkflowOutcome` (`:101-123`), `StepRecord` (`:127-162`), `StepOutcome` (`:164-176`) and `MonetaryAmount` (`crates/core/chio-core-types/src/capability/scope.rs:85-91`, `deny_unknown_fields` [V]).

| Member | JSON type | Bound | Required | Change from main |
|---|---|---|---|---|
| `schema` | string | `const "chio.workflow-receipt.v1"` | yes | was free `String`; const added |
| `id` | string | 1..256 | yes | cap added |
| `started_at` | integer | 0..9007199254740991, unix seconds | yes | bound added |
| `completed_at` | integer | same; at least `started_at` (Rust) | yes | bound added |
| `skill_id`, `skill_version` | string | 1..256 each | yes | caps added |
| `agent_id` | string | 1..256 | yes | cap added |
| `session_id` | string | 1..256 | no | cap added |
| `capability_id` | string | 1..256 | yes | cap added |
| `outcome` | object | `oneOf` on `status`, closed enum `completed`, `denied`, `step_failed`, `budget_exceeded`, `timed_out`, `cancelled`. Members per variant as in `WF/receipt.rs:101-123`: `reason` 1..4096; `step_index` 0..255; `limit_units`, `spent_units`, `limit_secs`, `elapsed_secs` integers 0..9007199254740991; `currency` `^[A-Z]{3}$` | yes | **main's generated schema flattens the variants into one object with every member optional** [V `workflow-receipt.schema.json:40-90`]. Now a `oneOf`, each branch closed. Typify keeps `oneOf` with a `const` discriminator; the Rust enum is already tagged. |
| `steps` | array of `StepRecord` | 0..256 items; `steps[i].step_index == i` (Rust, as `BC/report.rs:685-690` checks [V]) | yes | `maxItems` added [U: no manifest step limit read; 256 chosen to bound the body] |
| `steps[].step_index` | integer | 0..255 | yes | was `usize` with no bound |
| `steps[].server_id`, `steps[].tool_name` | string | 1..256 | yes | caps added |
| `steps[].allowed` | boolean | | yes | none |
| `steps[].tool_receipt_id` | string | 1..256 | no | cap added |
| `steps[].outcome` | string | closed enum `success`, `denied`, `failed`, `skipped` | yes | none |
| `steps[].duration_ms` | integer | 0..9007199254740991 | yes | bound added |
| `steps[].cost` | object | `MonetaryAmount`: `units` 0..9007199254740991, `currency` `^[A-Z]{3}$` | no | currency pattern added (main: any string) |
| `steps[].output_hash` | string | `^[0-9a-f]{64}$`, SHA-256 of the step output | no | **was a free string** (a test writes `"output-hash-1"`, `WF/authority.rs:1075` [V]); pattern added |
| `steps[].bilateral_dsse_sha256` | string | `^[0-9a-f]{64}$` = SHA-256(`"chio.workflow.bilateral-statement-digest.v1"` || 0x00 || canonical in-toto statement) | no | **meaning changed.** Main hashes the whole DSSE envelope, both signatures included (`BC/report.rs:691` [V]). Findings F4. |
| `steps[].governance_receipt_id` | string | 1..256 | no | cap added |
| `steps[].parent_receipt_sha256` | string | `^[0-9a-f]{64}$` = SHA-256(`"chio.workflow.step-record-digest.v1"` || 0x00 || canonical previous `StepRecord`) | no | domain string added (main: plain `canonical_sha256(step)`, `BC/report.rs:841` [V]; a step record holds no signature, so only the domain changes) |
| `steps[].consistency_anchor` | string | 1..256 | no | cap added |
| `steps[].destructive` | boolean | | no | none |
| `total_cost` | object | `MonetaryAmount` as above | no | currency pattern added |
| `duration_ms` | integer | 0..9007199254740991 | yes | bound added |
| `kernel_key` | n/a | n/a | n/a | **deleted** (CR-2; `WF/receipt.rs:46-47, 72` [V]) |
| `signature` | n/a | n/a | n/a | **deleted** (CR-2; `WF/receipt.rs:48-49` [V]) |

**Envelope** (`workflow-receipt-envelope.schema.json`, new): every body member above, plus `vendor_signatures`. That is an array of 1..16 entries, strictly ascending by `vendorId`, each `{ "vendorId": string 1..256, "signer": keyId, "signature": signature }`, closed. Change from main: `publicKey` (full key, `WF/receipt.rs:79-83` [V]) becomes `signer: keyId`. `minItems 1` is new: a receipt with no vendor signature is unauthenticated (CR-2 [R]), so it cannot be a valid envelope. Body and envelope are closed (`deny_unknown_fields` on `WorkflowReceipt`, `WorkflowReceiptBody`, `StepRecord`, `WorkflowVendorSignature`, `WorkflowOutcome`).

**(c) `keys` placement.** None. Each `vendor_signatures[].signer` must equal the `KeyId` that the verifier pins for that `vendorId`. Today the verifier takes the pin from `package.workflow_intersection.required_vendor_signers` (`BC/report.rs:162-171` [V]), after `verify_workflow_intersection(package, trust_bundle)` (`:158` [V]). Whether that check ties the keys to the operator's trust bundle was not read [U]; see P3.

**(d) Identity rule.** Receipt id for reference = SHA-256(`"chio.workflow.receipt.body-digest.v1"` || 0x00 || canonical body). The body excludes `vendor_signatures`. Every vendor signs the same canonical body under the same schema id, so the body digest is the same for every co-signer.

**(e) Binding members.**
- **Audience:** absent. The receipt is evidence for buyers and auditors.
- **Purpose:** the schema id.
- **Subject KeyId:** absent from the body. The vendor binding is `vendorId` to `signer`, held in the envelope and pinned by the verifier.
- **Expiry:** absent. It is a historical record.
- **Sequence:** the step chain (`parent_receipt_sha256`, `step_index`) orders the steps inside one receipt. Nothing orders receipts against each other, and nothing needs to.
- **Replay and confused deputy:** a vendor's `Subject` key also signs other `Subject` ids. The wrapper schema digest keeps a workflow co-signature from verifying as any of them [R w1a].

**(f) Generated wire type.** `WorkflowReceipt` and `WorkflowVendorSignature` hold `Signature`, so each carries `assert_not_impl_any!(..: Hash, Ord, PartialOrd)`; neither derives them today [V]. Every struct above gets `#[serde(deny_unknown_fields)]`; none has it on main [V `WF/receipt.rs:16, 56, 78, 128`].

**(g) Negative tests.** Section 7.3.

## 4. Plan corrections that apply

- MASTER-PLAN 3 (one suite, wrapper v2, `KeyId`, SHA-256 outside the wrapper) and 3.1 (roles; CR-2 for the workflow receipt).
- MASTER-PLAN 5.4: `did:chio:<KeyId>` is the only DID form. It applies to the passport `issuer` and removes the two non-key `did:chio:` labels in the trust roots.
- role-table-ruled section 1 (the two `ProofBundleIssuer` rows; DELETE of `chio.trust.root.v1`, `chio.capability.proof.v1`, `chio.guard.decision.v1`, `chio.proof-room.receipt-evidence.v1`, `chio.proof.first-run.guard-report.v1`, `chio.proof.first-run.capability-proof.v1`, `chio.proof-room.bundle.v1` as a wrapper id); section 3 (`ProofBundleIssuer` holder); section 8 and the lead's "consequences accepted" (governed action graph keeps only its trust-roots node; `verify_runtime_security_claims_with_trust` deleted whole).
- cutover-wave-items: "Workflow receipt carries no kernel signature" (body-freeze half); "Hedged signing breaks identity hashes"; "Generated wire types over signature text derive Hash and Ord".
- freeze-README rules 1 to 9.

## 5. Dependencies and overlaps

- **Before:** freeze-README section 4 shared step (a3 merged, encodings table with `keyId` and `signature`, examples harness).
- **Tranche 1:** none of the three ids is in an f1 card. The bilateral DSSE predicate that F4 re-points is T2-2 (federation, `chio-federation/src/bilateral_dsse`). The new `bilateral-statement-digest` domain must match whatever T2-2 freezes as the statement body.
- **Other f2 cards:** `f2-commerce-finding` reads the eight `chio.commerce.*` and `chio.risk.*` ids that the trust-market key set verifies (role-table-ruled section 8 [R]). The four risk ids are sent back from here with evidence (P1), and the commerce ids are that card's to decide. `f2-control-plane-registry` owns `crates/platform/chio-control-plane/src/transaction_passport_risk.rs`, which verifies the risk report (`:53-72` [V]).
- **Wave cards that change the Rust (not this card):** wave 5 `chio-transaction-passport` (typed trust roots, `issuer` as `KeyId`, `RoleKeyResolver`, removal of the deleted nodes), wave 5 `chio-workflow` (CR-2 deletions, `deny_unknown_fields`, `signer` per vendor), wave 3 `chio-attest-buyer-core` and `chio-attest-loopback` (`workflow.kernel_signature` and the buyer-key re-sign go, per cutover-wave-items [R]), wave 6 `chio-cli` proof commands (two seeds, `RoleSigner`s, fixed schema ids).

## 6. Must not change

- The passport's digest members and paths, and their meaning (SHA-256 of the file bytes of the graph, claim set and policy).
- `verify_transaction_passport_signature_with_evidence_graph`, which recomputes `evidence_graph_sha256` from the signed graph bytes (`TP/minimal.rs:209-226` [V]).
- The step-link checks of the buyer verifier other than the digest domains (`BC/report.rs:641-841` [V]).
- The DSSE payload type and layout of the bundle manifest signature. That signature is `ExemptDsse` and is not frozen here.

## 7. Tests

### 7.1 `chio.transaction-passport.v1` (`chio-transaction-passport`, `tests/passport_signature.rs`; examples under `chio-transaction/v1/examples/`)

- `passport_signed_by_a_key_outside_the_pinned_set_is_refused`
- `passport_with_an_empty_trusted_root_key_set_is_refused` (exists in substance, `TP/minimal.rs:174-176`; named here)
- `passport_issuer_that_is_not_did_chio_key_id_is_refused` (invalid example `issuer-hex-public-key.json`, pin `{"/issuer", "pattern"}`)
- `passport_whose_issuer_differs_from_the_signer_is_refused_at_signing`
- `passport_with_one_changed_body_byte_is_refused`
- `passport_with_an_unknown_member_is_refused` (example `unknown-member.json`, `{"", "additionalProperties"}`)
- `passport_signed_under_the_trust_roots_schema_id_does_not_verify`
- `passport_with_a_128_hex_signature_is_refused` (example `legacy-signature.json`, `{"/signature", "minLength"}`)
- `passport_with_an_algorithm_member_is_refused` (security-properties row 45 [R]; example `algorithm-member.json`, `{"", "additionalProperties"}`)
- `omission_policy_out_of_claim_id_order_or_repeated_is_refused`
- `omission_policy_with_an_unknown_status_is_refused` (`{"/omission_policy/0/status", "enum"}`)
- `omission_policy_over_256_entries_is_refused` (`{"/omission_policy", "maxItems"}`)
- `passport_body_digest_is_independent_of_the_signature` (sign one body twice; two signatures; one body digest)

### 7.2 `chio.proof.first-run.trust-roots.v1` (`chio-transaction-passport` and `chio-cli` proof tests; examples under `chio-proof-room/v1/examples/`)

- `trust_roots_signed_by_an_unpinned_key_is_refused`
- `trust_roots_whose_signer_is_not_in_roots_is_refused`
- `trust_roots_with_key_digest_or_authority_member_is_refused` (examples `key-digest.json`, `authority.json`; pins `{"/roots/0", "additionalProperties"}`, `{"", "additionalProperties"}`)
- `trust_roots_key_id_that_is_a_public_key_hex_of_another_length_is_refused` (`{"/roots/0/key_id", "pattern"}`)
- `trust_domain_with_a_did_chio_prefix_is_refused` (`{"/trust_domain", "pattern"}`)
- `trust_roots_over_16_entries_is_refused` (`{"/roots", "maxItems"}`)
- `trust_roots_signed_under_the_passport_schema_id_does_not_verify`
- `cli_artifact_signer_refuses_a_schema_taken_from_the_artifact` (the producer signs only under the fixed id; an input object whose `schema` names another id is refused before signing; Findings F2)
- `export_refuses_to_re_sign_a_guard_report` (the deleted id is no longer signed by export; Findings F2)
- `proof_bundle_issuer_key_cannot_sign_the_bundle_manifest_dsse` and `bundle_manifest_dsse_key_cannot_sign_trust_roots` (Findings F3)
- `minimal_governed_action_graph_verifies_with_only_the_trust_roots_node` (the accepted consequence)

### 7.3 `chio.workflow-receipt.v1` (`chio-workflow` `src/receipt.rs` tests and `chio-attest-buyer-core` tests; examples under `chio-wire/v1/workflow/examples/`)

- `workflow_receipt_with_kernel_key_or_signature_member_is_refused` (examples `kernel-key.json`, `kernel-signature.json`; `{"", "additionalProperties"}`)
- `workflow_receipt_with_no_vendor_signature_is_refused` (`{"/vendor_signatures", "minItems"}`)
- `vendor_signature_by_a_key_other_than_the_pinned_vendor_key_is_refused`
- `repeated_vendor_id_in_vendor_signatures_is_refused` (main takes the first match with `find`, `WF/receipt.rs:276-279` [V]; Findings F5)
- `vendor_signature_entry_with_a_public_key_member_is_refused` (`{"/vendor_signatures/0", "additionalProperties"}`)
- `outcome_with_members_of_another_variant_is_refused` (`{"/outcome", "oneOf"}`)
- `step_index_out_of_position_is_refused` (exists as a check, `BC/report.rs:685-690`; named test)
- `bilateral_dsse_digest_over_the_signed_envelope_is_refused` (re-signing an envelope does not change the step digest; a digest over envelope bytes no longer matches; Findings F4)
- `output_hash_that_is_not_64_hex_is_refused` (`{"/steps/0/output_hash", "pattern"}`)
- `currency_that_is_not_three_upper_case_letters_is_refused`
- `workflow_receipt_cosigned_under_another_subject_schema_id_does_not_verify`

### 7.4 Role tests (w1b `tests/role_signer.rs`)

- `proof_bundle_issuer_signs_exactly_its_two_schemas` (passport, trust roots)
- `proof_bundle_issuer_refuses_every_schema_deleted_with_the_governed_action_graph` (`chio.trust.root.v1`, `chio.capability.proof.v1`, `chio.guard.decision.v1`, `chio.proof-room.receipt-evidence.v1` and the two first-run aliases)
- `receipt_and_capability_roles_refuse_the_passport_and_trust_roots`
- `exempt_dsse_refuses_proof_bundle_issuer_schemas` (covered by `exempt_roles_refuse_every_wrapper`; named for F3)
- `subject_signs_certify_check_and_workflow_receipt_and_receipt_role_refuses_the_workflow_receipt` (exists in w1b [R]; listed for completeness)

## 8. Acceptance evidence

The freeze-README section 5 commands, in order, on the freeze branch. All exit 0. `gen-signed-artifact-schemas.py --check` prints nothing.

Must print nothing:

```
git grep -nE '"kernel_key"|"key_digest"|"authority"|"root_id"' HEAD -- spec/schemas/chio-wire/v1/workflow spec/schemas/chio-proof-room/v1 spec/schemas/chio-wire/v1/proof-room spec/schemas/signed-artifact-examples/chio.workflow-receipt.v1 spec/schemas/signed-artifact-examples/chio.proof.first-run.trust-roots.v1
git grep -nE '\{128\}|did:chio:proof-room' HEAD -- spec/schemas/chio-transaction/v1/transaction-passport.schema.json spec/schemas/chio-proof-room/v1 spec/schemas/signed-artifact-examples/chio.transaction-passport.v1 spec/schemas/signed-artifact-examples/chio.proof.first-run.trust-roots.v1
git grep -nE '"(publicKey|public_key)"' HEAD -- spec/schemas/chio-wire/v1/workflow
```

Must print one line each: `git grep -n 'workflow-receipt-envelope.schema.json' HEAD -- spec/schemas/signed-artifact-schemas.json`.

## 9. Unverified

- Whether `verify_workflow_intersection` ties `required_vendor_signers` to the operator's trust bundle (`BC/report.rs:158` [U]).
- The step limit of a workflow manifest; 256 is chosen, not read.
- Whether the Rust checks the `omission_policy` uniqueness that the schema states.
- `parse_runtime_trust_roots` (`TP/runtime_security.rs:284` [V exists]): which schemas it accepts was not read. It is expected to go with `verify_runtime_security_claims_with_trust`.
- Whether `verify_static_proof_bundle` (`PF/export.rs:114, 124` [V call]) verifies signatures against pinned keys before export re-signs [U].

## Findings on main

- **F1. Digests over signed file bytes (kept, with reason; steward to confirm under rule 5 / S3).** The collect and export paths pin the trust-roots file and the passport file by SHA-256 of their bytes, signature included: the manifest artifact digests (`PF/export.rs:395-415`, `set_manifest_artifact_sha256`), the evidence-graph node digest of the trust roots (`PF/export.rs:357-362`), and `transaction_passport_sha256` (`PF/export.rs:610`) [V]. Each pins one exact file inside a DSSE-signed manifest or a passport-signed graph, and nothing deduplicates or counts by it. Export already recomputes each digest after it re-signs (`:355-404` [V]). Recommendation: keep, and record as a sixth kept digest. It is not in the freeze-README rule 5 list.
- **F2. The CLI signer signs under a schema id taken from the data.** `sign_collected_json_artifact` (`PF/collect.rs:1349-1353`) and `sign_export_json_artifact` (`PF/export.rs:525-531`) [V] read `schema` from the object and sign under it. Export also re-signs the guard report, `chio.proof.first-run.guard-report.v1`, which is a deleted id (`PF/export.rs:355-356` [V]). Fix: one function per id, fixed schema id, `RoleSigner` for `ProofBundleIssuer`; the guard-report re-sign is deleted with the id.
- **F3. One seed signs two roles.** The collect seed signs the trust roots and the passport (wrapper) and the bundle manifest DSSE (`ExemptDsse`) (`PF/collect.rs:338, 395, 436, 1263-1287`; `PF/assemble.rs:120`) [V]. The export seed does the same (`PF/export.rs:344, 711-731` [V]). Fix: a separate DSSE seed per command, and `keyid` in the DSSE becomes the `KeyId`.
- **F4. Hash over signature bytes in the workflow step chain.** `bilateral_dsse_sha256` is checked against `canonical_sha256(envelope)` over the DSSE envelope with both signatures (`BC/report.rs:691` [V]). With hedged signing, any re-sign of the envelope breaks the binding, and the receipt commits to signature bytes. Fix in section 3.4: the digest covers the canonical in-toto statement under `chio.workflow.bilateral-statement-digest.v1`.
- **F5. Vendor verification takes the first entry by `vendorId`** (`WF/receipt.rs:276-279` [V]). Repeated and unrequired entries are accepted silently. Fix: ascending unique `vendorId`, and an entry for a vendor outside the requirement list is refused.
- **F6. No `deny_unknown_fields` on the workflow receipt types** (`WF/receipt.rs:16, 56, 78, 128` [V]) or on `MinimalTrustRoot` (`EG:881` [V]).
- **F7. Self-certifying issuer.** The passport and the trust-root signer decode a key from the issuer text (`TP/minimal.rs:296-307`; `EG:1248-1270`) [V]. Pinning saves this today. With a 2,592-byte key it cannot work, and the freeze moves it to `KeyId` resolution.
- **F8. Fallback to a generated key.** `redact_public_bundle_signature` signs with `Keypair::generate()` when no signer is passed (`PF/export.rs:711` [V]). Today it is unreachable, because the signer is `None` only when there is no signature path (`:338-345`). It is still a fail-open pattern. Fix: make the signer a required argument.
- **F9. The risk report verifier parses an algorithm label in the signature text** (`sig-ed25519:<key>:<sig>`, `crates/platform/chio-risk-comptroller/src/lib.rs:337-343` [V]). It goes with the id if P1 is ruled DELETE. Otherwise it breaks rule 1.
- **F10. The two trust-roots schemas on main disagree.** The generated body admits `authority` and `root_id`; the hand-written envelope refuses both [V].

## For the steward

- **P1. Sent back: proposed DELETE (not frozen).**
  - **The five `chio.transaction.*` ids (unsigned).** `claim-set`, `evidence-graph`, `verifier-policy`, `verifier-report` and `runtime-security-report` are never wrapper-signed or wrapper-verified in production. The only `sign_wrapped` and `verify_wrapped` calls in `chio-transaction-passport` are for other ids (`TP/minimal.rs:165, 188`, `EG:1241`; `EG:1607` is in `#[cfg(test)]` from `:1577`) [V]. The ids appear only in `schema` equality checks (for example `EG:301, 765`, `TP/runtime_security/policy.rs:20`) and in unsigned report builders (`TP/types.rs:84, 113`, `TP/runtime_security.rs:137`, `crates/platform/chio-trust-market-context/src/lib.rs:239`) [V]. The claim set, graph and policy are authenticated by the passport's digests. Proposed class: DELETE (unsigned), the registry row only. Their body schema files stay as plain schemas the passport points to.
  - **The four `chio.risk.*` ids (D2).** Each is verified in production: `crates/platform/chio-trust-market-context/src/lib.rs:150-175` through `evidence.rs:277-318`; `chio-risk-comptroller/src/lib.rs:327-371`; `chio-enterprise-export/src/evidence.rs:113-118`; `chio-control-plane/src/transaction_passport_risk.rs:53-72` [V]. None is signed outside the fixture generator (`PF/fixture.rs:1740, 1950-1953, 5194` [V]; no other signing call in `crates/platform`, `crates/products`, `crates/economy`, `crates/trust` or `crates/kernel` [V]). Proposed class: D2 DELETE, with the verifier branches named above, and the claim `claim.risk.comptroller_report_bound` going with them.
- **P2. The workflow receipt has no production signer either.** The only caller of `add_vendor_signature` is the loopback harness, with compiled-in seeds (`chio-attest-loopback/src/lib.rs:92, 116, 746-756`, `package.rs:268` [V]). `chio-cli` depends on that crate (`crates/products/chio-cli/Cargo.toml:29` [V]). Under D2 the id would be deleted. It is frozen here because CR-2 ruled its form. Please confirm CR-2 stands, or move it to D2.
- **P3. Vendor key pin source.** If the buyer verifier takes vendor keys from the package without tying them to the trust bundle, the vendor pin is self-asserted (section 9). The wave 3 card for `chio-attest-buyer-core` should check this.
- **P4. Trust roots after the cut.** With the other governed-action nodes deleted, the trust-roots content (`roots`) has no consumer. What remains is a `ProofBundleIssuer` signature over a key list that the verifier already pins. Options: (a) keep it as frozen here, as the node the graph keeps by ruling; (b) delete the id too, so that the governed action graph has no signed node and `chio proof verify` checks the passport alone. Author leans to (b), but the lead's ruling says the trust-roots node stays, so (a) is frozen.
- **P5. A sixth kept digest (F1)** and **the DSSE seed split (F3)** need a ruling. F3 adds a seed variable to `chio proof collect` and `chio proof export`.
- **P6. `chio-proof-room` signs nothing in production.** Its one `sign_wrapped` call is inside `#[cfg(test)]` (`crates/products/chio-proof-room/src/receipt_coverage.rs:283, 313` [V]). Its other signing call is in `src/tests/support.rs`.
- **Conflict note.** freeze-README T2-8 places `chio-transaction/` in wave 3 (settle). The owning crates here are wave 5 and 6, so this card serves those waves. The order does not matter, because the freeze gates every wave.

## Review bar

1. **Domain separation:** met. Each signed id has its own schema id in the wrapper. Three body-digest domains (3.2 (d), 3.3 (d), 3.4 (d)) and two step-digest domains (3.4) are named and versioned.
2. **Identity over bodies:** met for ids (sections 3.2 to 3.4 (d)). F4 removes the one hash over signature bytes. F1 is an exact-file pin, kept and flagged for ruling.
3. **Hedged signing:** met. `passport_body_digest_is_independent_of_the_signature` and F4's test assume no determinism. Export re-sign already recomputes the file pins.
4. **Constant-time and secrets:** n/a to schemas. The wave cards keep the seeds in `Keypair` (zeroized, w1a [R]); F8 removes a generated-key fallback.
5. **Fail closed:** met. Empty pin sets refuse (7.1). `vendor_signatures` `minItems 1`. Unknown members are refused everywhere.
6. **A negative test per property:** section 7.
7. **Illegal states unrepresentable:** closed `oneOf` outcome, closed enums for statuses, `KeyId` patterns. Typed trust roots replace `serde_json::Value` (F6). Schema id fixed per call site (F2).
8. **No TOCTOU:** the passport is verified over the same parsed struct that is then used (`TP/minimal.rs:170-207` [V]). The trust-roots verifier must parse once into the typed struct and verify that value; the wave card owns it.
9. **Replay, downgrade, confused deputy:** considered per id in (e). Downgrade is closed by one suite and fixed schema ids. The confused-deputy fixes are F2 and F3.
