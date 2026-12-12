# F2 proof bundles: body freeze, tranche 2

- **Freeze-README rows:** T2-8 (`chio-transaction/`, `chio-wire/v1/transaction/`), T2-11 (`chio-proof-room/`, `chio-wire/v1/proof-room/`), T2-12 (`chio-risk/`, `chio-wire/v1/risk/`).
- **Waves served:** 5 (`chio-transaction-passport`, `chio-risk-comptroller`, `chio-trust-market-context`, `chio-enterprise-export`, `chio-proof-room`) and 6 (`chio-cli` `proof collect`, `proof assemble`, `proof export`).
- **Owning crates (production signing call):** `crates/products/chio-cli` (passport and trust roots, through `chio-transaction-passport::sign_transaction_passport` and the CLI's own artifact signer).
- **Ref read:** arc `origin/main` at `2949907fc5`, with `git show` and `git grep` in named folders only. Nothing built or run.
- **Evidence tags:** [V] read on `origin/main`; [R] from a ruling or card in this folder, named; [U] not verified.
- **Status:** Final per author; not yet reviewed by the steward.

Abbreviations: `TP` = `crates/platform/chio-transaction-passport/src`; `EG` = `TP/evidence_graph.rs`; `PF` = `crates/products/chio-cli/src/cli/dispatch/proof`; `WF` = `crates/platform/chio-workflow/src`; `BC` = `crates/trust/chio-attest-buyer-core/src`.

## 1. Goal

Freeze two ids under `ProofBundleIssuer`: `chio.transaction-passport.v1` and `chio.proof.first-run.trust-roots.v1`. Five transaction schemas are `unsigned-body` at `4a714068aa`. The four risk ids and the workflow receipt are D2 removal targets. See section 3.4 and P1.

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
| `spec/schemas/signed-artifact-schemas.json` | `overrides` for the two signed ids (3.2, 3.3). |
| `spec/schemas/signed-artifact-examples/chio.transaction-passport.v1/freeze-1.json` | New valid body. |
| `spec/schemas/signed-artifact-examples/chio.proof.first-run.trust-roots.v1/freeze-1.json` | New valid body. |
| `spec/schemas/chio-transaction/v1/examples/`, `chio-proof-room/v1/examples/` (each with `schemas.json`) | Valid and invalid examples of section 7, under the freeze-README section 4 step 4 harness. Each invalid file has its `{path, keyword}` pin in `invalid-expectations.json`. |
| `spec/schemas/registry.json`, `spec/schemas/MANIFEST.sha256` | Regenerated only (rule 8). |
| `spec/schemas/COVERAGE.md` | One row per added file, by hand, if the steward rules S2 option (b). |
| `scripts/schema-encoding-sites.json` | Remap the sites in the files above: passport `signature` and trust-roots `signature` to `signature`, trust-roots `key_id` and `signer` to `keyId`. |

This freeze adds no role row. Both signed ids are already assigned to `ProofBundleIssuer` at `4a714068aa` in `crates/core/chio-core-types/src/signed_artifact/roles.rs`. The owning wave cards handle D2 removal after Step 1.

### 3.1 Shared envelope facts for the family

- Neither id uses `SignedExportEnvelope`. The signed body is the canonical JSON of the object without its `signature` member [V `TP/minimal.rs:281-294`, `PF/collect.rs:1339-1360`].
- **Signer naming.** No full `PublicKey` stays in any signed body. The passport names its signer as `issuer = "did:chio:" + KeyId` (MASTER-PLAN 5.4: `did:chio:<KeyId>` is the only DID form [R]). The trust roots gain a `signer: keyId` member.
- **Key resolution.** The verifier resolves the signer `KeyId` through its pinned `RoleKeyResolver` for the role and refuses an unknown id. For `ProofBundleIssuer` the pin is today's `CHIO_TRANSACTION_TRUSTED_ROOT_KEYS` set (`PF/env.rs:18` [V]; `crates/products/chio-proof-room/src/lib.rs:144` [V]), whose values become `pk1.` text. Nothing in these artifacts makes the key travel, so neither has a `keys` table.
- **Wrapper.** Each signature is ML-DSA-87 over wrapper v2 of the canonical body, under the artifact's schema id [R w1a 3.1].
- **One key per role.** `chio proof collect` signs both the trust roots (wrapper, `ProofBundleIssuer`) and the bundle manifest DSSE (`ExemptDsse`) with one seed (`PF/collect.rs:338, 395, 436, 1263-1287` [V]). `chio proof export` does the same (`PF/export.rs:344, 711-731` [V]). P5 requires separate private files and independent public role pins. See Findings F3 and the P5 controls below.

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

**(d) Identity rule.** Passport id for reference = SHA-256(`"chio.transaction.passport.body-digest.v1"` || 0x00 || canonical body). The body excludes `signature`. The `id` member stays a caller label and is not an identity. The bundle manifest and the export path pin the passport by the SHA-256 of its file bytes, signature included (Findings F1). That commitment authenticates delivered bytes only. An unchanged passport body retains its reference under re-signing. Re-signing a referenced trust-roots file changes its graph digest and can therefore change the enclosing passport body. Neither the file hash nor a transitively changed evidence reference may create another durable operation.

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

**Consequence of the lead rulings applied here.** With the capability proof, guard decision and receipt-evidence nodes deleted (role-table-ruled section 8, accepted [R]), the trust roots lose two graph consumers of their content: `ensure_trust_root_authorizes_issuer` and `ensure_trust_root_authorizes_signer` (`EG:1053-1092` [V]). They also lose the way the signer was found, which went through the capability issuer (`trust_root_signer_identity`, `EG:1094-1145` [V]). The frozen body therefore names its signer directly (`signer`) and drops `authority`. P4/B9 reserves `roots` for ProofBundleIssuer and carries the manifest signers separately.

**(b) Frozen body.** Main reads the body as untyped JSON (`MinimalTrustRoot`, `EG:882-895`, no `deny_unknown_fields` [V]). The producer builds it with `json!` (`PF/collect.rs:1319-1330` [V]). The two schemas on main disagree: the hand-written one has no `authority`, and the generated one admits `authority` and `root_id` [V]. The frozen body is:

| Member | JSON type | Bound | Required | Change from main |
|---|---|---|---|---|
| `schema` | string | `const "chio.proof.first-run.trust-roots.v1"` | yes | none |
| `id` | string | 1..256 | yes | cap added |
| `trust_domain` | string | `^chio-proof-room:[A-Za-z0-9._:-]{1,240}$` | yes | **was `did:chio:proof-room-collected:<passport id>`** (`PF/collect.rs:1322` [V]). That is a `did:chio:` string whose tail is not a `KeyId`, which MASTER-PLAN 5.4 forbids. It becomes a plain label. |
| `signer` | string | `keyId` def | yes | **new**. It replaces the indirect signer lookup through `authority` or the capability issuer. |
| `roots` | array | 1..16 items, strictly ascending by `key_id` | yes | `maxItems` and the order rule added |
| `dsse_signer_ids` | array | 1..16 unique `keyId` strings in strictly ascending order | yes | new, signed as part of this body, disjoint from all root ids |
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

### 3.4 `chio.workflow-receipt.v1` (D2 DELETE)

The lead ruling in `role-table-ruled.md` supersedes CR-2. No role may sign this id. The loopback harness calls the kernel signer (`chio-attest-loopback/src/lib.rs:92, 116, 746-756`, `package.rs:268` [V]). The buyer verifier consumes vendor signatures (`BC/report.rs:175`, `WF/receipt.rs:268-305` [V]). Step 1 must account for the verifier, CLI, examples, generated bindings and fixtures before removal. The vendor path is a live dependency. WF/receipt.rs:257,288 signs and verifies with this same id. The lead approved [the separate vendor attestation](w3-platform.md) under Subject. Its canonical workflow result excludes signatures and sidecars. Match expected workflow, capability and independently pinned vendors. Require every applicable policy and threshold. Refuse duplicate, missing, foreign and unpinned signers. The [N6 presentation](f2-disclosure.md) subject, receipt coverage and replay guarantees were approved at 00:01 ET. Package field names still require the joint freeze. Require the verified workflow and grant to establish the complete ordered receipt set. Verify each signed and receipt-ID-covered subject from the effective capability, independent Receipt and Subject pins, audience and short-lived single-use verifier nonce with atomic durable consumption. Hold old path removal until the complete buyer path passes D2 and N6 positive and negative controls. Do not silently skip verification or claim a successful workflow check.

Do not freeze a body, envelope, vendor signature list or examples. Remove the id and its consumers together in the owning waves. Wave 8 must not regenerate it.

## 4. Plan corrections that apply

- MASTER-PLAN 3 (one suite, wrapper v2, `KeyId`, SHA-256 outside the wrapper) and 3.1 (roles).
- MASTER-PLAN 5.4: `did:chio:<KeyId>` is the only DID form. It applies to the passport `issuer` and removes the two non-key `did:chio:` labels in the trust roots.
- role-table-ruled section 1 (the two `ProofBundleIssuer` rows; DELETE of `chio.trust.root.v1`, `chio.capability.proof.v1`, `chio.guard.decision.v1`, `chio.proof-room.receipt-evidence.v1`, `chio.proof.first-run.guard-report.v1`, `chio.proof.first-run.capability-proof.v1`, `chio.proof-room.bundle.v1` as a wrapper id); section 3 (`ProofBundleIssuer` holder); section 8 and the lead's "consequences accepted" (governed action graph keeps only its trust-roots node; `verify_runtime_security_claims_with_trust` deleted whole).
- cutover-wave-items: "Hedged signing breaks identity hashes"; "Generated wire types over signature text derive Hash and Ord".
- freeze-README rules 1 to 9.

## 5. Dependencies and overlaps

- **Before:** freeze-README section 4 shared step (a3 merged, encodings table with `keyId` and `signature`, examples harness).
- **Tranche 1:** neither signed id is in an f1 card.
- **Other cards:** `f2-commerce-finding` section 5.2 covers the commerce exclusions. The control-plane wave removes the risk verifier in `crates/platform/chio-control-plane/src/transaction_passport_risk.rs:53-72` [V] with P1.
- **Wave cards:** `chio-transaction-passport` (typed trust roots, `issuer` as `KeyId`, `RoleKeyResolver`, removal of deleted nodes), `chio-cli` proof commands (two seeds, role signers, fixed schema ids), and the workflow consumers in section 3.4.

## 6. Must not change

- The passport's digest members and paths, and their meaning (SHA-256 of the file bytes of the graph, claim set and policy).
- `verify_transaction_passport_signature_with_evidence_graph`, which recomputes `evidence_graph_sha256` from the graph file bytes bound by the signed passport (`TP/minimal.rs:209-226` [V]).
- Preserve detached DSSE framing and exact manifest bytes. P4 requires the registered payload type across producers and consumers.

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

Exercise collect, export and independent room verification with 1 and 16 declared DSSE ids. Verify the roots wrapper before using either list. Require every manifest signer in the intersection of the signed list and independent ExemptDsse pins. Refuse missing, empty, duplicate, unsorted or 17-element lists, role overlap, one-sided authorization, tampered lists, duplicate signatures, wrong manifest path or bytes, and the retired `application/vnd.chio.proof-room.bundle.v1+json` payload type. A signature over another type fails even with a pinned key.

**P5 acceptance.** Sign each unchanged body twice using valid distinct signatures. Require one canonical body reference and different file hashes. Refuse a substituted file under the original graph or manifest even when its signature is valid. Rebuild all dependent commitments, independently verify the resulting bundle and prove no second admission or effect. Also reject corrupt signatures with recomputed file hashes, swapped or missing private inputs, identical keys in different files and raw-secret environment variables as the sole key source. No partial output or secret-bearing diagnostic.

### 7.3 Removed workflow receipt

Require `removed_workflow_receipt_is_refused_as_signed_evidence` and `workflow_receipt_removal_cannot_turn_a_failed_check_into_success` in the consuming wave. A stale receipt must never satisfy a required proof.

### 7.4 Role tests (w1b `tests/role_signer.rs`)

- `proof_bundle_issuer_signs_exactly_its_two_schemas` (passport, trust roots)
- `proof_bundle_issuer_refuses_every_schema_deleted_with_the_governed_action_graph` (`chio.trust.root.v1`, `chio.capability.proof.v1`, `chio.guard.decision.v1`, `chio.proof-room.receipt-evidence.v1` and the two first-run aliases)
- `receipt_and_capability_roles_refuse_the_passport_and_trust_roots`
- `exempt_dsse_refuses_proof_bundle_issuer_schemas` (covered by `exempt_roles_refuse_every_wrapper`; named for F3)
- `all_roles_refuse_workflow_receipt_and_unsigned_transaction_bodies`

## 8. Acceptance evidence

The freeze-README section 5 commands, in order, on the freeze branch. All exit 0. `gen-signed-artifact-schemas.py --check` prints nothing.

Must print nothing:

```
git grep -nE '"kernel_key"|"key_digest"|"authority"|"root_id"' HEAD -- spec/schemas/chio-proof-room/v1 spec/schemas/chio-wire/v1/proof-room spec/schemas/signed-artifact-examples/chio.proof.first-run.trust-roots.v1
git grep -nE '\{128\}|did:chio:proof-room' HEAD -- spec/schemas/chio-transaction/v1/transaction-passport.schema.json spec/schemas/chio-proof-room/v1 spec/schemas/signed-artifact-examples/chio.transaction-passport.v1 spec/schemas/signed-artifact-examples/chio.proof.first-run.trust-roots.v1
```

After D2 teardown require no workflow receipt row or generated envelope: `git grep -nE 'chio\.workflow-receipt\.v1|workflow-receipt-envelope\.schema\.json' HEAD -- spec/schemas/signed-artifact-schemas.json spec/schemas/registry.json` must exit 1.

## 9. Unverified

- Whether the Rust checks the `omission_policy` uniqueness that the schema states.
- `parse_runtime_trust_roots` (`TP/runtime_security.rs:284` [V exists]): which schemas it accepts was not read. It is expected to go with `verify_runtime_security_claims_with_trust`.
- [V] The verification path at `PF/export.rs:112-125` calls `PF/../proof.rs:425-434`, `PF/room.rs:5-8` and proof-room `src/lib.rs:1110`, `src/verified.rs:15-19` with all three checks enabled. Verify the migrated pins before re-signing and again after redaction in the end-to-end tests. The call chain alone does not prove the new pin policy.

## Findings on main

- **F1. Exact file SHA-256 commitments approved at 00:01 ET for integrity only.** Preserve the trust-roots and passport file hashes including signatures in the manifest (`PF/export.rs:395-415`), trust-roots hash in the graph (`:357-362`) and `transaction_passport_sha256` (`:610`) [V]. Recompute dependent hashes and signatures after each changed file. Preserve exact manifest bytes for DSSE. Never count, deduplicate, authorize, derive a durable operation id or consume replay state by these file hashes.
- **F2. The CLI signer signs under a schema id taken from the data.** `sign_collected_json_artifact` (`PF/collect.rs:1349-1353`) and `sign_export_json_artifact` (`PF/export.rs:525-531`) [V] read `schema` from the object and sign under it. Export also re-signs the guard report, `chio.proof.first-run.guard-report.v1`, which is a deleted id (`PF/export.rs:355-356` [V]). Fix: one function per id, fixed schema id, `RoleSigner` for `ProofBundleIssuer`; the guard-report re-sign is deleted with the id.
- **F3. One seed signs two roles.** The collect seed signs the trust roots and the passport (wrapper) and the bundle manifest DSSE (`ExemptDsse`) (`PF/collect.rs:338, 395, 436, 1263-1287`; `PF/assemble.rs:120`) [V]. The export seed does the same (`PF/export.rs:344, 711-731` [V]). Use separate role-bound private file inputs for each signing command. The DSSE `keyid` is the independently pinned ExemptDsse KeyId.
- **F4 and F5. Removed workflow path.** Main hashes a signed envelope (`BC/report.rs:691`) and selects the first matching vendor (`WF/receipt.rs:276-279`) [V]. Require body identity and rejection of duplicate or missing vendor pins in the replacement.
- **F6.** Add `deny_unknown_fields` to `MinimalTrustRoot` (`EG:881` [V]).
- **F7. Self-certifying issuer.** The passport and the trust-root signer decode a key from the issuer text (`TP/minimal.rs:296-307`; `EG:1248-1270`) [V]. Pinning saves this today. With a 2,592-byte key it cannot work, and the freeze moves it to `KeyId` resolution.
- **F8. Fallback to a generated key.** `redact_public_bundle_signature` signs with `Keypair::generate()` when no signer is passed (`PF/export.rs:711` [V]). Today it is unreachable, because the signer is `None` only when there is no signature path (`:338-345`). It is still a fail-open pattern. Fix: make the signer a required argument.
- **F9. The risk report verifier parses an algorithm label in the signature text** (`sig-ed25519:<key>:<sig>`, `crates/platform/chio-risk-comptroller/src/lib.rs:337-343` [V]). It goes with the id under P1.
- **F10. The two trust-roots schemas on main disagree.** The generated body admits `authority` and `root_id`; the hand-written envelope refuses both [V].

## For the steward

- **P1. Exclusions** [R, `../deleted-id-reachability.md`].
  - **The five `chio.transaction.*` ids (unsigned).** `claim-set`, `evidence-graph`, `verifier-policy`, `verifier-report` and `runtime-security-report` are never wrapper-signed or wrapper-verified in production. The only `sign_wrapped` and `verify_wrapped` calls in `chio-transaction-passport` are for other ids (`TP/minimal.rs:165, 188`, `EG:1241`; `EG:1607` is in `#[cfg(test)]` from `:1577`) [V]. The ids appear only in `schema` equality checks (for example `EG:301, 765`, `TP/runtime_security/policy.rs:20`) and in unsigned report builders (`TP/types.rs:84, 113`, `TP/runtime_security.rs:137`, `crates/platform/chio-trust-market-context/src/lib.rs:239`) [V]. The claim set, graph and policy are authenticated by the passport's digests. Retain the schemas as `unsigned-body`. Every signing entry point must refuse them. A digest reference never turns an unsigned body into standalone signed evidence.
  - **The four `chio.risk.*` ids (D2).** Each is verified in production: `crates/platform/chio-trust-market-context/src/lib.rs:150-175` through `evidence.rs:277-318`; `chio-risk-comptroller/src/lib.rs:327-371`; `chio-enterprise-export/src/evidence.rs:113-118`; `chio-control-plane/src/transaction_passport_risk.rs:53-72` [V]. None is signed outside the fixture generator (`PF/fixture.rs:1740, 1950-1953, 5194` [V]; no other signing call in `crates/platform`, `crates/products`, `crates/economy`, `crates/trust` or `crates/kernel` [V]). D2 DELETE after Step 1, with the verifier branches named above, and the claim `claim.risk.comptroller_report_bound` going with them.
- **P2 and P3. Replacement approved, removal held.** Refuse the deleted wrapper. Preserve vendor verification under the section 3.4 dependency gate.
- **P4. B9 approved at 23:43 ET.** At `2949907fc5`, chio-proof-room/src/bundle_a.rs:838-920 still requires the DSSE signer in both the declared set and the independent configured set. The manifest cannot grant its own trust. Keep `roots` for independently pinned ProofBundleIssuer keys and add a distinct signed `dsse_signer_ids` list of 1 to 16 strictly ascending unique KeyIds authorized by independent ExemptDsse pins. Reject reused keys, wrong roles, an empty intersection and untrusted members. Verify the roots signature first under independent trust. Never skip manifest authorization. Coordinate collection, export, room verification, CLI and generated fixtures together using the exact registered payload type `chio.proof-room.bundle.v1`.
- **P5 approved at 00:01 ET.** Collect and re-signing export require two distinct private inputs, ProofBundleIssuer for passport and trust-roots wrappers and ExemptDsse for manifest PAE. Assemble acquires only the role it uses. Use the shared bounded zeroizing private-file reader from [w6-cli](w6-cli.md) section 2. Verify file custody and match each derived KeyId to the independently configured role pin before writing output. No raw secret environment, secret argv, shared key, generated fallback or signing key in proof-room verification.
  - Keep the exact transport argument binding on every attempt. Separately verify the signed authorization under independent trust and derive its typed canonical unsigned body identity before durable admission. Preserve verifier, operation, policy and grant context. A valid re-signature cannot bypass exact request checks, replace pinned bytes on retry or start another operation.
  - Joint W3a/W4/W5 gate at `crates/kernel/chio-kernel/src/kernel/admission_coordinator.rs:1038-1055,1083-1091,1117-1120,1433-1447` [V]. Trace the verified supplemental authorization through preflight, broker attachment, durable comparison and budget binding. Prove exact argument substitution fails, corrupted evidence fails despite unchanged identity, and fresh signatures on unchanged bodies cannot produce another hold, nonce, debit or execution across retry and restart. Require producer, verifier and storage results on one integrated revision.
- **P6. `chio-proof-room` signs nothing in production.** Its one `sign_wrapped` call is inside `#[cfg(test)]` (`crates/products/chio-proof-room/src/receipt_coverage.rs:283, 313` [V]). Its other signing call is in `src/tests/support.rs`.
- **Conflict note.** freeze-README T2-8 places `chio-transaction/` in wave 3 (settle). The owning crates here are wave 5 and 6, so this card serves those waves. The order does not matter, because the freeze gates every wave.

## Review bar

1. **Domain separation:** each signed id has its own wrapper id and body-digest domain (3.2 and 3.3).
2. **Identity over bodies:** met for ids (sections 3.2 and 3.3 (d)). P5 retains F1 as an exact-file integrity commitment only.
3. **Hedged signing:** met. `passport_body_digest_is_independent_of_the_signature` assumes no determinism. Export re-sign already recomputes the file pins.
4. **Constant-time and secrets:** n/a to schemas. The wave cards keep the seeds in `Keypair` (zeroized, w1a [R]); F8 removes a generated-key fallback.
5. **Fail closed:** met. Empty pin sets refuse (7.1). Unknown members are refused everywhere.
6. **A negative test per property:** section 7.
7. **Illegal states unrepresentable:** `KeyId` patterns. Typed trust roots replace `serde_json::Value` (F6). Schema id fixed per call site (F2).
8. **No TOCTOU:** the passport is verified over the same parsed struct that is then used (`TP/minimal.rs:170-207` [V]). The trust-roots verifier must parse once into the typed struct and verify that value; the wave card owns it.
9. **Replay, downgrade, confused deputy:** considered per id in (e). Downgrade is closed by one suite and fixed schema ids. The confused-deputy fixes are F2 and F3.
