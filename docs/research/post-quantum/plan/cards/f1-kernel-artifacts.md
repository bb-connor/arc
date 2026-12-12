# F1-kernel-artifacts: capability token, delegation link, root bindings, receipt and kernel checkpoint (body freeze, tranche 1)

Freeze tranche 1, kernel signed artifacts. Size M (6 hand-written schema files edited, 1 added; 6 generator-owned bodies changed through examples and overrides; about 45 example files). Rules, commands and the shared step are in `freeze-README.md`.

Status: S-S4 design amendment at 23:27 ET. Implementation and wire acceptance pending.

Sources: MASTER-PLAN 5.2 (signer fields are `KeyId`: `signer` in receipts and checkpoints; `issuer`, `subject`, `delegator`, `delegatee` in capabilities) [R]; w2c sections 3.1, 9 (B2: `keys` placement for tokens and checkpoints) and its steward read [R]; w3a D6 [R]; w1a (root-binding digests v2) [R]; ASSUMPTIONS "Selective disclosure, final" (BBS deleted; no `disclosure` member) [R]; role-table-ruled [R]. Facts about main are [V] at `2949907fc5`; Rust types are read on `origin/pq/w1a` (`a8dbaf718b`) where named.

## 1. Goal

The capability token, its delegation links and root bindings, the receipt and the kernel checkpoint carry signer and holder keys as `KeyId`s and signatures as `sig1.` text, with no algorithm member. The token carries the delegators' keys in one unsigned `keys` table outside the signed body; receipts and checkpoints carry none. The generated bodies stop admitting members that only negative tests or fixtures produced.

## 2. Branch

`pq/f1-kernel-artifacts`, from `project/pq-cutover` after w1a, w1b and the shared step. Merges into `project/pq-cutover`.

## 3. `keys` placement (w2c B2, answered here)

| Artifact | `keys` | Why |
|---|---|---|
| Capability token | Top-level member of the token, beside `signature`, outside the signed body. Present if and only if `delegation_chain` is non-empty. Exactly the distinct `delegator` `KeyId`s of the chain, each mapped to its `pk1.` key; no other entry. | A link signature (role `Subject`) can only be checked under the delegator's key, and the link now names only its `KeyId` (w2c B2). |
| Token issuer | Never in `keys`. The issuer is resolved by role `Capability` through `RoleKeyResolver` (w2c 3.1 [R]). An issuer id that appears in `keys` is refused. | A carried key never authorizes a signer. |
| Receipt | None. `signer` is resolved by role `Receipt`. | Same. |
| Kernel checkpoint | None. `body.signer` is resolved by role `Checkpoint`. | Same; w2c B2 asked about checkpoints too: the answer is no table. |

Table rules (w1a `KeySet` [R]): a JSON object from `KeyId` hex to `pk1.` text; every id is re-hashed from its key on load and the whole table is refused on a mismatch, a duplicate key or two keys for one id. The `keys` table is not signed; a wrong key only makes a link fail to verify.

## 4. Files

Paths under `spec/schemas/chio-wire/v1/` unless they start with `spec/` or `scripts/`. "Gen" = generator-owned body: the card changes examples and `overrides` in `spec/schemas/signed-artifact-schemas.json`, never the file.

| File | Change |
|---|---|
| `capability/token.schema.json` | Edit (5.1) |
| `capability/capability-body.schema.json` | Gen (5.2) |
| `capability/delegation-link.schema.json` | Gen (5.3) |
| `capability/aggregate-budget-root.schema.json`, `capability/cumulative-approval-root.schema.json` | Edit (5.4) |
| `capability/aggregate-budget-root-body.schema.json`, `capability/cumulative-approval-root-body.schema.json` | Gen (5.4) |
| `capability/aggregate-invocation-budget.schema.json` | No own change; it refs the root binding [V] |
| `receipt/record.schema.json` | Edit (5.5) |
| `receipt/receipt-body.schema.json` | Gen (5.5) |
| `kernel/checkpoint-statement.schema.json` | Gen (5.6) |
| `kernel/checkpoint.schema.json` | **Add** (5.6): the signed checkpoint `{body, signature}`; none exists on main |
| `capability/examples/`, `receipt/examples/`, `kernel/examples/` (`schemas.json`, `valid/`, `invalid/`, `invalid-expectations.json`) | Add or extend (section 8); the existing capability and receipt examples of the root-authority harness move under the shared harness and are rewritten to the new key text |
| `spec/schemas/signed-artifact-schemas.json` | Overrides (section 6) |
| `spec/schemas/registry.json` | No hand edit. The generated row of `chio.checkpoint_statement.v1` changes to `schemaFile` `kernel/checkpoint.schema.json` and `payloadSchemaFile` `kernel/checkpoint-statement.schema.json`, through the `envelopeSchemaFile` added in 5.6 |
| `spec/schemas/signed-artifact-examples/` | Delete every `captured-*.json` of `chio.capability.v1` (8), `chio.delegation-link.v1` (6), `chio.aggregate-budget-root.v1` (1), `chio.cumulative-approval-root.v1` (1), `chio.receipt.v1` (5), `chio.checkpoint_statement.v1` (4) [V]; rewrite `chio.capability.v1/anchored-root.json`; add `freeze-<n>.json` per id (section 8) |
| `scripts/schema-encoding-sites.json` | Remap the capability, receipt and kernel sites (shared step) |
| `spec/schemas/COVERAGE.md` | Per S2: kernel count 32 to 33 |

Generated outputs: `MANIFEST.sha256`, registry rows, README block; `chio_wire_v1.rs`; TS conformance index; `sdks/go/chio-go-http/types.go`; Python modules `capability/token_schema.py`, `capability/capability_body_schema.py`, `capability/delegation_link_schema.py`, the four root-binding modules, `receipt/record_schema.py`, `receipt/receipt_body_schema.py`, `kernel/checkpoint_statement_schema.py`, and a new `kernel/checkpoint_schema.py` [V module names on main].

## 5. Schema changes

Shared defs used below: `keyId`, `publicKey`, `signature` refs into `../../../crypto-encodings.v1.schema.json`.

### 5.1 Capability token (`capability/token.schema.json`, hand-written envelope)

Before [V]: `issuer`, `subject` use the inline classical/hybrid public-key pattern; `signature` the inline signature pattern; `delegationLink` has `delegator` and `delegatee` (key pattern), `signature`, `attenuations` with `additionalProperties: true`, and lacks `aggregate_budget` and `cumulative_approval`, which the Rust type carries with `deny_unknown_fields` (`origin/pq/w1a:.../capability/attenuation.rs:64-92` [V]); `scope_attenuations` items have `additionalProperties: true`; `caveat.sig` is optional but every valid case forbids it (`allOf` with `else: false` [V]).

After:

```json
"issuer":  {"$ref": "#/$defs/keyId", "description": "Resolved by role Capability. Never taken from keys."},
"subject": {"$ref": "#/$defs/keyId", "description": "The holder's KeyId. The kernel compares it with the caller's agent_id as KeyId (w2c)."},
"signature": {"$ref": "#/$defs/signature"},
"keys": {"type": "object", "minProperties": 1,
  "propertyNames": {"$ref": "#/$defs/keyId"}, "additionalProperties": {"$ref": "#/$defs/publicKey"},
  "description": "Unsigned. Exactly the distinct delegation_chain[].delegator ids. Present if and only if delegation_chain is non-empty."},
"scope_attenuations": {"type": "array", "items": {"$ref": "#/$defs/attenuation"}},
```

`required` is unchanged (`keys` is conditional): add to the top-level `allOf`

```json
{"if": {"required": ["delegation_chain"], "properties": {"delegation_chain": {"minItems": 1}}},
 "then": {"required": ["keys"]}, "else": {"not": {"required": ["keys"]}}}
```

`$defs/delegationLink` after:

```json
{"type": "object", "additionalProperties": false,
 "required": ["capability_id", "delegator", "delegatee", "timestamp", "signature", "scope_hash"],
 "properties": {
   "capability_id": {"type": "string", "minLength": 1},
   "delegator": {"$ref": "#/$defs/keyId"},
   "delegatee": {"$ref": "#/$defs/keyId"},
   "attenuations": {"type": "array", "items": {"$ref": "#/$defs/attenuation"}},
   "timestamp": {"type": "integer", "minimum": 0},
   "scope_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
   "aggregate_budget": {"$ref": "#/$defs/aggregateBudgetDelegationMarker"},
   "cumulative_approval": {"$ref": "#/$defs/cumulativeApprovalDelegationMarker"},
   "signature": {"$ref": "#/$defs/signature", "description": "By the delegator (role Subject), over wrapper v2 of chio.delegation-link.v1 and the link without signature. Verified under keys[delegator]."}}}
```

`scope_hash` stays required as on main [V]. The two marker defs are copied from the generated `delegation-link.schema.json` shapes on main [V] (`aggregate_budget {max_invocations, root_binding_digest}`, `cumulative_approval {bindings: [{approval_budget_epoch, approval_budget_id, currency, root_binding_digest}]}`), with `root_binding_digest` pinned to `^[0-9a-f]{64}$`; their digests are w1a's body-only v2 domains `"chio.aggregate-budget-root-binding-digest.v2"` || 0x00 and `"chio.cumulative-approval-root-binding-digest.v2"` || 0x00 over the root binding body [R w1a].

New `$defs/attenuation`, closed, one branch per variant of `Attenuation` (`#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]`, `origin/pq/w1a:.../attenuation.rs:194-234` [V]):

```json
{"oneOf": [
 {"type":"object","additionalProperties":false,"required":["type","server_id","tool_name"],"properties":{"type":{"const":"remove_tool"},"server_id":{"type":"string"},"tool_name":{"type":"string"}}},
 {"type":"object","additionalProperties":false,"required":["type","server_id","tool_name","operation"],"properties":{"type":{"const":"remove_operation"},"server_id":{"type":"string"},"tool_name":{"type":"string"},"operation":{"$ref":"#/$defs/operation"}}},
 {"type":"object","additionalProperties":false,"required":["type","server_id","tool_name","constraint"],"properties":{"type":{"const":"add_constraint"},"server_id":{"type":"string"},"tool_name":{"type":"string"},"constraint":{"$ref":"#/$defs/constraint"}}},
 {"type":"object","additionalProperties":false,"required":["type","server_id","tool_name","max_invocations"],"properties":{"type":{"const":"reduce_budget"},"server_id":{"type":"string"},"tool_name":{"type":"string"},"max_invocations":{"type":"integer","minimum":0,"maximum":4294967295}}},
 {"type":"object","additionalProperties":false,"required":["type","new_expires_at"],"properties":{"type":{"const":"shorten_expiry"},"new_expires_at":{"type":"integer","minimum":0}}},
 {"type":"object","additionalProperties":false,"required":["type","server_id","tool_name","max_cost_per_invocation"],"properties":{"type":{"const":"reduce_cost_per_invocation"},"server_id":{"type":"string"},"tool_name":{"type":"string"},"max_cost_per_invocation":{"$ref":"#/$defs/monetaryAmount"}}},
 {"type":"object","additionalProperties":false,"required":["type","server_id","tool_name","max_total_cost"],"properties":{"type":{"const":"reduce_total_cost"},"server_id":{"type":"string"},"tool_name":{"type":"string"},"max_total_cost":{"$ref":"#/$defs/monetaryAmount"}}}]}
```

`$defs/caveat`: delete the `sig` property and the `then` clause that forbids it; the `kind` rule (`bind_security_context` only) stays. Rust still has `Caveat.sig: Option<Signature>` (`origin/pq/w1a:.../capability/caveat.rs:79-84` [V]); the card wins, and the field's removal is a code item (S-K2).

The token refs `../root_authority/root-anchor.schema.json` for `root_anchor` [V]. That file still uses the old key and signature patterns (`root-anchor.schema.json:96-102` [V]); it is tranche 2 (T2-4). Until T2-4 lands, a token with `root_anchor` validates against old key text there (S-K3).

### 5.2 Capability body (`chio.capability.v1`, Gen)

The generated body (662 lines on main [V]) is inferred from 8 captured examples plus `anchored-root.json`. Replace the inference of every structured member with refs to the hand-written token defs, so the body and the envelope cannot drift:

```json
"overrides": {
  "/root_anchor": {"$ref": "../root_authority/root-anchor.schema.json"},
  "/issuer": {"$ref": "token.schema.json#/$defs/keyId"},
  "/subject": {"$ref": "token.schema.json#/$defs/keyId"},
  "/scope": {"$ref": "token.schema.json#/$defs/chioScope"},
  "/delegation_chain/*": {"$ref": "token.schema.json#/$defs/delegationLink"},
  "/aggregate_invocation_budget": {"$ref": "aggregate-invocation-budget.schema.json"},
  "/caveats/*": {"$ref": "token.schema.json#/$defs/caveat"},
  "/scope_attenuations/*": {"$ref": "token.schema.json#/$defs/attenuation"},
  "/attenuation_proof": {"$ref": "token.schema.json#/$defs/attenuationProof"}
}
```

(`/root_anchor` is on main [V]; the rest are new.) `token.schema.json` must expose `keyId` as a local def for these refs (5.1 adds it). The examples (section 8) must still show every optional member at least once, or the generator makes it required. `keys` is not in the body.

### 5.3 Delegation link body (`chio.delegation-link.v1`, Gen)

The generated schema on main admits `fixture` and `n` because `captured-4.json` is `{"fixture": ..., "n": ...}` [V], and `delegator`/`delegatee` are bare strings. Delete all six captured examples; add freeze examples (section 8) and:

```json
"overrides": {"/delegator": {"$ref": "token.schema.json#/$defs/keyId"},
              "/delegatee": {"$ref": "token.schema.json#/$defs/keyId"},
              "/attenuations/*": {"$ref": "token.schema.json#/$defs/attenuation"},
              "/aggregate_budget": {"$ref": "token.schema.json#/$defs/aggregateBudgetDelegationMarker"},
              "/cumulative_approval": {"$ref": "token.schema.json#/$defs/cumulativeApprovalDelegationMarker"}}
```

### 5.4 Root bindings

`aggregate-budget-root.schema.json` and `cumulative-approval-root.schema.json` (hand-written `{body, signature}`): `root_issuer` and `root_subject` to `keyId` (the local `aggregateRootPublicKey` and `cumulativeRootPublicKey` defs are deleted); `signature` to the encodings def. `root_capability_hash` is unchanged: it is over the root capability body (`root_commitment_hash_from_body` [V]). Gen bodies: overrides `"/root_issuer"` and `"/root_subject"` to `keyId`; examples rewritten. Role `Capability` for both (w2c 3.1 [R]).

### 5.5 Receipt

`receipt/record.schema.json` (hand-written, flat), before [V]: `required` includes `kernel_key` and `signature`; `kernel_key` uses the classical/hybrid key pattern; `bbs_projection_version` and `bbs_signature` (`$defs/bbsReceiptSignature`) are optional. After:
- `kernel_key` renamed `signer`: `{"$ref": "#/$defs/keyId", "description": "Resolved by role Receipt."}`; `required` has `signer` in place of `kernel_key`;
- `signature` to the encodings def;
- delete `bbs_projection_version`, `bbs_signature` and `$defs/bbsReceiptSignature` (BBS deleted by lead ruling [R]);
- no `disclosure` member (the ASSUMPTIONS ruling supersedes MASTER-PLAN 5.2's `disclosure { projection_version, message_count, root }` [R]).

The receipt ID uses `ChioReceiptIdInput` with `signer` replacing `kernel_key` and excludes the signature. Its domain is unchanged.

**[N6](f2-disclosure.md) approved design, 00:01 ET.** For every N6-eligible receipt require `subject` as a KeyId in the flat record, signed body and `ChioReceiptIdInput`. Copy it from the verified effective `capability.subject` at issuance. The Receipt signer remains distinct in purpose. A capability ID, actor or metadata cannot supply a missing subject. Never backfill legacy records or grant presentation authority to subjectless receipts. Freeze presence rules for other receipt kinds with the producer owner before generating examples. The override below constrains the type only. Enforce N6 eligibility separately at issuance and verification.

Test the same operation with two verified subjects and require different IDs. Reject a changed subject with stale ID or signature, including after persistence and reload. At presentation require the complete ordered recomputed receipt set, one independently pinned Subject proof, verified workflow and grant, audience and a short-lived verifier nonce with atomic durable single use. Reject mixed subjects, duplicates, subsets, reorder and replay. Hold buyer acceptance until these checks pass. The wire details and ordering convention remain proposals in N6.

`receipt/receipt-body.schema.json` (Gen, 4,944 lines on main): the captured examples put whole tool-call parameter payloads, including old-format capability tokens, into the closed schema [V]. Overrides:

```json
"overrides": {
  "/body/signer": {"$ref": "record.schema.json#/$defs/keyId"},
  "/body/subject": {"$ref": "record.schema.json#/$defs/keyId"},
  "/body/action": {"$ref": "record.schema.json#/$defs/toolCallAction"},
  "/body/decision": {"$ref": "record.schema.json#/$defs/decision"},
  "/body/evidence/*": {"$ref": "record.schema.json#/$defs/guardEvidence"},
  "/body/actor_chain/*": {"$ref": "record.schema.json#/$defs/actorRef"},
  "/body/metadata": {"description": "Schema-less by design (Option<serde_json::Value>)."}
}
```

`record.schema.json` exposes `keyId` as a local def for this. Open-by-design members (freeze-README S1): `/body/metadata` and the `parameters` member inside `toolCallAction` (as `record.schema.json` defines it today [V: "Schema-less by design"]).

### 5.6 Kernel checkpoint

`kernel/checkpoint-statement.schema.json` (Gen body) on main admits `smuggled` (from `captured-2.json` line 10, a negative-test body [V]), allows `previous_checkpoint_sha256` to be `null` although Rust refuses an explicit null (`deserialize_non_null_option`, `chio-core-types/src/receipt/checkpoint.rs` [V]), and makes `checkpoint_seq` optional although the Rust field is required [V]. Delete all four captured examples; add freeze examples; overrides:

```json
"overrides": {
  "/signer": {"$ref": "checkpoint.schema.json#/$defs/keyId"},
  "/receipt_key_log": {
    "type": "object", "additionalProperties": false,
    "required": ["log_id", "checkpoint_hash", "tree_size"],
    "properties": {
      "log_id": {"type": "string", "minLength": 66, "maxLength": 66, "pattern": "^0x[0-9a-f]{64}$"},
      "checkpoint_hash": {"type": "string", "minLength": 66, "maxLength": 66, "pattern": "^0x[0-9a-f]{64}$"},
      "tree_size": {"type": "integer", "minimum": 1, "maximum": 9007199254740991}
    }
  },
  "/merkle_root": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
  "/chain_root": {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "RFC 6962 root over leaves SHA-256(0x00 || \"chio.checkpoint-chain-leaf.v1\" || 0x00 || canonical checkpoint chain leaf JSON) (w2c)."},
  "/previous_checkpoint_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "SHA-256(\"chio.checkpoint-body-digest.v1\" || 0x00 || canonical previous checkpoint body) (w2c)."}
}
```

Body members after: `schema`, `checkpoint_seq`, `batch_start_seq`, `batch_end_seq`, `tree_size`, `merkle_root`, `issued_at`, `signer` (was `kernel_key`), `receipt_key_log`, optional `previous_checkpoint_sha256`, optional `chain_root`. The `merkle_root` leaves are the canonical receipt bytes as on main (`chio-kernel/src/checkpoint.rs:40-56` [V]); a receipt's canonical bytes include its signature, which is a commitment to one exact signed receipt, not an identity used for dedup (the same reason as the kept exceptions, freeze-README rule 5). Recorded here for the steward (S-K4).

**S-S4 (lead 23:27 ET).** Require `receipt_key_log` in every positive example and in the generated body's required list. The freeze implementation also updates `crates/core/chio-core-types/src/receipt/checkpoint.rs` (`KernelCheckpointBody`) with the same closed, non-null type. This is the trusted Receipt-role key-log checkpoint at issuance. Verify `log_id` from K7 Genesis, `checkpoint_hash` from the complete unsigned key-log checkpoint body using f1-key-log's `chio.key-log.checkpoint-body.v1` domain, and `tree_size` against that witnessed checkpoint. Outer `tree_size` counts only receipts in the batch. A Checkpoint-role ML-DSA signature and an SLH-DSA seal each cover the same wrapper v2 of `chio.checkpoint_statement.v1` and this complete canonical body. No sidecar can override the binding. The seal stays outside the signed body. Apply f1-seal section 10 before any archive claim.

Keep the existing nonrecursive chain leaf projection (`checkpoint_seq`, `batch_start_seq`, `batch_end_seq`, `merkle_root`, w2c `2cf155dc0e` evidence_verify.rs:204-246). That projection proves batch continuity only. It cannot establish the signed key-log binding. Require the exact checkpoint body and both signatures. The previous checkpoint body digest includes the entire predecessor including `receipt_key_log`.

New `kernel/checkpoint.schema.json`, matching `KernelCheckpoint { body, signature }` (`checkpoint.rs:158-205` [V]):

```json
{"$schema": "https://json-schema.org/draft/2020-12/schema",
 "$id": "https://chio.world/schemas/chio-wire/v1/kernel/checkpoint.schema.json",
 "title": "Chio kernel checkpoint", "type": "object", "additionalProperties": false,
 "required": ["body", "signature"],
 "properties": {"body": {"$ref": "checkpoint-statement.schema.json"},
                "signature": {"$ref": "#/$defs/signature", "description": "By the Checkpoint-role key body.signer, over wrapper v2 of chio.checkpoint_statement.v1 and body."}},
 "$defs": {"keyId": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/keyId"},
           "signature": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/signature"}}}
```

The generator entry for `chio.checkpoint_statement.v1` gains `"envelopeSchemaFile": "spec/schemas/chio-wire/v1/kernel/checkpoint.schema.json"`, so the registry row names the envelope and the body (docstring [V]). Copies of the checkpoint body elsewhere (`chio-transparency/v1/receipt-inclusion-proof.schema.json`, `chio-web3/v1/anchor-inclusion-proof.schema.json`, `chio-wire/v1/compliance/certificate.schema.json`, `chio-wire/v1/web3/web3-settlement-proof-bundle-body.schema.json` [V]) become `$ref`s to this file in tranche 2 (T2-6, T2-9); until then they still say `kernel_key`.

## 6. Overrides summary

All in `spec/schemas/signed-artifact-schemas.json`, entries `chio.capability.v1` (5.2), `chio.delegation-link.v1` (5.3), `chio.aggregate-budget-root.v1` and `chio.cumulative-approval-root.v1` (5.4), `chio.receipt.v1` (5.5), `chio.checkpoint_statement.v1` (5.6, plus `envelopeSchemaFile`). Run `python3 scripts/gen-signed-artifact-schemas.py` and then `--check`; the PR text lists the line count of each regenerated body (expected: `receipt-body` falls from 4,944 lines to under 200, an estimate).

## 7. Dependencies and overlaps

- Before: w1a, w1b, a3, shared step.
- f1-approval edits sibling files in `capability/` (no shared file).
- Tranche 2: T2-4 (`root_authority`), T2-5 (w3a D6 bodies and kernel domains), T2-6 (presentation, disclosure, other receipts, checkpoint copies).
- After: w2c follows section 3 for `keys` (its B2) and 5.6 for the checkpoint; w3a follows 5.5 and 5.6 for `signer`.

## 8. Tests (examples)

Placeholders: key ids 64 hex (distinct per key), `"pk1." + "A" * 3456`, `"sig1." + "A" * 6170`.

Signed-artifact examples (unsigned bodies): `chio.capability.v1/freeze-1.json` (root token, no chain), `freeze-2.json` (two-link chain with attenuations of every variant, caveat, aggregate budget, attenuation proof), `freeze-3.json` (cumulative approval constraint), `anchored-root.json` (rewritten keys); `chio.delegation-link.v1/freeze-1.json` (attenuations), `freeze-2.json` (aggregate budget marker), `freeze-3.json` (cumulative approval marker); every link example carries `scope_hash`, so the generated body requires it, as the token schema does; `chio.aggregate-budget-root.v1/freeze-1.json`; `chio.cumulative-approval-root.v1/freeze-1.json`; `chio.receipt.v1/freeze-1.json` (mediated decision), `freeze-2.json` (trace observation with `observation_outcome`, `actor_chain`, `tenant_id`, `metadata`, `evidence`); `chio.checkpoint_statement.v1/freeze-1.json` (first, no previous, with chain root), `freeze-2.json` (with both), `freeze-3.json` (detached, later, without chain root). All three carry `receipt_key_log`. Use unequal outer and inner tree sizes.

Valid (`examples/valid/` of each family): `capability/examples/valid/token.root.json`, `token.delegated.json`, `aggregate-budget-root.json`, `cumulative-approval-root.json`; `receipt/examples/valid/record.json`; `kernel/examples/valid/checkpoint.first.json`, `checkpoint.chained.json`.

Invalid, pinned `{path, keyword}`:

| File | Path | Keyword |
|---|---|---|
| `capability/.../token.issuer-public-key.json` (pk1 text) | `/issuer` | `pattern` |
| `capability/.../token.delegated-without-keys.json` | `` | `required` |
| `capability/.../token.root-with-keys.json` | `` | `not` |
| `capability/.../token.keys-id-uppercase.json` | `/keys` | `propertyNames` |
| `capability/.../token.keys-value-short.json` | `/keys/<id>` | `minLength` |
| `capability/.../token.link-delegator-public-key.json` | `/delegation_chain/0/delegator` | `pattern` |
| `capability/.../token.link-unknown-attenuation.json` (`"type": "widen_scope"`) | `/delegation_chain/0/attenuations/0` | `oneOf` |
| `capability/.../token.scope-attenuation-extra-member.json` | `/scope_attenuations/0` | `oneOf` |
| `capability/.../token.caveat-sig.json` | `/caveats/0` | `additionalProperties` |
| `capability/.../token.signature-hex.json` (128 hex) | `/signature` | `minLength` |
| `capability/.../token.algorithm-member.json` | `` | `additionalProperties` |
| `capability/.../aggregate-budget-root.root-issuer-public-key.json` | `/body/root_issuer` | `pattern` |
| `receipt/.../record.kernel-key.json` | `` | `additionalProperties` |
| `receipt/.../record.bbs-signature.json` | `` | `additionalProperties` |
| `receipt/.../record.disclosure.json` | `` | `additionalProperties` |
| `receipt/.../record.signer-0x.json` | `/signer` | `pattern` |
| `kernel/.../checkpoint.smuggled.json` | `/body` | `additionalProperties` |
| `kernel/.../checkpoint.previous-null.json` | `/body/previous_checkpoint_sha256` | `type` |
| `kernel/.../checkpoint.without-seq.json` | `/body` | `required` |
| `kernel/.../checkpoint.missing-receipt-key-log.json` | `/body` | `required` |
| `kernel/.../checkpoint.null-receipt-key-log.json` | `/body/receipt_key_log` | `type` |
| `kernel/.../checkpoint.key-log-extra-member.json` | `/body/receipt_key_log` | `additionalProperties` |
| `kernel/.../checkpoint.key-log-missing-hash.json` | `/body/receipt_key_log` | `required` |
| `kernel/.../checkpoint.key-log-free-text.json` (66 letters) | `/body/receipt_key_log/log_id` | `pattern` |
| `kernel/.../checkpoint.key-log-zero-size.json` | `/body/receipt_key_log/tree_size` | `minimum` |
| `kernel/.../checkpoint.keys-member.json` | `` | `additionalProperties` |

Rust tests belong to w2c and w3a. This card names three that pin section 3 and must exist in w2c: `token_issuer_listed_in_keys_is_refused`, `token_keys_with_an_extra_entry_is_refused`, `link_signature_verifies_only_under_the_keys_entry_of_its_delegator`.

## 9. Acceptance evidence

`freeze-README.md` section 5, each exiting 0, plus:
- `git grep -nE 'kernel_key|bbs_|smuggled|"fixture"' HEAD -- spec/schemas/chio-wire/v1/capability spec/schemas/chio-wire/v1/receipt/record.schema.json spec/schemas/chio-wire/v1/receipt/receipt-body.schema.json spec/schemas/chio-wire/v1/kernel/checkpoint-statement.schema.json spec/schemas/chio-wire/v1/kernel/checkpoint.schema.json` prints nothing.
- `git grep -n '"additionalProperties": true' HEAD -- spec/schemas/chio-wire/v1/capability/token.schema.json` prints nothing.
- `python3 scripts/check-schema-examples.py` matches section 8.

## 10. Unverified

- Whether the generator validates examples against overrides that are `$ref`s, or only renders them [U]. If it does not, a wrong example still regenerates; the shared harness catches it.
- The `toolCallAction`, `decision`, `guardEvidence` and `actorRef` defs of `record.schema.json` were not read member by member; they are reused as they are.

## For the steward

- **S-K1. `content_hash` domain** (w2c F7) is still open. This card leaves `content_hash` unchanged (`^[0-9a-f]{64}$`, "SHA-256 hex hash of the evaluated content" [V]).
- **S-K2. Dead `Caveat.sig`.** Deleted from the schema; the Rust field remains on w1a. Which wave deletes it (w2c, or a w1a follow-up)?
- **S-K3. `root_anchor` keeps old key text until T2-4.** Either land T2-4 with this card, or accept one tranche of mismatch.
- **S-K4. Receipt-log leaves cover receipt signatures.** The checkpoint Merkle tree is over canonical signed receipts on main. It commits to one exact receipt and is not a dedup key, like the kept exceptions, but it is not in the cutover-wave-items exception list. Add it to the list or rule that leaves move to receipt bodies (which would change w2c and w3a).
- **S-K5. MASTER-PLAN 5.2 still describes the `disclosure` member** that the ASSUMPTIONS ruling removed. This card follows the ruling; the plan text needs the correction.
- **S-K6. No bound on `keys` size.** The token schema has no `delegation_chain` maximum on main [V], so `keys` has none. A depth limit would be a protocol change; flagged only.
