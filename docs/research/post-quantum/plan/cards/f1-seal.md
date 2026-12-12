# F1-seal: cold-root seal statements and the seal-key scope sets (body freeze, tranche 1)

Freeze tranche 1, seal schemas. Size S (4 new schema files, 2 new example directories, schema examples and Rust seal id registration). Rules, commands and the shared step are in `freeze-README.md`.

Status: tranche 1 audit corrections for ARC #2054. Lead re-review required before implementation.

Sources: MASTER-PLAN 5.1 (key structure items 1 to 3; revocation; "two trust modes") and 5.6 (release seal) [R]; role-table-ruled section 9 and the lead ruling "B1 and B2 ... approved for registration at the freeze, as seal schemas with no role" [R]; w1b section 3 (`SealPublicKey`, `SealSignature`, `verify_sealed`; seals sign the subject's own wrapper; "Not roles, by ruling") [R]; w2a sections 3.1 and 9 (B1, B2) and its security-properties tests [R]; w3s (key classes and scope sets; steward rulings 2 and 3) [R]; w8k K1 ruling (the enrolled operator key is the policy's `bootstrap_key`) [R].

## 1. Goal

The two cold-root statements that the lead approved exist as schemas: the seal-key delegation (`chio.seal.key-delegation.v1`) and the operator-key enrolment (`chio.seal.operator-enrolment.v1`). Each is sealed by the SLH-DSA cold root over its own wrapper v2, has no role, and is closed. The delegation's scope set is exact per key class: the checkpoint-seal set is `{chio.checkpoint_statement.v1, chio.key-log.checkpoint.v1}` and nothing else, and an empty set cannot be written.

## 2. Branch

`pq/f1-seal`, from `project/pq-cutover` after w1a, w1b and the shared step. Merges into `project/pq-cutover`. Lands before tranche 2 item T2-0 (`sealed_heads`, `SealedKeyLogHead`, suite succession).

## 3. Seal format (fixed by the plan; restated only where the schema encodes it)

- A seal is SLH-DSA-SHA2-256s over the 152-byte wrapper v2 of the subject: `"chio.signing-wrapper.v2"` || 0x00 || SHA-512(schema id) || SHA-512(canonical body) [R w1a, w1b]. The schema id in the wrapper is the statement's own id, so a seal over a delegation can never verify as a seal over an enrolment or a checkpoint head.
- Seal text: `sealSignature`, 29,792 bytes, `rsig1.` (freeze-README rule 2). Seal key text: `sealPublicKey`, 64 bytes, `rpk1.`. A seal key's `KeyId` uses the kind constant `"rpk1"` || 0x00 [R w1b].
- The cold root is pinned by the verifier (trust mode "pinned cold root", MASTER-PLAN 5.1); its key id is not carried in the statement.
- Rust verifies only (`verify_sealed`); OpenSSL 3.5 signs, in the sealer (w3s).
- No role: neither id is added to any `AuthorityRole` row, and `ensure_schema_role` is never called for it (role-table-ruled section 9).

## 4. Files

New directory `spec/schemas/chio-wire/v1/seal/` (paths below are under it unless they start with `spec/` or `scripts/`):

| File | Change |
|---|---|
| `seal-key-delegation-body.schema.json` | Add (5.1); body of `chio.seal.key-delegation.v1` |
| `seal-key-delegation.schema.json` | Add (5.2); the sealed statement `{body, seal}` |
| `seal-operator-enrolment-body.schema.json` | Add (5.3); body of `chio.seal.operator-enrolment.v1` |
| `seal-operator-enrolment.schema.json` | Add (5.2 shape) |
| `README.md` | Add: the seal format of section 3, the scope table of 5.1, and "suite succession and sealed heads: tranche 2, T2-0" |
| `examples/schemas.json`, `examples/valid/`, `examples/invalid/`, `examples/invalid-expectations.json` | Add (section 8) |
| `spec/schemas/registry.json` | Two hand-maintained rows (5.4) |
| `spec/schemas/signed-artifact-examples/chio.seal.key-delegation.v1/freeze-1.json` (checkpoint seal), `freeze-2.json` (release seal), `freeze-3.json` (checkpoint revocation), `freeze-4.json` (release revocation); `chio.seal.operator-enrolment.v1/freeze-1.json` (enrol), `freeze-2.json` (revoke) | Add: the unsigned bodies the seals cover |
| `scripts/schema-encoding-sites.json` | Add the `sealPublicKey`, `publicKey` and `sealSignature` sites |
| `spec/schemas/COVERAGE.md` | Per S2: a `seal (4)` table |

Generated outputs: `MANIFEST.sha256` and README block (generator); `chio_wire_v1.rs`; TS index; Go `types.go`; a new Python package `chio_sdk/_generated/seal/`.

## 5. Schema changes

Merge the following shared definitions into the body files' root `$defs` before validation. Envelope files define their own refs.

```json
"sealPublicKey": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/sealPublicKey"},
"sealSignature": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/sealSignature"},
"publicKey": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/publicKey"},
"logId": {"type": "string", "minLength": 66, "maxLength": 66, "pattern": "^0x[0-9a-f]{64}$"},
"bodyDigest": {"type": "string", "minLength": 66, "maxLength": 66, "pattern": "^0x[0-9a-f]{64}$"},
"position": {"type": "integer", "minimum": 1, "maximum": 9007199254740991, "description": "A key-log position: the tree size that first includes a leaf (w2a LogPosition; w2d steward requirement 1)."},
"u53": {"type": "integer", "minimum": 0, "maximum": 9007199254740991}
```

### 5.1 `seal-key-delegation-body.schema.json`

```json
{"$schema": "https://json-schema.org/draft/2020-12/schema",
 "$id": "https://chio.world/schemas/chio-wire/v1/seal/seal-key-delegation-body.schema.json",
 "title": "Chio seal-key delegation body v1",
 "description": "Sealed by the pinned cold root. Delegates (or revokes) one SLH-DSA seal key for exactly the scope set of its key class.",
 "oneOf": [
  {"type": "object", "additionalProperties": false,
   "required": ["schema", "action", "key_class", "seal_key", "scopes", "effective_position", "issued_at"],
   "properties": {
     "schema": {"const": "chio.seal.key-delegation.v1"},
     "action": {"enum": ["delegate", "revoke"]},
     "delegation_body_digest": {"$ref": "#/$defs/bodyDigest"},
     "key_class": {"const": "checkpoint_seal"},
     "seal_key": {"$ref": "#/$defs/sealPublicKey"},
     "scopes": {"const": ["chio.checkpoint_statement.v1", "chio.key-log.checkpoint.v1"]},
     "effective_position": {"$ref": "#/$defs/position", "description": "delegate: the first key-log position whose heads this key may seal. revoke: seals over heads at or after this position are refused."},
     "issued_at": {"$ref": "#/$defs/u53"}}},
  {"type": "object", "additionalProperties": false,
   "required": ["schema", "action", "key_class", "seal_key", "scopes", "issued_at"],
   "properties": {
     "schema": {"const": "chio.seal.key-delegation.v1"},
     "action": {"enum": ["delegate", "revoke"]},
     "delegation_body_digest": {"$ref": "#/$defs/bodyDigest"},
     "key_class": {"const": "release_seal"},
     "seal_key": {"$ref": "#/$defs/sealPublicKey"},
     "scopes": {"const": ["chio.release-manifest.v1"]},
     "issued_at": {"$ref": "#/$defs/u53"}}}
 ],
 "if": {"properties": {"action": {"const": "revoke"}}},
 "then": {"required": ["delegation_body_digest"]},
 "else": {"not": {"required": ["delegation_body_digest"]}}}
```

Scope sets are `const` arrays in ascending byte order, which is the canonical order. So the schema itself refuses: an empty set; a set with one of the two checkpoint scopes; a set with a third scope; a checkpoint-seal delegation naming the release manifest; and duplicates. The Rust check stays the authority (w2a `seal_delegation_scope_set_is_exactly_the_two_checkpoint_kinds`, `seal_delegation_with_any_other_scope_is_refused` [R]; w3s `seal_key_class_scope_sets_are_exact` [R]). There is no cold-root key class: the cold root is pinned, never delegated (w3s: `ColdRoot -> []`).

`seal_key` carries the key itself, not its `KeyId`: the verifier needs the 64 bytes, and the id is derived (`"rpk1"` || 0x00 kind) so it is not carried twice. A revocation names the same key, class and scope set as the delegation it ends; it is the cold root's way to revoke a seal key (MASTER-PLAN 5.1 item 2: "revoked by the cold root like any seal key") without a fourth cold-root statement kind.

**Revocation binding (steward ruling 9).** Both branches require `delegation_body_digest` exactly when `action` is `revoke`. Rust checks this even if code generation loses the conditional. Encode the section 5.2 identity as `0x` plus 64 lowercase hex digits of SHA-256(wrapper v2 of `chio.seal.key-delegation.v1` and the complete canonical original `delegate` body). The original body has no digest member. Include its original `issued_at` and, for checkpoint keys, its original `effective_position`. The signed revoke carries the digest and its own issue time and applicable position. Verify both cold-root seals, resolve exactly that delegation and compare key, class and scope set byte for byte. Reject an unknown target, a target whose action is revoke, a signature by the delegated key, or a mismatch. Two seals on the same body identify one target. Never fall back to revoking by key alone.

The release-seal branch has no position: release manifests are not in the key log. Its consumer is Phase C (c9, c10); the branch is frozen here so the scope table is complete (MASTER-PLAN 5.6, w3s ruling on release scopes [R]).

### 5.2 Sealed statement envelopes

`seal-key-delegation.schema.json` (and `seal-operator-enrolment.schema.json` with its own body ref and id):

```json
{"$schema": "https://json-schema.org/draft/2020-12/schema",
 "$id": "https://chio.world/schemas/chio-wire/v1/seal/seal-key-delegation.schema.json",
 "title": "Chio sealed seal-key delegation",
 "type": "object", "additionalProperties": false, "required": ["body", "seal"],
 "properties": {"body": {"$ref": "seal-key-delegation-body.schema.json"},
                "seal": {"$ref": "#/$defs/sealSignature", "description": "SLH-DSA-SHA2-256s by the pinned cold root over wrapper v2 of chio.seal.key-delegation.v1 and body."}},
 "$defs": {"sealSignature": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/sealSignature"}}}
```

No digest of the envelope is defined. Where a verifier needs the statement's identity (a delegation set keyed by statement), it uses SHA-256 of the wrapper (body-derived), never the seal bytes (rule 5); SLH-DSA signing in OpenSSL is hedged too (w3s hedge probe).

### 5.3 `seal-operator-enrolment-body.schema.json`

```json
{"$schema": "https://json-schema.org/draft/2020-12/schema",
 "$id": "https://chio.world/schemas/chio-wire/v1/seal/seal-operator-enrolment-body.schema.json",
 "title": "Chio operator-key enrolment body v1",
 "description": "Sealed by the pinned cold root. Enrols or revokes the bootstrap key for one derived log id outside the log: KeyLogPolicy.bootstrap_key, binding key_log_bootstrap (w8k K1 ruling). It is not the KeyLogOperator checkpoint key.",
 "type": "object", "additionalProperties": false,
 "required": ["schema", "action", "log_id", "operator_key", "issued_at"],
 "properties": {
   "schema": {"const": "chio.seal.operator-enrolment.v1"},
   "action": {"enum": ["enrol", "revoke"]},
   "log_id": {"$ref": "#/$defs/logId"},
   "operator_key": {"$ref": "#/$defs/publicKey"},
   "issued_at": {"$ref": "#/$defs/u53"}}}
```

**Bootstrap trust (superseding K7, w8k K1).** The cold root seals this statement offline after preparation of the unsigned Genesis body G, before the bootstrap slot is authorized. Compute `log_id` as `0x` plus lowercase hex SHA-256(`"chio.key-log.log-id.v1"` || 0x00 || RFC 8785(G)). G contains the role and initial leaf key, and excludes `log_id`, predecessor hash, authorizations and seals. Follow f1-key-log section 3.1. The enrolment body's `operator_key` must equal `KeyLogPolicy.bootstrap_key` and differ from both the checkpoint signer (`KeyLogPolicy.operator_key`) and the leaf key. Only the independently pinned cold root can authorize or revoke this binding. Neither action has a tree position or creates a log leaf. For admission require a verified enrolment for this exact pair and refuse a verified revocation of the pair, regardless of input order. Reject duplicate or conflicting identities. A caller-supplied key or slot signature alone confers no trust.

### 5.4 Registry rows (hand-maintained block of `spec/schemas/registry.json`)

| `schema` | `artifactKind` | `schemaFile` | `payloadSchemaFile` |
|---|---|---|---|
| `chio.seal.key-delegation.v1` | `seal_key_delegation` | `spec/schemas/chio-wire/v1/seal/seal-key-delegation.schema.json` | `spec/schemas/chio-wire/v1/seal/seal-key-delegation-body.schema.json` |
| `chio.seal.operator-enrolment.v1` | `seal_operator_enrolment` | `spec/schemas/chio-wire/v1/seal/seal-operator-enrolment.schema.json` | `spec/schemas/chio-wire/v1/seal/seal-operator-enrolment-body.schema.json` |

`introducedBy`: `pq-body-freeze/f1-seal`. Neither id gets a role row.

## 6. Dependencies and overlaps

- Before: w1a, w1b (`SealPublicKey`, `SealSignature`, `verify_sealed`), a3, shared step.
- Rust registration: the two ids must be added to the Rust registry as seal schemas (an `(id, None)` row like w1b's `pq_cutover.rs` group, plus the set of ids the cold root may seal). The freeze implementation PR registers both in chio-core-types on the w1b stack (steward ruling 10). w2a and w3s consume them. When the generated wrapper-id list gains the ids, the examples of section 4 make `gen-signed-artifact-schemas.py --check` pass.
- After this card: w2a un-ignores its B1 and B2 tests; w3s adds two `ColdRootStatement` variants; T2-0 freezes `SealedKeyLogHead`, `sealed_heads` and the succession statement.
- f1-key-log and f1-kernel-artifacts name the two checkpoint ids that the scope set lists; neither renames them.

## 7. Must not change

The scope sets (MASTER-PLAN 5.1 item 2 and 5.6); the cold root's three statement kinds (delegation, enrolment, succession; MASTER-PLAN 5.1 item 1), of which this card freezes two.

## 8. Tests (examples)

Placeholders: `"rpk1." + "A" * 86`, `"rsig1." + "A" * 39723`, `"pk1." + "A" * 3456`.

Valid (`seal/examples/valid/`): `seal-key-delegation-body.checkpoint-seal.json`, `seal-key-delegation-body.release-seal.json`, `seal-key-delegation-body.checkpoint-seal-revoke.json`, `seal-key-delegation-body.release-seal-revoke.json`, `seal-key-delegation.json`, `seal-operator-enrolment-body.enrol.json`, `seal-operator-enrolment-body.revoke.json`, `seal-operator-enrolment.json`.

Invalid, pinned `{path, keyword}`:

| File | Path | Keyword |
|---|---|---|
| `seal-key-delegation-body.{checkpoint,release}-revoke-missing-digest.json` | `` | `required` |
| `seal-key-delegation-body.{checkpoint,release}-delegate-with-digest.json` | `` | `not` |
| `seal-key-delegation-body.revoke-bad-digest.json` | `` | `oneOf` |
| `seal-key-delegation-body.unknown-action.json` | `` | `oneOf` |
| `seal-key-delegation-body.empty-scopes.json` | `` | `oneOf` |
| `seal-key-delegation-body.one-checkpoint-scope.json` | `` | `oneOf` |
| `seal-key-delegation-body.extra-scope.json` (adds `chio.receipt.v1`) | `` | `oneOf` |
| `seal-key-delegation-body.scopes-reversed.json` | `` | `oneOf` |
| `seal-key-delegation-body.checkpoint-class-release-scope.json` | `` | `oneOf` |
| `seal-key-delegation-body.cold-root-class.json` (`key_class: "cold_root"`) | `` | `oneOf` |
| `seal-key-delegation-body.seal-key-ml-dsa.json` (`pk1.` text) | `` | `oneOf` |
| `seal-key-delegation-body.checkpoint-without-position.json` | `` | `oneOf` |
| `seal-key-delegation-body.role-member.json` (`"role": "checkpoint"`) | `` | `oneOf` |
| `seal-key-delegation.seal-ml-dsa-signature.json` (`sig1.` text) | `/seal` | `minLength` |
| `seal-key-delegation.seal-trailing-bits.json` (last character `B`, right length) | `/seal` | `pattern` |
| `seal-operator-enrolment-body.operator-key-seal-key.json` (`rpk1.` text) | `/operator_key` | `minLength` |
| `seal-operator-enrolment-body.with-position.json` | `` | `additionalProperties` |
| `seal-operator-enrolment-body.log-id-free-text.json` (66 ASCII letters) | `/log_id` | `pattern` |
| `seal-operator-enrolment-body.log-id-missing.json` | `` | `required` |
| `seal-operator-enrolment-body.algorithm-member.json` | `` | `additionalProperties` |

The `oneOf` pins sit at the root because each branch is closed; the harness reports `best_match`, and if it descends into a branch the worker pins that path and keyword instead and records it in the PR (same rule for every card).

Rust tests (owners, not this card): w2a's held seal tests (`seal_delegation_scope_set_is_exactly_the_two_checkpoint_kinds`, `seal_delegation_with_any_other_scope_is_refused`, `seal_delegation_not_signed_by_the_pinned_cold_root_is_refused`, `operator_enrolment_not_signed_by_the_pinned_cold_root_is_refused`, `seal_by_a_key_revoked_before_the_subjects_position_is_refused`, `seal_by_a_key_delegated_after_the_subjects_position_is_refused`, `cold_root_signature_over_a_statement_other_than_delegation_enrolment_or_succession_is_refused`) lose `#[ignore = "pq-cutover-freeze: seal delegation id"]` when w2a's seal half lands on this card. w3s's `cold_root_sealer_seals_a_seal_key_delegation_read_from_a_local_file` and `cold_root_sealer_seals_an_operator_enrolment_read_from_a_local_file` likewise. `suite_succession_not_signed_by_the_pinned_cold_root_is_refused` stays held until T2-0.

**Independent digest controls.** For each exact class and scope array above, use the body `schema="chio.seal.key-delegation.v1"`, `action="delegate"`, `key_class`, `scopes`, `seal_key` encoded from 64 zero bytes, `issued_at=1` and only for checkpoint seals `effective_position=1`. Expected `delegation_body_digest` for checkpoint is `0x5ea879b60973ccc4b14db7f0401d6fc630e349eda016fdecee9efe1e07d7625c` and for release is `0xe0dc78b79de3c4fdb32cc2c17e8fa11ebe789cb602be92b39a45ac4a7015c117`. These synthetic bytes test hashing only.

Additional w2a tests with real test keys:

- `enrolled_bootstrap_authorizes_genesis_without_an_enrolment_leaf`: verify the pinned root's out-of-log enrolment, then the matching bootstrap slot, then Genesis at size 1. Check the first checkpoint id binding and distinct KeyLogOperator. A positive witness path must succeed.
- `genesis_rejects_invalid_enrolment_before_append`: remove the enrolment, swap role, log id, bootstrap key or root, substitute the checkpoint key, reuse the bootstrap key as leaf, duplicate identities, self-enrol or supply a revoked pair in either order. Re-sign changed inputs with the corresponding test key so each assertion isolates the intended check. Reject on initial append and replay with no state advancement.
- `delegation_statement_with_an_unknown_action_is_refused`, `seal_key_revocation_signed_by_the_revoked_key_is_refused`, and `seal_revocation_names_exact_delegation_body`: cover both classes, a digest of the envelope, another issuance for the same key, a second seal on the same body, a missing digest and a valid cold-root revocation. On checkpoint heads test immediately before and exactly at revocation.

## 9. Acceptance evidence

`freeze-README.md` section 5, each exiting 0, plus:
- `python3 scripts/check-schema-examples.py` matches section 8.
- `git grep -n 'role' HEAD -- spec/schemas/chio-wire/v1/seal/*.schema.json` prints nothing except the description text naming the binding.

## 10. Remaining cross-card dependency

- **S-S4. Position for receipt-log heads.** `effective_position` is a key-log position. A delegation's position applies directly to key-log heads; for receipt-log heads (`chio.checkpoint_statement.v1`) w2c must map a head to a key-log position (through its time anchor) before it can apply the rule. w2c does not say how.
