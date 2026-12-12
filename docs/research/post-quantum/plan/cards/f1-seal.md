# F1-seal: cold-root seal statements and the seal-key scope sets (body freeze, tranche 1)

Freeze tranche 1, seal schemas. Size S (4 new schema files, 2 new example directories, about 20 example files; no Rust by hand). Rules, commands and the shared step are in `freeze-README.md`.

Status: freeze tranche 1, final per author; not yet reviewed by the steward.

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
| `spec/schemas/signed-artifact-examples/chio.seal.key-delegation.v1/freeze-1.json` (checkpoint seal), `freeze-2.json` (release seal), `freeze-3.json` (revocation); `chio.seal.operator-enrolment.v1/freeze-1.json` (enrol), `freeze-2.json` (revoke) | Add: the unsigned bodies the seals cover |
| `scripts/schema-encoding-sites.json` | Add the `sealPublicKey`, `publicKey` and `sealSignature` sites |
| `spec/schemas/COVERAGE.md` | Per S2: a `seal (4)` table |

Generated outputs: `MANIFEST.sha256` and README block (generator); `chio_wire_v1.rs`; TS index; Go `types.go`; a new Python package `chio_sdk/_generated/seal/`.

## 5. Schema changes

Shared defs in each file:

```json
"sealPublicKey": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/sealPublicKey"},
"sealSignature": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/sealSignature"},
"publicKey": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/publicKey"},
"keyLogIdentifier": {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[A-Za-z0-9._:/-]+$"},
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
     "key_class": {"const": "release_seal"},
     "seal_key": {"$ref": "#/$defs/sealPublicKey"},
     "scopes": {"const": ["chio.release-manifest.v1"]},
     "issued_at": {"$ref": "#/$defs/u53"}}}
 ]}
```

Scope sets are `const` arrays in ascending byte order, which is the canonical order. So the schema itself refuses: an empty set; a set with one of the two checkpoint scopes; a set with a third scope; a checkpoint-seal delegation naming the release manifest; and duplicates. The Rust check stays the authority (w2a `seal_delegation_scope_set_is_exactly_the_two_checkpoint_kinds`, `seal_delegation_with_any_other_scope_is_refused` [R]; w3s `seal_key_class_scope_sets_are_exact` [R]). There is no cold-root key class: the cold root is pinned, never delegated (w3s: `ColdRoot -> []`).

`seal_key` carries the key itself, not its `KeyId`: the verifier needs the 64 bytes, and the id is derived (`"rpk1"` || 0x00 kind) so it is not carried twice. A revocation names the same key, class and scope set as the delegation it ends; it is the cold root's way to revoke a seal key (MASTER-PLAN 5.1 item 2: "revoked by the cold root like any seal key") without a fourth cold-root statement kind.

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
 "description": "Sealed by the pinned cold root. Enrols (or revokes) the key that signs the bootstrap slot of genesis events in one key log: KeyLogPolicy.bootstrap_key, binding key_log_bootstrap (w8k K1 ruling). It is not the KeyLogOperator checkpoint key.",
 "type": "object", "additionalProperties": false,
 "required": ["schema", "action", "log_id", "operator_key", "effective_position", "issued_at"],
 "properties": {
   "schema": {"const": "chio.seal.operator-enrolment.v1"},
   "action": {"enum": ["enrol", "revoke"]},
   "log_id": {"$ref": "#/$defs/keyLogIdentifier"},
   "operator_key": {"$ref": "#/$defs/publicKey"},
   "effective_position": {"$ref": "#/$defs/position", "description": "enrol: genesis events at or after this position may use this key in the bootstrap slot. revoke: genesis events at or after this position may not."},
   "issued_at": {"$ref": "#/$defs/u53"}}}
```

### 5.4 Registry rows (hand-maintained block of `spec/schemas/registry.json`)

| `schema` | `artifactKind` | `schemaFile` | `payloadSchemaFile` |
|---|---|---|---|
| `chio.seal.key-delegation.v1` | `seal_key_delegation` | `spec/schemas/chio-wire/v1/seal/seal-key-delegation.schema.json` | `spec/schemas/chio-wire/v1/seal/seal-key-delegation-body.schema.json` |
| `chio.seal.operator-enrolment.v1` | `seal_operator_enrolment` | `spec/schemas/chio-wire/v1/seal/seal-operator-enrolment.schema.json` | `spec/schemas/chio-wire/v1/seal/seal-operator-enrolment-body.schema.json` |

`introducedBy`: `pq-body-freeze/f1-seal`. Neither id gets a role row.

## 6. Dependencies and overlaps

- Before: w1a, w1b (`SealPublicKey`, `SealSignature`, `verify_sealed`), a3, shared step.
- Rust registration: the two ids must be added to the Rust registry as seal schemas (an `(id, None)` row like w1b's `pq_cutover.rs` group, plus the set of ids the cold root may seal). That is code, owned by the seal half of w2a and by w3s (`ColdRootStatement` gains the variants); see S-S1. When the generated wrapper-id list gains the ids, the examples of section 4 make `gen-signed-artifact-schemas.py --check` pass.
- After this card: w2a un-ignores its B1 and B2 tests; w3s adds two `ColdRootStatement` variants; T2-0 freezes `SealedKeyLogHead`, `sealed_heads` and the succession statement.
- f1-key-log and f1-kernel-artifacts name the two checkpoint ids that the scope set lists; neither renames them.

## 7. Must not change

The scope sets (MASTER-PLAN 5.1 item 2 and 5.6); the cold root's three statement kinds (delegation, enrolment, succession; MASTER-PLAN 5.1 item 1), of which this card freezes two.

## 8. Tests (examples)

Placeholders: `"rpk1." + "A" * 86`, `"rsig1." + "A" * 39723`, `"pk1." + "A" * 3456`.

Valid (`seal/examples/valid/`): `seal-key-delegation-body.checkpoint-seal.json`, `seal-key-delegation-body.release-seal.json`, `seal-key-delegation-body.checkpoint-seal-revoke.json`, `seal-key-delegation.json`, `seal-operator-enrolment-body.enrol.json`, `seal-operator-enrolment-body.revoke.json`, `seal-operator-enrolment.json`.

Invalid, pinned `{path, keyword}`:

| File | Path | Keyword |
|---|---|---|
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
| `seal-operator-enrolment-body.position-zero.json` | `/effective_position` | `minimum` |
| `seal-operator-enrolment-body.algorithm-member.json` | `` | `additionalProperties` |

The `oneOf` pins sit at the root because each branch is closed; the harness reports `best_match`, and if it descends into a branch the worker pins that path and keyword instead and records it in the PR (same rule for every card).

Rust tests (owners, not this card): w2a's held seal tests (`seal_delegation_scope_set_is_exactly_the_two_checkpoint_kinds`, `seal_delegation_with_any_other_scope_is_refused`, `seal_delegation_not_signed_by_the_pinned_cold_root_is_refused`, `operator_enrolment_not_signed_by_the_pinned_cold_root_is_refused`, `seal_by_a_key_revoked_before_the_subjects_position_is_refused`, `seal_by_a_key_delegated_after_the_subjects_position_is_refused`, `cold_root_signature_over_a_statement_other_than_delegation_enrolment_or_succession_is_refused`) lose `#[ignore = "pq-cutover-freeze: seal delegation id"]` when w2a's seal half lands on this card. w3s's `cold_root_sealer_seals_a_seal_key_delegation_read_from_a_local_file` and `cold_root_sealer_seals_an_operator_enrolment_read_from_a_local_file` likewise. `suite_succession_not_signed_by_the_pinned_cold_root_is_refused` stays held until T2-0.

## 9. Acceptance evidence

`freeze-README.md` section 5, each exiting 0, plus:
- `python3 scripts/check-schema-examples.py` matches section 8.
- `git grep -n 'role' HEAD -- spec/schemas/chio-wire/v1/seal/*.schema.json` prints nothing except the description text naming the binding.

## 10. Unverified

- That the registry gate accepts a row whose id is not yet in the Rust wrapper list (the seal ids reach Rust only with S-S1). If it does not, this card's rows wait for that code change in the same PR.

## For the steward

- **S-S1. Who registers the seal ids in Rust?** The freeze writes schemas only. w2a's seal half (B1, B2) and w3s (`ColdRootStatement`) consume the ids; neither card says it adds them to the registry. Recommendation: w2a, in the commit that un-ignores the B1 and B2 tests.
- **S-S2. Seal-key revocation is a delegation statement with `action: revoke`.** MASTER-PLAN 5.1 says the cold root revokes seal keys and also that it signs only delegations, enrolments and succession. This card puts revocation inside the delegation id so the three-kind rule holds. Same for enrolment revocation. Confirm, or name a fourth statement kind (which would change the cold-root rule).
- **S-S3. How a delegation gets its position.** w2a's test says a delegation "lands at a position". This card carries `effective_position` inside the sealed statement (authenticated by the seal, no new log leaf). The alternative is to append each statement to the key log as a fifth leaf kind (`chio.key-log.leaf.seal-delegation.v1`), so the log proves where it landed. The lead ruled four leaf kinds (w2d B2); a fifth needs a ruling. Default in this card: carried position.
- **S-S4. Position for receipt-log heads.** `effective_position` is a key-log position. A delegation's position applies directly to key-log heads; for receipt-log heads (`chio.checkpoint_statement.v1`) w2c must map a head to a key-log position (through its time anchor) before it can apply the rule. w2c does not say how.
- **S-S5. Suite succession.** w3s steward ruling 3 says `chio.suite-succession.v1` is registered at the freeze with the other two. The brief for tranche 1 names only two; this card leaves succession to T2-0 because no rule fixes its body yet (MASTER-PLAN section 3 says only "a new label and a new type").
