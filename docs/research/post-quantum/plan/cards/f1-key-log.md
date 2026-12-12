# F1-key-log: key-log bodies and envelopes (body freeze, tranche 1)

Freeze tranche 1, family `security/` key log. Size M (16 schema files edited, 1 added, 1 deleted; about 40 example files; no Rust by hand). Rules, commands and the shared step are in `freeze-README.md`; this card applies them and does not restate them.

Status: tranche 1 audit corrections for ARC #2054. Lead re-review required before implementation.

Sources: w2a "Ruling on the prerequisite stop" and "Federation leaves on the key log" [R]; w2a sections 3.1, 3.2 and 9 [R]; role-table-ruled [R]; cutover-wave-items "Hedged signing breaks identity hashes" [R]. Facts about main are [V] at `2949907fc5` unless marked.

## 1. Goal

`spec/schemas/chio-wire/v1/security/` describes the key log exactly as w2a's ruling fixes it: no `algorithm`, a `suspend` operation, the key-authorization statement as its own body, `KeyId` text without `0x`, `pk1.` and `sig1.` text, and the time anchor with one kind. No id, hash, chain link or leaf in the family takes signature bytes as input. `sealed_heads` stays out until tranche 2 (T2-0).

## 2. Branch

`pq/f1-key-log`, from `project/pq-cutover` after w1a, w1b and the shared step of `freeze-README.md` section 4. Merges into `project/pq-cutover`.

## 3. Files

All paths are under `spec/schemas/chio-wire/v1/security/` unless they start with `spec/` or `scripts/`. "Gen" means the body is generator-owned (`spec/schemas/signed-artifact-schemas.json`), so only its examples and overrides change.

| File | Change |
|---|---|
| `key-log-event-body-v1.schema.json` | Edit (3.1) |
| `key-log-event-envelope-v1.schema.json` | Edit (3.2) |
| `key-log-key-authorization-body-v1.schema.json` | **Add** (3.3) |
| `key-log-checkpoint-body-v1.schema.json` | Edit (3.4); becomes the only checkpoint body |
| `key-log-checkpoint-body.schema.json` | **Delete** (the generated twin; 3.4) |
| `key-log-checkpoint-envelope-v1.schema.json` | Edit (3.4) |
| `key-log-witness-signature-v1.schema.json` | Edit: `signature` to the encodings `signature` def |
| `witness-statement.schema.json` | Gen: override `/checkpoint_hash` to the key-log hash def; examples (3.5) |
| `key-log-activation-commit-body-v1.schema.json` | Edit (3.5) |
| `key-log-activation-commit-envelope-v1.schema.json` | Edit (3.5) |
| `key-log-artifact-time-anchor-body-v1.schema.json` | Edit (3.6) |
| `key-log-artifact-time-anchor-envelope-v1.schema.json` | Edit (3.6) |
| `key-log-audit-readiness-body-v1.schema.json`, `key-log-audit-readiness-proof-v1.schema.json` | Edit: `signature` def only (3.7) |
| `key-log-witness-readiness-body-v1.schema.json`, `key-log-witness-readiness-proof-v1.schema.json` | Edit: `signature` def only (3.7) |
| `key-log-enterprise-receipt-body-v1.schema.json`, `key-log-enterprise-receipt-envelope-v1.schema.json` | Edit (3.8) |
| `key-log-sync-response-v1.schema.json` | No own change (3.9); its refs pick up the edits |
| `keyring-artifact-signature-v1.schema.json` | Edit (3.10); `keyring-artifact-signature-body.schema.json` is Gen: override and examples |
| `required-schema-inventory.json` | Add the key-authorization row; delete the `key-log-checkpoint-body.schema.json` row (lines 249-250 [V]) |
| `exported-signed-artifact-schema-map.json` | Add `chio.key-log.key-authorization.v1` (body file of 3.3, no envelope: the statement travels as a slot signature) |
| `examples/schemas.json`, `examples/valid/*.json`, `examples/invalid/*.json`, `examples/invalid-expectations.json` | **Add** (section 7) |
| `spec/schemas/signed-artifact-schemas.json` | Delete the `chio.key-log.checkpoint.v1` entry (3.4). Add overrides for `chio.key-log.witness-statement.v1` and `chio.keyring.artifact-signature.v1` |
| `spec/schemas/registry.json` | Hand-maintained rows: `chio.key-log.checkpoint.v1` gets `payloadSchemaFile` `security/key-log-checkpoint-body-v1.schema.json`; add `chio.key-log.key-authorization.v1` with `schemaFile` the body of 3.3. Generated rows change only through the generator |
| `spec/schemas/signed-artifact-examples/chio.key-log.*/captured-*.json`, `.../chio.keyring.artifact-signature.v1/captured-1.json` | **Delete** all 13 (they hold `algorithm`, `0x` key ids and old signatures [V list in `freeze-README.md` evidence]); add `freeze-<n>.json` per id (section 7) |
| `spec/schemas/signed-artifact-examples/chio.key-log.key-authorization.v1/freeze-1.json` | **Add** |
| `scripts/schema-encoding-sites.json` | Remap every `security/key-log-*` and `keyring-*` site to `keyId`, `publicKey` or `signature` (shared step) |
| `spec/schemas/COVERAGE.md` | Per steward ruling S2 |

Generated outputs that change (commands in `freeze-README.md` section 5): `spec/schemas/MANIFEST.sha256`, generated rows of `spec/schemas/registry.json`, the generated block of `spec/schemas/chio-wire/v1/README.md`, `crates/core/chio-core-types/src/_generated/chio_wire_v1.rs`, `sdks/typescript/packages/conformance/src/_generated/index.ts`, `sdks/go/chio-go-http/types.go`, and under `sdks/python/chio-sdk-python/src/chio_sdk/_generated/security/` the `key_log_*` and `keyring_*` modules (a new `key_log_key_authorization_body_v1_schema.py`; `key_log_checkpoint_body_schema.py` deleted) [V module names on main].

### Shared definitions (every file in this card)

Each edited file replaces its local `signature`, `publicKey` and `algorithm` defs with refs to the encodings table and keeps its `hash` and identifier defs:

```json
"keyId":     {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/keyId"},
"publicKey": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/publicKey"},
"signature": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/signature"},
"hash":      {"type": "string", "pattern": "^0x[0-9a-f]{64}$"}
```

Key ids lose `0x`; every other hash in the family keeps `0x` (it is the family's text form on main, and no rule asks to change it). `algorithm` is deleted from every `$defs`.

### Domain strings in this family after the freeze

| Value | Definition | Was on main |
|---|---|---|
| `event_body_hash` | SHA-256(`"chio.key-log.event-body-digest.v1"` \|\| 0x00 \|\| canonical unsigned event body) [R ruling] | new |
| `previous_event_hash` | the most recent earlier key event's `event_body_hash` in this log | `chio.key-log.event-envelope.v1` over the signed envelope (`event.rs:18, 502` [V]): identity over signatures |
| key-event leaf hash | SHA-256(0x00 \|\| `"chio.key-log.leaf.key-event.v1"` \|\| 0x00 \|\| canonical unsigned event body) [R] | `merkle_leaf_hash` over the canonical envelope (`event.rs:509` [V]) |
| `checkpoint_hash` | SHA-256(`"chio.key-log.checkpoint-body.v1"` \|\| 0x00 \|\| canonical checkpoint body) | `chio.key-log.checkpoint-envelope.v1` over body, operator key id and operator signature (`checkpoint.rs:13, 207` [V]) |
| `activation_commit_hash` | SHA-256(`"chio.key-log.activation-commit-body.v1"` \|\| 0x00 \|\| canonical activation commit body) | `chio.key-log.activation-envelope.v1` over the signed activation envelope (`enterprise_receipt.rs:14, 411-413` [V]) |
| `transaction_id` | `"key-tx:"` + hex SHA-256(`"chio.key-log.enterprise-transaction-id.v2"` \|\| 0x00 \|\| canonical unsigned event body) | v1 over the canonical event envelope (`enterprise_receipt.rs:12, 383-386` [V]) |
| `receipt_id` | unchanged: `chio.key-log.enterprise-receipt-id.v1` over `{transaction_id, stage, checkpoint_hash}` (`:388-409` [V]); its inputs are now body-derived | |
| `log_id` | `"0x"` + hex SHA-256(`"chio.key-log.log-id.v1"` \|\| 0x00 \|\| canonical genesis event body without `log_id`). The genesis body names the log's `AuthorityRole` (3.1), so the log's identity binds its role [R steward addition, lead pre-ruling] | a free identifier chosen by the operator (`keyLogIdentifier`) |
| key id | w1a `KeyId` | `chio.key-log.key-id.v1` with an algorithm input (`event.rs:17` [V]): deleted |
| witness set | deleted; the body lists `witness_ids` (3.5) | `chio.key-log.witness-set.v1` over the witness signature array (`checkpoint.rs:16, 221` [V]) |
| artifact hash | unchanged: `chio.keyring.artifact-hash.v1` over the 152-byte wrapper (`router.rs:17-21` [V]); no signature input | |

Because `checkpoint_hash` is now the body digest, `checkpoint_body_hash` (the same value under the same domain on main) is deleted from the activation commit.

## 3. Schema changes

### 3.1 Event body (`key-log-event-body-v1.schema.json`)

Before (required list and changed members, [V]):

```json
"required": ["schema","log_id","sequence","event_id","authority_id","key_id","algorithm","public_key","operation","effective_at","issued_at"],
"key_id": {"$ref": "#/$defs/hash"},
"algorithm": {"$ref": "#/$defs/algorithm"},
"public_key": {"$ref": "#/$defs/publicKey"},
"previous_event_hash": {"$ref": "#/$defs/hash"},
```

After:

```json
"required": ["schema","sequence","event_id","authority_id","key_id","public_key","operation","effective_at","issued_at"],
"log_id": {"$ref": "#/$defs/logId"},
"key_id": {"$ref": "#/$defs/keyId", "description": "KeyId of public_key (w1a)."},
"public_key": {"$ref": "#/$defs/publicKey"},
"previous_event_hash": {"$ref": "#/$defs/hash", "description": "event_body_hash of the latest earlier key event in this log. Absent exactly at Genesis."},
"allOf": [
  {"if": {"properties": {"sequence": {"const": 0}}},
   "then": {"properties": {"operation": {"properties": {"type": {"const": "genesis"}}}},
            "not": {"anyOf": [{"required": ["log_id"]}, {"required": ["previous_event_hash"]}]}},
   "else": {"required": ["log_id", "previous_event_hash"],
            "properties": {"operation": {"properties": {"type": {"not": {"const": "genesis"}}}}}}}
]
```

**Mixed-log replay.** Genesis is the only event at sequence 0. Require each leaf's zero-based sequence to equal the preceding tree size, with checked arithmetic and no gaps. All four leaf kinds occupy this sequence. The only unit for activation, revocation and other position comparisons is tree size first including the leaf (`sequence + 1`). For a key event at sequence n > 0, replay the authenticated prefix or resume from a verified checkpoint with its retained key-event tip. Recover the last key event at an index less than n and verify its leaf domain `chio.key-log.leaf.key-event.v1`. Require `previous_event_hash` equal to its `event_body_hash`. Reject missing history, unknown domains, skipped key events, leaf hashes and quorum substitutions. A single inclusion proof for an older key event cannot establish that it is the latest. Verify intervening leaves in order. Advance the key-event tip only after successful key-event validation, also on sync and restart.

**`log_id` binds the role** (steward addition and lead pre-ruling, from a w2a worker finding [R]). In every body of this family that carries `log_id` (event, key authorization, checkpoint, activation commit, enterprise receipt), `$defs/keyLogIdentifier` is replaced for that member by:

```json
"logId": {"type": "string", "minLength": 66, "maxLength": 66, "pattern": "^0x[0-9a-f]{64}$",
  "description": "SHA-256(\"chio.key-log.log-id.v1\" || 0x00 || canonical genesis event body without log_id). The genesis body names the log's AuthorityRole, so a log of another role has another log_id even with the same keys."}
```

**Genesis order (lead K7, superseding ruling, 2026-12-11 23:18 ET).** The on-wire Genesis body omits `log_id` and `previous_event_hash`. Reject either member even if null or correct. Rust enforces the conditional above, including absence versus null, before canonicalization.

1. Prepare the unsigned Genesis body G with the intended role and initial leaf public key. Validate the role against policy and recompute the leaf `key_id`. Compute the derived `log_id` and `event_body_hash` independently over G under the two domains above. No signature, enrolment or envelope enters G.
2. Obtain a cold-root seal over the **out-of-log** enrolment in f1-seal section 5.3. Before signing or accepting the bootstrap slot, verify that seal against the independently pinned cold root. Require the derived log id and the policy's `bootstrap_key` (binding `key_log_bootstrap`). Reject missing, conflicting or revoked trust, duplicate identities, and any substitution among bootstrap, leaf and checkpoint operator keys.
3. The enrolled bootstrap key signs the section 3.3 statement with the derived `log_id`, `event_body_hash`, its own `authorizer_key_id` and slot `bootstrap`. Independently recompute both digests and verify that exact statement before appending or replaying G at sequence 0, tree size 1. The distinct `KeyLogOperator` signs the checkpoint carrying the derived id. Require the usual witness and activation checks before use. Enrolment occupies no leaf, slot or log position of its own.

Every later event and every checkpoint carries the same `log_id`; the checkpoint body is what commits the federation leaves of f1-quorum, so those leaves are bound to the log's role through it. A verifier for role X checks the genesis role first and refuses a role Y log before any other check; it refuses inclusion proofs, consistency proofs and sync pages whose checkpoints carry another `log_id`. Other `keyLogIdentifier` members (`event_id`, `authority_id`, recovery and witness ids) are unchanged.

The genesis operation variant gains the role:

```json
{"type": "object", "additionalProperties": false, "required": ["type", "role"],
 "properties": {"type": {"const": "genesis"},
   "role": {"enum": ["<every AuthorityRole in its serde form>"],
     "description": "AuthorityRole of the log, snake_case serde form (w1b 3.1), closed: the worker copies the enum from AuthorityRole on the freeze base and lists it in the PR."}}}
```

The recovery checkpoint has 36 roles. B3 adds ChannelFunding, ChannelReservation and ChannelReleasePublisher for the 39-role checkpoint. B2 adds EconomicAnchor for 40. Gate the copy on the split of `Recovery` into `KeyLogRecovery`, `SemanticRootRecovery` and `FlowRecovery`, plus the separate `AuthorityRecovery`. In w2a, `key_log_genesis_role_enum_equals_authority_role` asserts cardinality 39 after B3 and 40 after B2, uniqueness, exact serde-name set equality with `AuthorityRole`, and rejection of the removed `recovery` role. The wire slot named `recovery` is unchanged.

`operation.oneOf`: every `previous_key_id` becomes `{"$ref": "#/$defs/keyId"}`; add the seventh variant:

```json
{"type": "object", "additionalProperties": false,
 "required": ["type", "recovery_policy_id", "recovery_policy_binding"],
 "properties": {"type": {"const": "suspend"},
   "recovery_policy_id": {"$ref": "#/$defs/keyLogIdentifier"},
   "recovery_policy_binding": {"$ref": "#/$defs/hash"}}}
```

The suspend body is bound to one log position by the event's own `log_id`, `sequence` and `previous_event_hash` (w2a steward requirement 4 [R]); nothing else is added. The `if`/`then` on `previous_event_hash` is dropped by typify, so Rust carries it (w2a: `replay` refuses a non-genesis event without it).

### 3.2 Event envelope (`key-log-event-envelope-v1.schema.json`)

Before [V]: `authorizations` has `bootstrap`, `old_key`, `new_key` (each `{key_id: hash, signature}`) and `recovery` (`[{authorizer_id, signature}]`, at most 64). Every slot signs the event body under `chio.key-log.event.v1`; retire and revoke put the active key in `old_key` (`event.rs:387-392` [V]).

After:

```json
"authorizations": {"type": "object", "additionalProperties": false, "minProperties": 1,
  "properties": {
    "bootstrap":  {"$ref": "#/$defs/slotAuthorization"},
    "old_key":    {"$ref": "#/$defs/slotAuthorization"},
    "new_key":    {"$ref": "#/$defs/slotAuthorization"},
    "active_key": {"$ref": "#/$defs/slotAuthorization"},
    "recovery":   {"type": "array", "minItems": 1, "maxItems": 64, "items": {"$ref": "#/$defs/recoveryAuthorization"}}}},
"$defs": {
  "slotAuthorization": {"type": "object", "additionalProperties": false, "required": ["key_id", "signature"],
    "description": "signature is ML-DSA-87 over wrapper v2 of chio.key-log.key-authorization.v1 and the body {schema, log_id, event_body_hash, authorizer_key_id: key_id, slot: <this member's name>}. The body is rebuilt by the verifier, not carried.",
    "properties": {"key_id": {"$ref": "#/$defs/keyId"}, "signature": {"$ref": "#/$defs/signature"}}},
  "recoveryAuthorization": {"type": "object", "additionalProperties": false, "required": ["authorizer_id", "signature"],
    "description": "signature is ML-DSA-87 over wrapper v2 of chio.key-log.event.v1 and the unsigned event body, by a KeyLogRecovery key the recovery policy names. Ascending by authorizer_id, no repeat.",
    "properties": {"authorizer_id": {"$ref": "#/$defs/keyLogIdentifier"}, "signature": {"$ref": "#/$defs/signature"}}}
}
```

Slots per operation (Rust enforces; typify cannot): genesis = `bootstrap`; rotate = `old_key` + `new_key`; retire, revoke = `active_key` (moved out of `old_key`, matching the ruled slot name); abort_rotation = `active_key` + `new_key` (the active and the pending key), or `recovery` when it names a recovery policy (MASTER-PLAN 5.1, revocation item 5 [R]; w2a tests `abort_rotation_signed_by_the_active_key_alone_is_refused` and `..._by_the_pending_key_alone_is_refused` [R]); recover = `recovery` + `new_key`; suspend = `recovery`. Any other combination is `InvalidAuthorizationSet`.

Rebuild the slot statement from the schema constant, verified log id (derived at Genesis), event body digest, and the envelope's slot and key id checked against policy. Reject a carried copy.

### 3.3 Key-authorization body (new, `key-log-key-authorization-body-v1.schema.json`)

Body with the K7 log id constraint:

```json
{"$schema": "https://json-schema.org/draft/2020-12/schema",
 "$id": "https://chio.world/schemas/chio-wire/v1/security/key-log-key-authorization-body-v1.schema.json",
 "title": "Chio key-log key authorization body v1",
 "type": "object", "additionalProperties": false,
 "required": ["schema", "log_id", "event_body_hash", "authorizer_key_id", "slot"],
 "properties": {
   "schema": {"const": "chio.key-log.key-authorization.v1"},
   "log_id": {"$ref": "#/$defs/logId"},
   "event_body_hash": {"$ref": "#/$defs/hash", "description": "SHA-256(\"chio.key-log.event-body-digest.v1\" || 0x00 || canonical unsigned event body)."},
   "authorizer_key_id": {"$ref": "#/$defs/keyId", "description": "Must equal the expected slot key, the enrolled bootstrap key at Genesis. Verify under that key (ensure_own_custody_statement)."},
   "slot": {"enum": ["bootstrap", "old_key", "new_key", "active_key"]}},
 "$defs": {"logId": {"type": "string", "minLength": 66, "maxLength": 66, "pattern": "^0x[0-9a-f]{64}$"},
           "hash": {"type": "string", "pattern": "^0x[0-9a-f]{64}$"},
           "keyId": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/keyId"}}}
```

Role: any-role, own custody (role-table-ruled [R]). Registry row: `{"schema": "chio.key-log.key-authorization.v1", "artifactKind": "key_log_key_authorization", "introducedBy": "pq-body-freeze/f1-key-log", "schemaFile": "spec/schemas/chio-wire/v1/security/key-log-key-authorization-body-v1.schema.json"}`.

### 3.4 Checkpoint (one body, `key-log-checkpoint-body-v1.schema.json`)

Main has two bodies for one id: the hand-written `key-log-checkpoint-body-v1.schema.json`, which the envelope refs, and the generated `key-log-checkpoint-body.schema.json`, which registry.json names as `payloadSchemaFile` and which makes `previous_checkpoint_hash` required [V]. They disagree and carry different `$id` hosts (`chio.world` and `chio-protocol.dev` [V inventory lines 246, 250]). The freeze keeps the hand-written file as the only body, deletes the generated twin and its generator entry, and points the hand-maintained registry row at the kept file.

Body changes: none to members (`schema`, `log_id`, `checkpoint_sequence`, `tree_size`, `root_hash`, `previous_checkpoint_hash`, `issued_at`). Add descriptions: `previous_checkpoint_hash` is the previous checkpoint's `checkpoint_hash` (body digest), absent if and only if `checkpoint_sequence` is 0 (only this hash is conditional). Require the derived `log_id` even on the first checkpoint.

Envelope, before [V]: `{body, operator_key_id: "^0x[0-9a-f]{64}$", operator_signature, witness_signatures (max 64)}`. After:

```json
"operator_key_id": {"$ref": "#/$defs/keyId"},
"operator_signature": {"$ref": "#/$defs/signature"},
"witness_signatures": {"type": "array", "maxItems": 64, "items": {"$ref": "key-log-witness-signature-v1.schema.json"},
  "description": "Ascending by witness_id, no repeat. Each signs chio.key-log.witness-statement.v1 over {schema, checkpoint_hash}."}
```

The witness statement body (Gen) keeps `{schema, checkpoint_hash}`; `checkpoint_hash` now means the body digest, so a witness cosigns a checkpoint body, not one operator signature. Override: `"/checkpoint_hash": {"type": "string", "pattern": "^0x[0-9a-f]{64}$"}`.

### 3.5 Activation commit

Before [V]: the body carries `checkpoint_hash`, `checkpoint_body_hash`, `event_leaf_hash`, `witness_set_hash` and `witness_signatures` (1 to 64). The activation commit's identity (`activation_commit_hash`) is a hash of the signed envelope, and its body holds witness signatures, so any body digest would cover signature bytes.

After, body:

```json
"required": ["schema","log_id","event_id","checkpoint_hash","checkpoint_sequence","tree_size","root_hash","event_leaf_hash","witness_ids","committed_at","signing_epoch"],
"event_leaf_hash": {"$ref": "#/$defs/hash", "description": "Key-event leaf hash of the event (domain chio.key-log.leaf.key-event.v1)."},
"witness_ids": {"type": "array", "minItems": 1, "maxItems": 64, "uniqueItems": true,
  "items": {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[A-Za-z0-9._:/-]+$"},
  "description": "Strictly ascending. Exactly the witnesses whose signatures the envelope carries."}
```

`checkpoint_body_hash`, `witness_set_hash` and `witness_signatures` are deleted from the body. Envelope, after:

```json
"required": ["body", "operator_key_id", "operator_signature", "witness_signatures"],
"operator_key_id": {"$ref": "#/$defs/keyId"},
"operator_signature": {"$ref": "#/$defs/signature"},
"witness_signatures": {"type": "array", "minItems": 1, "maxItems": 64, "items": {"$ref": "key-log-witness-signature-v1.schema.json"},
  "description": "Ascending by witness_id; the ids equal body.witness_ids exactly. Each signs the witness statement over body.checkpoint_hash."}
```

The verifier refuses unless the envelope's witness ids equal `body.witness_ids` and each signature verifies; the majority rule of `verify_witness_quorum` (`checkpoint.rs:240-252` [V]) is unchanged.

### 3.6 Artifact time anchor

Body: `anchor` becomes the one remaining kind, inlined; `externalAnchor`, the `anchor` `oneOf` and the `receipt_checkpoint` enum value are deleted [R ruling]:

```json
"anchor": {"type": "object", "additionalProperties": false,
  "required": ["type", "checkpoint_sequence", "checkpoint_hash"],
  "properties": {"type": {"const": "key_log_checkpoint"},
                 "checkpoint_sequence": {"$ref": "#/$defs/u64"},
                 "checkpoint_hash": {"$ref": "#/$defs/hash"}}}
```

`type` stays as a constant so a decoder of an old anchor fails on the value, not on a missing member. Envelope: `anchor_key_id` to `keyId`, `signature` to the encodings def.

### 3.7 Readiness bodies and proofs

`key-log-audit-readiness-*` and `key-log-witness-readiness-*`: `signature` defs to the encodings def; no member changes. The audit readiness body embeds witness readiness proofs (signatures) in `witness_proofs` [V]; that is signed content, not an identity, and no id on main hashes a readiness body [U: `chio-keyring/src` only searched for the domain constants listed above].

### 3.8 Enterprise receipt

Body: `event_envelope_hash` is renamed `event_body_hash` (same domain and value as 3.3); `operator_key_id` to `keyId`; `eventSigner`'s `key_id` to `keyId` and its role enum gains `active_key` (`["bootstrap","old_key","new_key","active_key"]`); `activation_commit_hash` is the body digest of 3.5. `witness_signatures` stays as signed content (no id covers it: `receipt_id` is over `{transaction_id, stage, checkpoint_hash}` [V]). Envelope: `operator_key_id` to `keyId`, `operator_signature` to the encodings def.

### 3.9 Sync response and `KeyRecord`

`key-log-sync-response-v1.schema.json`: no own change. `sealed_heads` is not added; it waits for the seal half (w2a ruling [R]) and is tranche 2, T2-0, after f1-seal. `KeyRecord` has no wire schema on main (it is the serde type at `crates/security/chio-keyring/src/state.rs:331` [V]); w2a section 5 asks for it "if `KeyRecord` is on the wire [U]". It is not, so nothing is added; w2a deletes its `algorithm` member in code.

Sync pages are bounded in bytes (1 MiB of whole events) by w2a's code, in addition to the existing count bounds [R steward addition]. No body change is needed for that.

### 3.10 Keyring artifact signature (fence)

`keyring-artifact-signature-v1.schema.json`: `key_id` to `keyId`, both signatures to the encodings def. The generated body includes `artifact_signature` [V]: the fence signature signs a body that holds the artifact signature. That is a signature over a signature, not an identity over one, and w2a keeps the two-signature record (w2a section 4, "the two signatures stay" [R]). Overrides for the Gen body: `"/key_id"` to the `keyId` ref, `"/artifact_signature"` to the `signature` ref, `"/artifact_hash"` to the `0x` hash.

## 4. Plan corrections that apply

w2a ruling (adopted as written); w2a "Federation leaves on the key log" (the key-event leaf domain; the three quorum domains are f1-quorum's); MASTER-PLAN 5.1 (positions; seals held); cutover-wave-items hedged-signing rule.

## 5. Dependencies and overlaps

- Before: w1a, w1b (registers `chio.key-log.key-authorization.v1`), a3 and the shared step.
- f1-quorum names the same four leaf domains; the strings must match byte for byte.
- f1-seal must land before T2-0 adds `sealed_heads`.
- After: w2a follows this card where its section 3.1 differs. Use the adopted K1 to K4 changes and the superseding K7 order below.

## 6. Must not change

`sequence`, `event_id`, `authority_id`, `effective_at`, `verify_until`, `reason`, `issued_at`; the rotate, abort_rotation, retire, revoke and recover member sets apart from key-id text; the 64-item bounds; the 4,096 bounds of the sync response; the witness majority rule; `receipt_id`'s preimage.

## 7. Tests (examples)

`examples/schemas.json` maps each stem below to its schema. Placeholder values (schema-only; real signed vectors are wave 8): key id `"1111...1"` (64 characters, a distinct digit per key), public key `"pk1." + "A" * 3456`, signature `"sig1." + "A" * 6170`, hashes `"0x" + 64 hex`.

Valid (`examples/valid/`): `key-log-event-body-v1.genesis.json`, `.rotate.json`, `.retire.json`, `.revoke.json`, `.abort-rotation.json`, `.recover.json`, `.suspend.json`; `key-log-event-envelope-v1.genesis.json`, `.rotate.json`, `.retire-active-key.json`, `.recover.json`, `.suspend.json`; `key-log-key-authorization-body-v1.new-key.json`; `key-log-checkpoint-body-v1.first.json`, `.next.json`; `key-log-checkpoint-envelope-v1.json`; `key-log-activation-commit-body-v1.json`; `key-log-activation-commit-envelope-v1.json`; `key-log-artifact-time-anchor-body-v1.json`; `key-log-artifact-time-anchor-envelope-v1.json`; `key-log-enterprise-receipt-body-v1.active.json`; `key-log-sync-response-v1.json`; `keyring-artifact-signature-v1.json`.

Invalid (`examples/invalid/`, each pinned in `invalid-expectations.json` as `{path, keyword}`):

| File | Path | Keyword |
|---|---|---|
| `key-log-event-body-v1.algorithm-member.json` | `` (root) | `additionalProperties` |
| `key-log-event-body-v1.key-id-0x.json` | `/key_id` | `pattern` |
| `key-log-event-body-v1.public-key-hex.json` (64 hex) | `/public_key` | `minLength` |
| `key-log-event-body-v1.public-key-padded.json` (`=` at the end, length 3460) | `/public_key` | `pattern` |
| `key-log-event-body-v1.suspend-without-binding.json` | `/operation` | `oneOf` |
| `key-log-event-body-v1.sequence-1-without-previous.json` | `` | `required` |
| `key-log-event-body-v1.genesis-with-previous.json` | `` | `not` |
| `key-log-event-envelope-v1.empty-authorizations.json` | `/authorizations` | `minProperties` |
| `key-log-event-envelope-v1.signature-short.json` (6174 characters) | `/authorizations/active_key/signature` | `minLength` |
| `key-log-event-envelope-v1.signature-trailing-bits.json` (last character `B`) | `/authorizations/new_key/signature` | `pattern` |
| `key-log-event-envelope-v1.inline-statement.json` (slot carries a `body`) | `/authorizations/old_key` | `additionalProperties` |
| `key-log-key-authorization-body-v1.recovery-slot.json` | `/slot` | `enum` |
| `key-log-key-authorization-body-v1.signature-member.json` | `` | `additionalProperties` |
| `key-log-checkpoint-envelope-v1.operator-key-id-0x.json` | `/operator_key_id` | `pattern` |
| `key-log-activation-commit-body-v1.witness-signatures-in-body.json` | `` | `additionalProperties` |
| `key-log-activation-commit-body-v1.checkpoint-body-hash.json` | `` | `additionalProperties` |
| `key-log-activation-commit-envelope-v1.no-witnesses.json` | `` | `required` |
| `key-log-artifact-time-anchor-body-v1.external.json` | `/anchor/type` | `const` |
| `key-log-artifact-time-anchor-body-v1.receipt-checkpoint.json` | `/anchor/type` | `const` |
| `key-log-enterprise-receipt-body-v1.event-envelope-hash.json` | `` | `additionalProperties` |
| `keyring-artifact-signature-v1.key-id-0x.json` | `/key_id` | `pattern` |
| `key-log-event-body-v1.genesis-without-role.json` | `/operation` | `oneOf` |
| `key-log-event-body-v1.genesis-unknown-role.json` (`"role": "root_seal"`) | `/operation` | `oneOf` |
| `key-log-event-body-v1.genesis-with-log-id.json` (even if correctly derived) | `` | `not` |
| `key-log-event-body-v1.successor-without-log-id.json` | `` | `required` |
| `key-log-event-body-v1.log-id-free-text.json` (successor) | `/log_id` | `pattern` |
| `key-log-key-authorization-body-v1.log-id-free-text.json` | `/log_id` | `pattern` |
| `key-log-key-authorization-body-v1.log-id-uppercase.json` | `/log_id` | `pattern` |
| `key-log-event-body-v1.genesis-removed-recovery-role.json` | `/operation` | `oneOf` |
| `key-log-checkpoint-body-v1.log-id-free-text.json` | `/log_id` | `pattern` |

Use 66 ASCII letters for each free-text log id to isolate the pattern failure.

Signed-artifact examples (`spec/schemas/signed-artifact-examples/`): `chio.key-log.event.v1/freeze-1.json` (genesis), `freeze-2.json` (rotate), `freeze-3.json` (suspend); `chio.key-log.key-authorization.v1/freeze-1.json`; `chio.key-log.checkpoint.v1/freeze-1.json`; `chio.key-log.witness-statement.v1/freeze-1.json`; `chio.key-log.activation-commit.v1/freeze-1.json`; `chio.key-log.artifact-time-anchor.v1/freeze-1.json`; `chio.key-log.enterprise-receipt.v1/freeze-1.json` (pending), `freeze-2.json` (active); `chio.key-log.audit-readiness.v1/freeze-1.json`; `chio.key-log.witness-readiness.v1/freeze-1.json`; `chio.keyring.artifact-signature.v1/freeze-1.json`. Each is the unsigned body the wrapper covers.

Rust tests are w2a's (its ruling names four for the statement and `suspend_from_another_log_or_sequence_is_refused`). This card adds tests that w2a must carry because they pin K1, K2 and the role binding: `two_signings_of_one_event_have_one_previous_event_hash`, `two_operator_signatures_of_one_checkpoint_have_one_checkpoint_hash`, `role_x_verifier_refuses_a_role_y_log_with_the_same_keys` (steward addition [R]), `inclusion_proof_from_a_log_of_another_role_is_refused` (lead pre-ruling [R]), `log_id_that_is_not_the_genesis_hash_is_refused` and `key_log_genesis_role_enum_equals_authority_role`. Genesis examples omit the log id. Put its derived value in the matching key authorization, enrolment and checkpoint.

**Deterministic hash vector** (synthetic bytes, no signature claims). G contains exactly `schema="chio.key-log.event.v1"`, `sequence=0`, `event_id="g"`, `authority_id="a"`, `operation={"type":"genesis","role":"receipt"}`, `effective_at=1`, `issued_at=1`, `public_key` encoded from 2,592 zero bytes, and the derived `key_id`. The bootstrap public key uses 2,592 bytes each equal to 0x01. Encode both per w1a. Pin these values in w2a:

| Field | Expected |
|---|---|
| Leaf key id | `76632ed91b0f550031702f4522757700b37840ad14f6428cf86777ed0962303c` |
| Derived log id | `0x9d0edbafb2fd45fe4977d3a494294fd0ef63a1d8f87cfa09eb8d459f76cf9f1b` |
| Event body hash | `0x2491bf3e12c4fcaa1ef6e3a7ba00587fbc6a2d16ef55f604f982a06bb480c38e` |
| Bootstrap authorizer key id | `2a1f1d1bf541c12ec98d55013fa3296f60ff6c098ba5c83f42489f9bd60be017` |
| SHA-256 of section 3.3 bootstrap statement wrapper v2 | `0x9d7b22183f4284de5f79783cdd26a8061f5d0907e974cf807ba4e2272f68f60e` |
| Derived log id with only role changed to `dispatch` | `0x98638c90ea857767e6cf8807bb40d2f34a42461b27f33706f6b046862e18bcaf` |

The last case must fail against the original enrolment even when a new slot signature is valid. Also reject a non-Genesis operation at sequence 0, a second Genesis, a slot signed over the leaf hash, and an omitted log id in the bootstrap statement. Exercise the trust failures in f1-seal section 8 before committing any state.

w2a adds `key_authorization_with_well_formed_foreign_log_id_is_refused` (re-sign a syntactically valid wrong id), `key_log_recovery_refuses_flow_semantic_root_and_authority_signers` (distinct resolver sets with a positive KeyLogRecovery control), and the mixed-prefix vectors of f1-quorum section 8. Verify the latter on append, replay, restart and segmented sync.

## 8. Acceptance evidence

The command list of `freeze-README.md` section 5, each exiting 0, plus:
- `git grep -nE '"algorithm"|ed25519|p256|hybrid|\^0x\[0-9a-f\]\{64\}\$"' HEAD -- spec/schemas/chio-wire/v1/security/key-log-*.schema.json spec/schemas/chio-wire/v1/security/keyring-*.schema.json` prints only `hash` and `logId` defs (no key id uses the `0x` form).
- `python3 scripts/check-schema-examples.py` prints `ok valid` for every file in section 7 and `ok invalid <file>: <path>: <keyword>` matching the table.
- `python3 scripts/check-security-wire-vectors.py` is expected to fail on the key-log vectors (blocker X4); the PR text says so.

## 9. Unverified

- Slot names for abort_rotation on main (`state.rs:677-724` was not read; the slot set follows MASTER-PLAN 5.1).
- No hash over a readiness body (3.7): searched `crates/security/chio-keyring/src` domain constants only.

## Resolved items (freeze-README and superseding K7)

- **K1 to K4.** Key-event links and leaf preimages, checkpoint identity and activation commit identity use bodies. Keep witness ids in the activation body and signatures in its envelope. Retire and revoke use `active_key`.
- **K5 and K6.** Delete the twin checkpoint schema and its generator entry. Use the shared key and signature encodings throughout.
- **K7 resolved.** Section 3.1 fixes the on-wire Genesis shape, out-of-log enrolment order, id preimage and text form.
