# F1-quorum: federation quorum certificate, roster chain, checkpoints and log leaves (body freeze, tranche 1)

Freeze tranche 1, family `quorum/` (new) and the key-log leaf domains. Size M (9 new schema files, 4 new example directories, about 30 example files). Rules, commands and the shared step are in `freeze-README.md`.

Status: lead approved the Q1 to Q6 design on 2026-12-11 at 23:27 ET for ARC #2054. Wire acceptance remains open.

Sources: w2d section 3.1 (design), section 9 (B3), steward read and "Lead rulings B1 and B2" [R]; w1b section 3.4 (the four wrapper ids and their roles) [R]; role-table-ruled [R]. Facts about main are [V] at `2949907fc5`: the FROST bodies in `spec/schemas/chio-wire/v1/frost/` and envelopes in `spec/schemas/chio-frost/v1/`, and the prefixes in `crates/trust/chio-federation/src/frost/`.

## 1. Goal

A new directory `spec/schemas/chio-wire/v1/quorum/` describes the quorum certificate that replaces FROST: the authorization body and its certificate of exactly `t` ML-DSA-87 member signatures, the roster and roster link, the roster acceptance, and the epoch and slot checkpoints with their anchor signatures. Every identity is over an unsigned body. The four key-log leaf domains are frozen. FROST schemas are not touched (rule 7): w2d deletes them with their code.

## 2. Branch

`pq/f1-quorum`, from `project/pq-cutover` after w1a, w1b and the shared step. Merges into `project/pq-cutover`.

## 3. Files

Under `spec/schemas/chio-wire/v1/quorum/` unless the path starts with `spec/` or `scripts/`. All new files are hand-written (none is generator-owned).

| File | Change | Tag or wrapper id | Role |
|---|---|---|---|
| `quorum-authorization-body.schema.json` | Add | tag `chio.quorum.authorization-body.v1` (unsigned body, signed under the wrapper id below) | |
| `quorum-authorization.schema.json` | Add | certificate; wrapper id `chio.quorum.authorization.v1` | `QuorumMember` |
| `quorum-roster.schema.json` | Add | tag `chio.quorum.roster.v1` (unsigned) | |
| `quorum-roster-acceptance-body.schema.json` | Add | wrapper id `chio.quorum.roster-acceptance.v1` | `QuorumMember` |
| `quorum-roster-link.schema.json` | Add | tag `chio.quorum.roster-link.v1` (unsigned container) | |
| `quorum-epoch-checkpoint-body.schema.json` | Add | wrapper id `chio.quorum.epoch-checkpoint.v1` | `EpochAnchor` |
| `quorum-epoch-checkpoint.schema.json` | Add | envelope | |
| `quorum-slot-checkpoint-body.schema.json` | Add | wrapper id `chio.quorum.authorization-slot-checkpoint.v1` | `SlotAnchor` |
| `quorum-slot-checkpoint.schema.json` | Add | envelope | |
| `README.md` | Add: one paragraph per file, the domain table of section 4, and "FROST schemas in `../frost/` and `../../../chio-frost/v1/` are deleted by w2d" | | |
| `examples/schemas.json`, `examples/valid/`, `examples/invalid/`, `examples/invalid-expectations.json` | Add (section 8) | | |
| `crates/core/chio-core-types/src/signed_artifact.rs`, `src/signed_artifact/schema_specs/pq_cutover.rs`, `tests/support/pending_body_freeze.rs` | Register both unsigned ids as known, populate the four existing wrapper rows and remove their pending markers | | |
| `spec/schemas/registry.json` | Generate the rows in section 5.8 | | |
| `spec/schemas/signed-artifact-examples/chio.quorum.authorization.v1/freeze-1.json`, `chio.quorum.roster-acceptance.v1/freeze-1.json`, `chio.quorum.epoch-checkpoint.v1/freeze-1.json`, `freeze-2.json`, `chio.quorum.authorization-slot-checkpoint.v1/freeze-1.json`, `freeze-2.json`, `freeze-3.json` | Add: the unsigned body each wrapper covers | | |
| `scripts/schema-encoding-sites.json` | Add the new `keyId`, `publicKey` (roster link `keys`) and `signature` sites | | |
| `spec/schemas/COVERAGE.md` | Per steward ruling S2: a `quorum (9)` table | | |

Not touched: `spec/schemas/chio-wire/v1/frost/` (5 files), `spec/schemas/chio-frost/v1/` (5 schemas and fixtures), their registry rows and `signed-artifact-examples/chio.frost.*` [V]. They are in `IDS_DELETED_PENDING_REMOVAL` (registry dump: "none, DELETE (WS3)") and w2d deletes them, with the generated `frost/` modules of every SDK, in the same PR as the code.

Generated outputs: `MANIFEST.sha256` and README block (generator), `chio_wire_v1.rs`, the TS conformance index, `sdks/go/chio-go-http/types.go`, and a new `sdks/python/chio-sdk-python/src/chio_sdk/_generated/quorum/` package. w2d's Rust types are hand-written in `chio-federation`, not generated; the generated wire module is a second description and must agree (the wave 3 generator work checks it).

## 4. Domain strings (all SHA-256, all ending in 0x00)

| Name | Preimage | Source |
|---|---|---|
| `authorizationId` | `"chio.quorum.authorization.id.v1"` \|\| 0x00 \|\| canonical(body without `authorizationId`) | w2d 394; FROST rule on main renamed |
| `rosterDigest` | `"chio.quorum.roster.digest.v1"` \|\| 0x00 \|\| canonical(roster without `rosterDigest`) | w2d 3.1 |
| `signerSetDigest` | `"chio.quorum.signer-set.v1"` \|\| 0x00 \|\| canonical(array of ascending member ids) | w2d 3.1 |
| `slotId` | `"chio.quorum.authorization.slot.id.v1"` \|\| 0x00 \|\| canonical({domain, scopeId, resourceId, resourceVersion, resourceFence}) | w2d 3.1; preimage as on main |
| `sessionId` | `"chio.quorum.authorization.session.id.v1"` \|\| 0x00 \|\| canonical({authorizationId, signingMessageDigest, rosterDigest}) | w2d 394; preimage as on main |
| `signingMessageDigest` | SHA-256 of the 152-byte wrapper v2 for `chio.quorum.authorization.v1` and the body | Q3, see section 10 |
| epoch checkpoint id | `"chio.quorum.epoch-checkpoint.id.v1"` \|\| 0x00 \|\| canonical(epoch checkpoint body) | w2d 394 |
| slot checkpoint id | `"chio.quorum.authorization-slot-checkpoint.id.v1"` \|\| 0x00 \|\| canonical(slot checkpoint body) | w2d 394 |
| session burn root | `"chio.quorum.session-burn-root.v1"` \|\| 0x00 \|\| canonical({scopeId, keyEpoch, burnedSessionIds}) with ascending unique ids (`frost/rotation.rs`, `session_burn_root`) | w2d 394 |
| leaf: key event | SHA-256(0x00 \|\| `"chio.key-log.leaf.key-event.v1"` \|\| 0x00 \|\| canonical unsigned key-log event body) | lead B2, w2a |
| leaf: roster link | SHA-256(0x00 \|\| `"chio.key-log.leaf.quorum-roster-link.v1"` \|\| 0x00 \|\| canonical(`roster`)) | lead B2; body: Q1, see section 10 |
| leaf: epoch checkpoint | SHA-256(0x00 \|\| `"chio.key-log.leaf.quorum-epoch-checkpoint.v1"` \|\| 0x00 \|\| canonical(epoch checkpoint body)) | lead B2 |
| leaf: completed slot | SHA-256(0x00 \|\| `"chio.key-log.leaf.quorum-completed-slot.v1"` \|\| 0x00 \|\| canonical(slot checkpoint body whose `state.status` is `completed`)) | lead B2 |
| node | SHA-256(0x01 \|\| left \|\| right) | lead B2 |

The four leaf domains are frozen as ruled; none is renamed and none is merged. The three quorum leaf bodies carry no `log_id` of their own: the key-log checkpoint that commits them carries the log's `log_id`, which binds the log's role (f1-key-log, lead K7 [R]), so an inclusion proof from a log of another role is refused even with the same keys (w2a test `inclusion_proof_from_a_log_of_another_role_is_refused`). The seven FROST prefixes on main (`chio.frost.roster.id.v1`, `.roster.digest.v1`, `.epoch-checkpoint.digest.v1`, `.authorization.id.v1`, `.authorization.slot.id.v1`, `.authorization.session.id.v1`, `.authorization-slot-checkpoint.digest.v1` [V]) go with the code; `chio.frost.roster.id.v1` has no successor (`roster_id` and `roster_digest` collapse, w2d 3.1).

**Mixed-log order (w2a and w2d).** Every leaf advances the single zero-based log sequence. Its position is the tree size first including it. A quorum leaf changes the Merkle root but never the key-event chain tip. For each successor key event, verify the immediately preceding *key event* in that log by replaying the authenticated prefix, including the intervening quorum leaves. Only a leaf verified under `chio.key-log.leaf.key-event.v1` can update the tip. Compare `previous_event_hash` against that tip's `event_body_hash` under `chio.key-log.event-body-digest.v1` (f1-key-log section 3.1). A Merkle leaf hash, a quorum body hash or a skipped key event fails this comparison.

## 5. Schema files

Common `$defs` in every file (local copies, one per file, as main's FROST files do):

```json
"digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
"identifier": {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[!-~]+$"},
"memberId": {"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[!-~]+$", "description": "Printable ASCII, 1 to 64 bytes; order is byte order."},
"u53": {"type": "integer", "minimum": 0, "maximum": 9007199254740991},
"keyId": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/keyId"},
"publicKey": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/publicKey"},
"signature": {"$ref": "../../../crypto-encodings.v1.schema.json#/$defs/signature"},
"domain": {"enum": ["chio.quorum.channel-close.v1", "chio.quorum.clearing-round-finalize.v1",
  "chio.quorum.credentials-passport-revoke.v1", "chio.quorum.governance-case-enforce-sanction.v1",
  "chio.quorum.pouncer-revoke-credential.v1", "chio.quorum.roster-rotate.v1", "chio.quorum.settle-commitment.v1"]},
"memberSignature": {"type": "object", "additionalProperties": false, "required": ["memberId", "signature"],
  "properties": {"memberId": {"$ref": "#/$defs/memberId"}, "signature": {"$ref": "#/$defs/signature"}}}
```

Member names are camelCase throughout, as the FROST family on main is [V], and as w2d writes the acceptance body (`{rosterDigest, memberId}`). w2d's Rust structs use `#[serde(rename_all = "camelCase")]`.

The domain enum is the FROST enum on main with `frost` replaced by `quorum`, seven values, closed (w2d F15: no reserved value) [V on main: the seven `chio.frost.*` values].

### 5.1 `quorum-authorization-body.schema.json`

The FROST body on main (`chio-frost/v1/authorization.schema.json`, `body`) with these changes only: `schema` const `chio.quorum.authorization-body.v1`; `domain` to the quorum enum; `quorumN` and `quorumM` to `{"type": "integer", "minimum": 2, "maximum": 255}` (roster size is 2 to 255, w2d `QuorumMembers`; main allows 65535). `quorumN` is `t`, `quorumM` is `n`. Required, unchanged from main: `schema, authorizationId, domain, ladderActionClass, ladderContractDigest, quorumN, quorumM, quorumScope, scopeId, resourceId, resourceVersion, resourceFence, actionDigest, rosterDigest, keyEpoch, issuedAt, expiresAt`.

### 5.2 `quorum-authorization.schema.json` (the certificate)

Before (FROST, [V]): `{schema: "chio.frost.authorization.v1", body, suiteId: "FROST-ED25519-SHA512-v1", groupSignature: 128 hex}`. After:

```json
{"type": "object", "additionalProperties": false, "required": ["schema", "body", "signatures"],
 "properties": {
   "schema": {"const": "chio.quorum.authorization.v1"},
   "body": {"$ref": "quorum-authorization-body.schema.json"},
   "signatures": {"type": "array", "minItems": 2, "maxItems": 255, "items": {"$ref": "#/$defs/memberSignature"},
     "description": "Exactly t entries (t from the quorum registry by body.domain; body.quorumN must equal it), strictly ascending by memberId. Each is ML-DSA-87 over wrapper v2 of chio.quorum.authorization.v1 and body."}}}
```

`suiteId` and `groupSignature` are deleted. Exact count and order are Rust checks (`QuorumSignatures` decode; `verify_quorum_signatures`).

### 5.3 `quorum-roster.schema.json`

```json
{"type": "object", "additionalProperties": false,
 "required": ["schema", "rosterDigest", "authorityScope", "scopeId", "rotationScopeId", "allowedDomains", "keyEpoch", "threshold", "members", "retiredMemberKeys", "validFrom", "validUntil"],
 "properties": {
   "schema": {"const": "chio.quorum.roster.v1"},
   "rosterDigest": {"$ref": "#/$defs/digest", "description": "SHA-256(\"chio.quorum.roster.digest.v1\" || 0x00 || canonical(every other member))."},
   "authorityScope": {"$ref": "#/$defs/identifier"},
   "scopeId": {"$ref": "#/$defs/identifier"},
   "rotationScopeId": {"$ref": "#/$defs/identifier"},
   "allowedDomains": {"type": "array", "minItems": 1, "maxItems": 7, "uniqueItems": true, "items": {"$ref": "#/$defs/domain"}, "description": "Sorted ascending."},
   "keyEpoch": {"type": "integer", "minimum": 1, "maximum": 9007199254740991},
   "threshold": {"type": "integer", "minimum": 2, "maximum": 255},
   "members": {"type": "array", "minItems": 2, "maxItems": 255,
     "items": {"type": "object", "additionalProperties": false, "required": ["memberId", "key"],
       "properties": {"memberId": {"$ref": "#/$defs/memberId"}, "key": {"$ref": "#/$defs/keyId"}}},
     "description": "Strictly ascending by memberId; member ids and keys unique."},
   "predecessorRosterDigest": {"$ref": "#/$defs/digest", "description": "Absent if and only if keyEpoch is 1."},
   "retiredMemberKeys": {"type": "array", "maxItems": 255, "uniqueItems": true, "items": {"$ref": "#/$defs/keyId"}, "description": "Ascending; exactly predecessor keys minus own keys; empty at epoch 1."},
   "validFrom": {"$ref": "#/$defs/u53"},
   "validUntil": {"$ref": "#/$defs/u53", "description": "validUntil - validFrom <= 7776000 (90 days)."}},
 "allOf": [{"if": {"properties": {"keyEpoch": {"const": 1}}},
            "then": {"not": {"required": ["predecessorRosterDigest"]}, "properties": {"retiredMemberKeys": {"maxItems": 0}}},
            "else": {"required": ["predecessorRosterDigest"]}}]}
```

Deleted against FROST on main [V]: `rosterId`, `groupPublicKey`, `suiteId`, `keyOrigin`, `ceremonyTranscriptDigest`, `participantCount`, `participants` (`verificationShare`), `rosterAuthorityKeyId` and the roster authority signature. Ordering, the 90-day window and the conditional are Rust checks (typify drops the conditional).

### 5.4 `quorum-roster-acceptance-body.schema.json`

```json
{"type": "object", "additionalProperties": false, "required": ["rosterDigest", "memberId"],
 "properties": {"rosterDigest": {"$ref": "#/$defs/digest"}, "memberId": {"$ref": "#/$defs/memberId"}}}
```

Exactly w2d's signed content. No `schema` member: the wrapper's schema digest already binds the id, and w2d fixes the body.

### 5.5 `quorum-roster-link.schema.json`

```json
{"type": "object", "additionalProperties": false, "required": ["schema", "roster", "keys", "acceptances"],
 "properties": {
   "schema": {"const": "chio.quorum.roster-link.v1"},
   "roster": {"$ref": "quorum-roster.schema.json"},
   "keys": {"type": "object", "minProperties": 2, "maxProperties": 255,
     "propertyNames": {"$ref": "#/$defs/keyId"}, "additionalProperties": {"$ref": "#/$defs/publicKey"},
     "description": "KeySet side table: KeyId to pk1. text. Ids equal roster.members[].key exactly; each id is re-hashed from its key on load."},
   "acceptances": {"type": "array", "minItems": 2, "maxItems": 255, "items": {"$ref": "#/$defs/memberSignature"},
     "description": "One per member, strictly ascending by memberId; each signs chio.quorum.roster-acceptance.v1 over {rosterDigest, memberId}."},
   "rotation": {"$ref": "quorum-authorization.schema.json", "description": "Absent if and only if roster.keyEpoch is 1; body.domain is chio.quorum.roster-rotate.v1."}}}
```

The `keys` member is a map, closed by `propertyNames` and a typed value (rule 3). Require the exact roster and link tags independently. Omit `rotation` at genesis and require it thereafter. Reject null, wrong tags and duplicate keys before constructing a verified link.

### 5.6 Epoch checkpoint body and envelope

Body (`quorum-epoch-checkpoint-body.schema.json`), against the FROST body on main [V]:
- `schema` const `chio.quorum.epoch-checkpoint.v1`;
- kept: `anchorId` (identifier), `scopeId`, `keyEpoch`, `activeRosterDigest` (digest), `activationFence`, `checkpointSequence`, `clockHighWater` (all `u53`, sequence and epoch minimum 1);
- `anchorKeyId` to `keyId` (was identifier);
- deleted: `activeRosterId`, `groupPublicKeyDigest`, `rotationAuthorizationDigest` (hashes a FROST proof including its group signature, w2d F3);
- `predecessorDigest` renamed `predecessorCheckpointId`: the epoch checkpoint id (section 4) of the predecessor; absent if and only if `checkpointSequence` is 1;
- added: `rotationAuthorizationId` and `rotationSignerSetDigest` (digests), both present if and only if `keyEpoch` is greater than 1 (w2d `quorum_cert/rotation.rs` row: "records the rotation's `authorization_id` and `signer_set_digest`").

Envelope (`quorum-epoch-checkpoint.schema.json`):

```json
{"type": "object", "additionalProperties": false, "required": ["body", "signature"],
 "properties": {"body": {"$ref": "quorum-epoch-checkpoint-body.schema.json"},
                "signature": {"$ref": "#/$defs/signature", "description": "By the EpochAnchor key body.anchorKeyId, over wrapper v2 of chio.quorum.epoch-checkpoint.v1 and body."}}}
```

The FROST envelope's `checkpointDigest` is not carried: the verifier computes the id from the body, so no carried copy can disagree.

### 5.7 Slot checkpoint body and envelope

Body (`quorum-slot-checkpoint-body.schema.json`), against the FROST body on main [V]:
- `schema` const `chio.quorum.authorization-slot-checkpoint.v1`;
- kept: `anchorId`, `slotId`, `slotVersion`, `domain`, `scopeId`, `resourceId`, `resourceVersion`, `resourceFence`, `ladderActionClass`, `authorizationId`, `actionDigest`, `rosterDigest`, `keyEpoch`, `sessionId`, `signingMessageDigest`, `clockHighWater`;
- `anchorKeyId` to `keyId`; `predecessorDigest` renamed `predecessorCheckpointId` (slot checkpoint id of the predecessor; absent if and only if `slotVersion` is 1);
- `state` (string) and the optional `aggregateSignatureDigest`, `authorizationBlobDigest`, `availabilityReceipt` are replaced by one required member:

```json
"state": {"oneOf": [
  {"type": "object", "additionalProperties": false, "required": ["status"], "properties": {"status": {"const": "bound"}}},
  {"type": "object", "additionalProperties": false, "required": ["status", "signerSetDigest", "availabilityReceipt"],
   "properties": {"status": {"const": "completed"}, "signerSetDigest": {"$ref": "#/$defs/digest"}, "availabilityReceipt": {"$ref": "#/$defs/identifier"}}},
  {"type": "object", "additionalProperties": false, "required": ["status"], "properties": {"status": {"const": "burned"}}}]}
```

Rust: `#[serde(tag = "status", rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)] enum QuorumSlotState { Bound, Completed { signer_set_digest, availability_receipt }, Burned }` (w2d F10). Envelope as 5.6, signer `SlotAnchor`, wrapper id `chio.quorum.authorization-slot-checkpoint.v1`.

### 5.8 Registry rows (shared generator inputs for `spec/schemas/registry.json`)

| `schema` | `artifactKind` | `schemaFile` | `payloadSchemaFile` |
|---|---|---|---|
| `chio.quorum.authorization.v1` | `quorum_authorization` | `quorum/quorum-authorization.schema.json` | `quorum/quorum-authorization-body.schema.json` |
| `chio.quorum.roster-acceptance.v1` | `quorum_roster_acceptance` | `quorum/quorum-roster-acceptance-body.schema.json` | |
| `chio.quorum.epoch-checkpoint.v1` | `quorum_epoch_checkpoint` | `quorum/quorum-epoch-checkpoint.schema.json` | `quorum/quorum-epoch-checkpoint-body.schema.json` |
| `chio.quorum.authorization-slot-checkpoint.v1` | `quorum_slot_checkpoint` | `quorum/quorum-slot-checkpoint.schema.json` | `quorum/quorum-slot-checkpoint-body.schema.json` |
| `chio.quorum.roster.v1` | `quorum_roster` (unsigned) | `quorum/quorum-roster.schema.json` | |
| `chio.quorum.roster-link.v1` | `quorum_roster_link` (unsigned) | `quorum/quorum-roster-link.schema.json` | |

Paths are relative to `spec/schemas/chio-wire/v1/` here. Use full paths in the registry and `introducedBy: pq-body-freeze/f1-quorum`. Under the shared registry rule in `freeze-README.md`, set `kind: signed-wrapper` on the first four rows and `kind: unsigned-body` on the final two. Add both unsigned ids to the known set and `UNSIGNED_BODY_SCHEMAS`, with no role or signing path. Check exact set equality against the generated rows. Neither `artifactKind` nor a file's presence grants signing authority. Embedded `chio.quorum.authorization-body.v1`, `chio.quorum.action.*` and `chio.quorum.session-burn-summary.v1` have no standalone registry row or role.

## 6. Dependencies and overlaps

- Before: w1a, w1b (registers the four wrapper ids and the roles `QuorumMember`, `EpochAnchor`, `SlotAnchor`), a3, shared step.
- f1-key-log: same four leaf domains (section 4). Neither card may change one string without the other.
- After: w2d follows this card. Tranche 2 T2-1 (economic quorum binding) and T2-2 (bilateral DSSE predicate) depend on `authorizationId`, `slotId` and `signerSetDigest` as frozen here.

## 7. Must not change

The authorization body field set apart from the listed bounds and enum values; the slot id and session id preimages; `activationFence`, `clockHighWater`, `checkpointSequence`, `slotVersion` semantics; FROST files (deleted by w2d, not here).

## 8. Tests (examples)

Placeholders as in f1-key-log (`keyId` 64 hex, `"pk1." + "A" * 3456`, `"sig1." + "A" * 6170`, digests 64 hex).

Valid (`quorum/examples/valid/`): `quorum-authorization-body.settle-commitment.json`; `quorum-authorization.three-of-five.json`; `quorum-roster.genesis.json`; `quorum-roster.epoch-2.json`; `quorum-roster-acceptance-body.json`; `quorum-roster-link.genesis.json`; `quorum-roster-link.rotation.json`; `quorum-epoch-checkpoint-body.first.json`; `quorum-epoch-checkpoint-body.after-rotation.json`; `quorum-epoch-checkpoint.json`; `quorum-slot-checkpoint-body.bound.json`; `quorum-slot-checkpoint-body.completed.json`; `quorum-slot-checkpoint-body.burned.json`; `quorum-slot-checkpoint.json`.

Invalid, pinned `{path, keyword}`:

| File | Path | Keyword |
|---|---|---|
| `quorum-authorization.group-signature.json` (FROST shape) | `` | `additionalProperties` |
| `quorum-authorization.one-signature.json` | `/signatures` | `minItems` |
| `quorum-authorization.member-id-too-long.json` (65 bytes) | `/signatures/0/memberId` | `maxLength` |
| `quorum-authorization-body.frost-domain.json` | `/domain` | `enum` |
| `quorum-authorization-body.quorum-m-256.json` | `/quorumM` | `maximum` |
| `quorum-authorization-body.quorum-n-1.json` | `/quorumN` | `minimum` |
| `quorum-roster.threshold-256.json` | `/threshold` | `maximum` |
| `quorum-roster.singleton.json` | `/members` | `minItems` |
| `quorum-roster.bad-tag.json` | `/schema` | `const` |
| `quorum-roster-link.missing-tag.json` | `` | `required` |
| `quorum-roster-link.bad-tag.json` | `/schema` | `const` |
| `quorum-roster.group-public-key.json` | `` | `additionalProperties` |
| `quorum-roster.empty-domains.json` | `/allowedDomains` | `minItems` |
| `quorum-roster.member-key-is-public-key.json` (pk1 text in `key`) | `/members/0/key` | `pattern` |
| `quorum-roster.genesis-with-predecessor.json` | `` | `not` |
| `quorum-roster.epoch-2-without-predecessor.json` | `` | `required` |
| `quorum-roster-acceptance-body.schema-member.json` | `` | `additionalProperties` |
| `quorum-roster-link.keys-id-0x.json` | `/keys` | `propertyNames` |
| `quorum-roster-link.keys-value-hex.json` | `/keys/<id>` | `minLength` |
| `quorum-epoch-checkpoint-body.group-key-digest.json` | `` | `additionalProperties` |
| `quorum-epoch-checkpoint-body.rotation-authorization-digest.json` | `` | `additionalProperties` |
| `quorum-epoch-checkpoint.checkpoint-digest.json` | `` | `additionalProperties` |
| `quorum-slot-checkpoint-body.aggregate-signature-digest.json` | `` | `additionalProperties` |
| `quorum-slot-checkpoint-body.completed-without-signer-set.json` | `/state` | `oneOf` |
| `quorum-slot-checkpoint-body.state-string.json` (`"state": "completed"`) | `/state` | `oneOf` |

Rust tests are w2d's (sections 7 and "Lead rulings B1 and B2"): `leaf_of_one_kind_presented_as_another_fails_inclusion` (every ordered pair of the four kinds), `interior_node_presented_as_a_leaf_fails_inclusion`, and w2d's identity tests. w2d also carries the Q1 to Q4 tests in section 10. The freeze registration tests must reject a wrapper signature for either unsigned id, even if the two registry kinds were swapped without changing counts.

Cross-card replay test (w2d fixture, w2a verifier) `quorum_leaves_advance_tree_size_without_replacing_the_key_event_tip`: start with a valid enrolled prefix ending in key event K at size p. Append one valid leaf of each quorum kind, then key event E. E has sequence p + 3, position p + 4 and predecessor K's body digest. Replay also succeeds across a sync-page boundary in the quorum run. Reject each quorum digest in the link, a quorum body relabelled as a key event, K's leaf hash, a skipped key event, and proof of K alone with an unauthenticated gap. Check both append and replay.

## 9. Acceptance evidence

`freeze-README.md` section 5, each exiting 0, plus:
- `git grep -n 'frost' HEAD -- spec/schemas/chio-wire/v1/quorum/` prints only the README line naming the FROST deletion.
- `python3 scripts/check-schema-examples.py` matches section 8.
- `python3 scripts/gen-signed-artifact-schemas.py --check` passes with the four new wrapper ids, each with an example (this is the check that `PENDING_BODY_FREEZE_IDS` can lose them; w1b test support).

## 10. Q1 to Q6 disposition (ARC #2054)

Lead design ruling, 2026-12-11 at 23:27 ET. Q5 and Q6 also follow the earlier recorded rulings. Require implementation results for all six before wire acceptance.

1. **Q1. Roster-link leaf.** Apply lead B2 to the complete canonical unsigned `roster` object including its tag and validated `rosterDigest`. Recompute that digest over the roster excluding only the digest field. The leaf does not attest to signature bytes. On every supplied link, including a cache hit, recompute member key ids from the exact key table, verify each acceptance independently and verify the rotation certificate independently for every successor. Require no rotation at genesis. A cache entry cannot replace the supplied evidence or authorize a different log, anchor or trust configuration. Check the certificate against the rotation authority current **at the successor's log position** (w2d steward requirement 2). A valid re-sign leaves the leaf unchanged. A tampered acceptance, an invalid rotation or a swapped key still fails. Test `roster_link_leaf_is_the_roster_alone_and_ignores_acceptance_bytes` and `cached_roster_cannot_bypass_link_evidence`.
2. **Q2. Two distinct tags.** Require `schema` on both roster and link (sections 5.3 and 5.5). The link is an unsigned container, the roster its committed body. Only the four section 3 wrappers receive roles (w1b and `4a714068aa:crates/core/chio-core-types/src/signed_artifact/schema_specs/pq_cutover.rs:10-13`). Test `roster_and_link_tags_are_required_and_not_interchangeable`.
3. **Q3. Session binding.** Preserve both fields. At `2949907fc5`, `crates/trust/chio-federation/src/frost/types.rs:142-151` signs wrapper bytes, `slot.rs:269-273,477-481` checks their SHA-256 and the session id, and `verify.rs:983-989,1009-1023` binds the three session fields. Use section 4's quorum domains and wrapper v2. Recompute both values from the verified authorization body, and enforce continuity from bound to completed or burned. The durable sign-once key remains the slot and member, so a changed session id cannot reset it. Test `slot_recomputes_message_and_session_and_rejects_substitution`. `availabilityReceipt` is an identifier (`slot.rs:492-493`), never proof by itself.
4. **Q4. Cardinality.** Enforce `2 <= t <= n <= 255` and `t > n / 2`. The registry selects both values. Compare the roster's threshold and member count, the body's `quorumN` and `quorumM`, and exactly `t` valid member signatures for each authorization slot, including rotation. Require exactly `n` roster acceptances, one per seat. Reject duplicate signer ids before collecting into a map, duplicate member ids and reuse of a key across seats, including under a different claimed id. No aggregation across slots or silent deduplication. All allowed domains must agree on the pair. `frost/registry.rs:186-243` at the same pin has five 2-of-3 and two 3-of-5 actions. Reject mixed-size rosters and wrong counts even where wire bounds pass. Test `registered_sizes_bind_threshold_and_members` and `slot_cardinality_and_member_keys_are_distinct`.
5. **Q5. Dependencies.** `freeze-README.md`, conflict 7 and T2-1/T2-2: tranche 1 freezes quorum identities first. T2-1 supplies the economic binding and T2-2 the bilateral DSSE predicate. Keep w2d's dependent rows and final acceptance held until both land. Neither obligation belongs to f1-quorum.
6. **Q6. Six removals.** `freeze-README.md`, conflict 6. At `4a714068aa`, `spec/schemas/registry.json` and `crates/core/chio-core-types/tests/support/ids_deleted_pending_removal.rs` agree exactly on six `chio.frost.*` ids owned by w2d (listed in w2d section 3.6). Remove all six with the code, including their pending-removal entries. Five captured-example directories do not imply five ids.
