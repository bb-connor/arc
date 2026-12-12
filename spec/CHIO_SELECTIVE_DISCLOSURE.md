# Chio Selective Disclosure Over Chio Receipts

**Status:** v1 wire format, salted SHA-256 Merkle commitment. Draft for the
post-quantum cutover; normative once the cutover merges. Until then the code
on `main` does not implement this document.

This specification defines the v1 commitment, presentation format and
verification contract for **selective disclosure over chio receipts and
workflow receipts**. A producer commits to the disclosable messages of a
receipt with a salted SHA-256 Merkle root inside the signed receipt body. A
holder later reveals chosen messages with their salts and Merkle paths.
Section 8.1 states what the verifier still sees, because every presentation
carries the signed receipt.

The receipt's ML-DSA-87 signature over the signing wrapper is the only
receipt signature (PROTOCOL.md section 4.5, [CHIO-PQ-1.md](CHIO-PQ-1.md)).
It covers the commitment. There is no second signature scheme, no separate
disclosure key and no issuer key for disclosure.

Markers: `TODO(pq-code)` names a value that the implementation fixes and this
text must then match.

The keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, SHOULD NOT, MAY
are to be interpreted as described in RFC 2119. Canonical JSON
serialisation follows RFC 8785 (JCS): UTF-8, sorted object keys, no
insignificant whitespace, exact-form numbers.

---

## 1. Motivation

A verifier often needs some fields of a signed chio receipt and must not
learn the others. A cybersec peer shows which tool ran and what it decided
without revealing the indicator. A finance counterparty shows the settlement
rail and outcome without revealing the counterparty. A compliance verifier
sees the tool and policy hash without seeing the evidence body.

The 3-vendor cross-vendor fixture exercises the same need at the workflow
layer: a buyer auditor sees which step ran the refund, its tool and outcome,
and its cost, without learning the customer or the upstream prompts.

The v1 mechanism reveals values. It does not prove a predicate over a hidden
value. "The refund was at most $250 while the amount stays hidden" is not
expressible in v1 (section 2.2).

---

## 2. Scope

### 2.1 In v1

- A salted SHA-256 Merkle commitment over the disclosable messages of a
  [`ChioReceipt`](../crates/core/chio-core-types/src/receipt/body.rs) body,
  carried in the signed body as `disclosure` (section 3).
- The same commitment over a
  [`WorkflowReceipt`](../crates/platform/chio-workflow/src/receipt.rs) body
  and its inner `StepRecord` list (section 6).
- A signed presentation, `chio.sd.presentation.v1`, that reveals chosen
  messages to one verifier (section 8).
- The implementation crate
  [`chio-selective-disclosure`](../crates/trust/chio-selective-disclosure/src/lib.rs).

### 2.2 Not provided

- **Predicates over hidden values.** Equality, range and set-membership
  proofs over a hidden message are not part of v1. A verifier applies its
  own policy to revealed values only.
- **Unlinkability.** Every presentation of one receipt shows the same root,
  the same receipt id and the same receipt signature. Verifiers can
  correlate presentations of one receipt with each other and with the
  producer.
- **Proofs over several receipts** and boolean logic over hidden values.
- **Hiding from the receiving verifier**, for messages the signed body
  carries in the clear. The presentation carries the signed receipt body
  (8.1). Fields the body carries only as salted commitments stay hidden.

A later mechanism for any of these is a specification change under a new
projection version and a new presentation schema id.

---

## 3. Commitment Construction

### 3.1 The `disclosure` member

A receipt that supports selective disclosure carries:

```text
disclosure: {
  projection_version: string,   // selects the projection, section 5.3
  message_count:      u16,      // number of leaves
  root:               HEX64     // SHA-256 Merkle root, 64 lowercase hex
}
```

`disclosure` sits inside the receipt's signing body
(`ChioReceiptSigningBody { id, body }`) and outside the receipt-id input
(PROTOCOL.md section 6, "Receipt Identity And DAG"). The authoritative
ML-DSA-87 signature therefore covers the commitment, while the receipt id
does not depend on it. A receipt without `disclosure` cannot be selectively
disclosed.

### 3.2 Seed, salts, leaves and root

The producer draws a fresh 32-byte `disclosure_seed` from the operating
system's random source for each receipt. The seed does not depend on the
receipt id or on any body member. The producer keeps the seed beside the
receipt. The seed is never signed, never placed in the receipt and never
revealed.

For each message index `i` in `0 .. message_count - 1`, in the order the
projection version fixes:

```text
salt_i = HKDF-SHA-512(ikm = disclosure_seed,
                      info = "chio.sd.salt.v1" || 0x00 || u16_be(i),
                      L = 32)
leaf_i = SHA-256(0x00 || "chio.sd.leaf.v1" || 0x00 || u16_be(i) || salt_i || message_bytes_i)
root   = RFC 6962 Merkle tree hash over leaf_0 .. leaf_{message_count - 1}
```

`leaf_i` is the RFC 6962 leaf hash of the salted leaf input, and interior
nodes are `SHA-256(0x01 || left || right)`, as in
`crates/core/chio-core-types/src/merkle.rs`. `message_bytes_i` is the
encoded message of section 5.2.

Each salt is independent of every other salt, so revealing message `i` with
`salt_i` gives a verifier nothing with which to test a guess for message
`j`. A hidden message stays hidden only while its salt stays secret.

`TODO(pq-code)`: confirm the salt and leaf derivations, the trailing `0x00`
on both domain strings, and where the producer stores `disclosure_seed`.

### 3.3 Production order

1. Assemble the receipt body and bind the signing nonce (PROTOCOL.md
   section 6).
2. Compute the receipt `id` over the receipt-id input.
3. Project the body to messages (section 5 or 6), draw the seed, and compute
   the root.
4. Place `disclosure` in the signing body and sign the wrapper under
   `chio.receipt.v1` with the Receipt-role ML-DSA-87 key.

No step depends on a later one, so the construction has no circular
dependency.

---

## 4. Cross-Spec Consistency

- [CHIO_PHEROMONE.md](./CHIO_PHEROMONE.md) section 11 points to this
  specification for deposits. A deposit projection, when one is defined,
  follows the canonical-ordering rule of 5.1.
- [CHIO_BILATERAL_COSIGN_INVOCATION.md](./CHIO_BILATERAL_COSIGN_INVOCATION.md):
  a disclosure presentation MAY bind to a bilateral-cosign invocation by
  referencing the invocation's `subject.digest.sha256` in the
  presentation's `subject_receipt_sha256` member. The presentation reveals
  parts of the receipt body that the bilateral envelope signs over; it does
  not replace the envelope.

---

## 5. ChioReceipt Projection

### 5.1 Canonical message ordering

Each disclosable top-level field of `ChioReceiptBody` projects to one
message. Ordering is **alphabetical by serde field name**, frozen by the
projection version (5.3). The `disclosure` member itself is not a message.
Alphabetical wins over schema-declared because (a) inserting a field forces
a new projection version rather than silently shifting indices, (b) it is
mechanically reproducible from the struct with no sidecar manifest, and (c)
RFC 8785 already mandates alphabetical key ordering for canonical JSON, so
projection and JCS walk the same fields in the same sequence.

### 5.2 Field-by-field projection table

The v1 receipt projection maps `ChioReceiptBody` to messages in
alphabetical-by-serde-field-name order. Encoding shorthand for
`message_bytes_i`: `S` = UTF-8 bytes; `H` = SHA-256 over the canonical JSON
of a structured sub-body (wholesale-only per 5.4); `Hx` = the 32 bytes of a
hex-encoded SHA-256; `U64` = u64 little-endian; `Opt<S>` = `S` with `None`
projected as `"\u{0000}"`.

| Index | Field | Encoding | Notes |
|---|---|---|---|
| 0  | `action`        | H        | wholesale-only |
| 1  | `capability_id` | S        | disclosable |
| 2  | `content_hash`  | Hx       | disclosable |
| 3  | `decision`      | H        | wholesale-only |
| 4  | `evidence`      | H        | wholesale-only |
| 5  | `id`            | S        | disclosable |
| 6  | `metadata`      | H (`None` -> `"null"`) | wholesale-only |
| 7  | `policy_hash`   | Hx       | disclosable |
| 8  | `signer`        | Hx       | disclosable; the Receipt-role `KeyId` |
| 9  | `tenant_id`     | Opt<S>   | disclosable |
| 10 | `timestamp`     | U64      | disclosable |
| 11 | `tool_name`     | S        | disclosable |
| 12 | `tool_server`   | S        | disclosable |
| 13 | `trust_level`   | S (`as_str()`) | disclosable |

`TODO(pq-code)`: the receipt body has gained members since this table was
drawn (`receipt_kind`, `boundary_class`, `tool_origin` and others). Fix the
complete table, and the byte encoding of each message kind, with the
projection version in `chio-selective-disclosure`.

### 5.3 Projection versions

`disclosure.projection_version` names the projection that produced the
leaves. A verifier MUST refuse an unknown version
(`disclosure.unknown_projection_version`). A change to the field set, the
order or an encoding requires a new version. `TODO(pq-code)`: the version
strings for the receipt, workflow and step projections.

### 5.4 Nested-field disclosure constraint

Wholesale-only rows (0, 3, 4 and 6 of the 5.2 table) are one message each.
They MAY be revealed wholesale (the holder reveals the nested JSON body and
the verifier re-hashes it) or kept hidden. v1 cannot reveal part of a nested
body. A deployment that needs one `GuardEvidence` element on its own needs a
new projection version that lists it as a message.

---

## 6. WorkflowReceipt Projection

A workflow receipt that supports selective disclosure carries the same
`disclosure` member (3.1) in its signed body, so the workflow signature over
the wrapper under `chio.workflow-receipt.v1` covers it. `TODO(pq-code)`:
confirm that `WorkflowReceiptBody` gains `disclosure`; the plan names it for
`ChioReceipt` only.

### 6.1 Workflow-level messages

The v1 workflow projection maps `WorkflowReceiptBody` alphabetically
(encoding shorthand from 5.2):

| Index | Field | Enc. | Notes |
|---|---|---|---|
| 0  | `agent_id`       | S      | disclosable |
| 1  | `capability_id`  | S      | disclosable |
| 2  | `completed_at`   | U64    | disclosable |
| 3  | `duration_ms`    | U64    | disclosable |
| 4  | `id`             | S      | disclosable |
| 5  | `outcome`        | H      | wholesale-only |
| 6  | `schema`         | S      | disclosable |
| 7  | `session_id`     | Opt<S> | disclosable |
| 8  | `signer`         | Hx     | disclosable |
| 9  | `skill_id`       | S      | disclosable |
| 10 | `skill_version`  | S      | disclosable |
| 11 | `started_at`     | U64    | disclosable |
| 12 | `total_cost`     | H      | wholesale-only at workflow level (per-step `cost` is in 6.2) |

The `steps` field is **not** projected here; each `StepRecord`
contributes its own message list per 6.2.

### 6.2 StepRecord projection

The v1 step projection (encoding shorthand from 5.2; `B` = one byte):

| Idx | Field | Enc. |
|---|---|---|
| 0 | `step_index` | U64 |
| 1 | `server_id` | S |
| 2 | `tool_name` | S |
| 3 | `allowed` | B |
| 4 | `tool_receipt_id` | Opt<S> |
| 5 | `outcome` | S (`success`/`denied`/`failed`/`skipped`) |
| 6 | `duration_ms` | U64 |
| 7 | `cost` | H |
| 8 | `output_hash` | Opt<S> |

Chio workflow receipts include optional `StepRecord` fields for bilateral
DSSE linkage, governance receipt id, parent receipt hash, consistency anchor,
and destructive-step status. Those fields are verified by the offline Chio
package verifier. They are not part of the v1 step projection; adding them
requires a new projection version:

| Idx | Field (future projection) | Enc. |
|---|---|---|
| 9  | `bilateral_dsse_sha256` | Hx |
| 10 | `governance_receipt_id` | Opt<S> |
| 11 | `parent_receipt_sha256` | Hx |
| 12 | `consistency_anchor` | S (CHIO_LADDER 4.2 enum) |
| 13 | `destructive` | B |

Until then, the v1 step projection stops at index 8 and verifiers MUST
reject a presentation that references indices 9-13.

### 6.3 Composition

The workflow commitment is one flat message list: the workflow-level
messages first, then the messages of each step in `step_index` order. A
presentation addresses a workflow-level message by `index` and a step
message by `(step_index, index)`; the verifier maps both to the flat leaf
position. The step count is fixed by `message_count`.

### 6.4 Worked example: 3-vendor buyer auditor

The auditor needs the refund step's tool, outcome and cost, and must not
learn the customer or the upstream prompts. The holder:

- sets `subject_receipt_sha256` to the SHA-256 of the canonical-JSON
  `WorkflowReceiptBody`;
- reveals workflow-level messages 6 (`schema`), 9 (`skill_id`) and
  10 (`skill_version`);
- for the refund step `step_index = 4`, reveals step messages 0, 2 and 5;
- reveals step 4 message 7 (`cost`) wholesale.

The auditor verifies per section 9 and then applies its own rule
(`cost.amount_minor <= 25000` with scale 2) to the revealed cost. It learns
the revealed fields, including the exact refund amount. Section 8.1 states
what else the carried receipt shows it.

---

## 7. Who Presents

A presentation is signed by the key that the receipt names as its subject:
the `KeyId` bound to the caller in the capability the receipt exercised. A
party that holds a copy of a receipt, its salts and its paths, but not the
subject key, cannot present it. `TODO(pq-code)`: name the receipt member
that carries the subject `KeyId`, and define how the subject obtains the
salts it reveals while the seed stays with the producer.

---

## 8. Presentation Schema

The presentation is a signed artifact. Its registered schema id is
`chio.sd.presentation.v1`. It carries the signed receipt it presents
(8.1). The signature is ML-DSA-87 over the signing
wrapper v2 under that id, with the canonical JSON of the presentation
without `signature` as the body (PROTOCOL.md section 4.5). The presentation
binds at least the root, the revealed indexes, the verifier's nonce and the
audience. `TODO(pq-code)`: register `chio.sd.presentation.v1` in
`spec/schemas/registry.json` with its role, and confirm the signing body.

All objects below have `"type": "object", "additionalProperties": false`
(elided for brevity); `HEX64` is shorthand for
`{"type":"string","pattern":"^[0-9a-f]{64}$"}`; `IDX` is
`{"type":"integer","minimum":0}`.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "chio.sd.presentation.v1",
  "required": ["schema", "subject_receipt_sha256", "subject_receipt_kind",
    "receipt", "projection_version", "message_count", "root", "revealed",
    "verifier_nonce", "audience", "presenter", "signature"],
  "properties": {
    "schema": { "const": "chio.sd.presentation.v1" },
    "subject_receipt_sha256": HEX64,
    "subject_receipt_kind": { "enum": ["chio_receipt", "workflow_receipt"] },
    "receipt": { "type": "object" },
    "projection_version": { "type": "string" },
    "message_count": { "type": "integer", "minimum": 1, "maximum": 65535 },
    "root": HEX64,
    "revealed": { "type": "array", "minItems": 1,
                  "items": { "$ref": "#/$defs/revealed" } },
    "verifier_nonce": { "type": "string" },
    "audience": { "type": "string" },
    "presenter": HEX64,
    "signature": { "type": "string" }
  },
  "$defs": {
    "revealed": {
      "required": ["index", "value", "salt", "audit_path"],
      "properties": {
        "index": IDX,
        "step_index": IDX,
        "value": {},
        "salt": HEX64,
        "audit_path": { "type": "array", "items": HEX64 }
      }
    }
  }
}
```

- `receipt` is the complete signed receipt: its signing body, its `signer`
  `KeyId` and its 4,627-byte ML-DSA-87 signature, exactly as the producer
  signed them (8.1).
- `presenter` is the `KeyId` of the signing key. `signature` is a `sig1.`
  value ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 6).
- `audit_path` is the RFC 6962 audit path for the leaf. Its node positions
  follow from the leaf position and `message_count`.
- `revealed` is in strictly ascending leaf position, with no duplicates.
- The presentation carries no `algorithm` member and no full public key.
  The presenter's key comes from the verifier's trust configuration or from
  an unsigned `keys` side table, which proves the key bytes and grants no
  trust.

Presentations are canonical-JSON-encoded per RFC 8785 before storage and
transport.

### 8.1 Known cost: the signed receipt travels with every presentation

A verifier authenticates `disclosure.root` only through the signed receipt:
the receipt body, its signature, and the signer key resolved by `KeyId`. The
signature covers the SHA-512 digest of the whole canonical body inside the
signing wrapper, so no smaller object proves the root, and v1 defines none.
Every presentation therefore carries the signed receipt body plus its
4,627-byte signature (a signed receipt is about 6 KB). This is a known cost
of the construction.

Consequence: the carried body holds every projected message in the clear,
because the signature covers the whole body. In v1 a presentation therefore
hides no message from the verifier that receives it. The revealed entries,
checked against the signed root and signed by the subject key, state which
messages the holder vouches for to that verifier and audience. Hiding a
message from a verifier needs a construction in which the signature does not
cover that message in the clear, and v1 defines none. `TODO(pq-code)`: plan
steward to confirm this consequence, or to rule how hidden messages stay
hidden while the full signed body travels.

Not every field travels in the clear. The receipt body already carries salted
SHA-256 commitments in place of some values: the tool parameters, the
content, selected metadata and the delegation-context subject, tenant and
claim (`commitment = SHA-256(domain || salt || preimage)`, 32-byte salts that
never enter a signed body). Those values stay hidden from a verifier that
holds the signed body, and the holder opens any of them with an unsigned,
self-verifying `chio.receipt-disclosure.v1` document that carries the salt.
So the statement above applies to the messages that the signed body carries
in the clear, not to committed fields. `TODO(pq-code)`: the plan steward is
reading which fields are committed today and what BBS hid that the
commitments do not; the ruling may make the existing commitments the
disclosure mechanism.

---

## 9. Verification Algorithm

A conforming verifier MUST execute these steps in order. Any failure aborts
with the corresponding code from section 12.

```text
verify(presentation, pinned_epoch, expected_nonce, expected_audience):
  1.  validate presentation against the section 8 schema
                                              -> envelope_invalid
  2.  take the signed receipt from presentation.receipt; decode it
      strictly                                -> subject_receipt_unresolved
      require sha256_hex(canonical_json(body)) == subject_receipt_sha256
                                              -> subject_receipt_mismatch
  3.  resolve the receipt's signer KeyId to a key trusted for the
      Receipt role, rebuild the signing wrapper and verify the
      ML-DSA-87 signature                     -> receipt_signature_invalid
  4.  require body.disclosure present         -> commitment_missing
      require projection_version known and equal to
      body.disclosure.projection_version      -> unknown_projection_version
      require message_count == body.disclosure.message_count
      and root == body.disclosure.root        -> root_mismatch
  5.  for each revealed entry:
        a. map (step_index, index) to a leaf position below
           message_count; positions strictly ascending
                                              -> index_invalid
        b. require the position is disclosable or a wholesale reveal
           of a wholesale-only message        -> unknown_field
        c. encode value per the projection; recompute leaf
                                              -> leaf_recompute_failed
        d. verify audit_path from leaf to root
                                              -> audit_path_invalid
  6.  require presenter == the receipt's subject KeyId
                                              -> presenter_not_subject
  7.  resolve presenter to its key and verify the ML-DSA-87 signature
      over the wrapper under chio.sd.presentation.v1
                                              -> presentation_signature_invalid
  8.  require verifier_nonce == expected_nonce and
      audience == expected_audience           -> presentation_binding_mismatch
  9.  return Ok(VerifiedDisclosure { revealed messages,
                                     result: signature-verified })
```

The result is *signature-verified* ([CHIO-PQ-1.md](CHIO-PQ-1.md) section
11). A verifier that also needs the receipt to be *archive-verified* checks
its inclusion under a sealed checkpoint head separately.

Steps 2 and 3 are the only way a verifier authenticates
`disclosure.root` (8.1). A key carried only in an unsigned `keys` side table
proves which bytes the id names and grants no trust. A presentation whose
receipt is missing or does not decode MUST fail closed
(`disclosure.subject_receipt_unresolved`).

---

## 10. Implementation Crate Placement

The implementation lives in
[`chio-selective-disclosure`](../crates/trust/chio-selective-disclosure/src/lib.rs).
It is part of the default build and has no feature flag. It needs only
SHA-256, HKDF-SHA-512, the RFC 6962 Merkle code of `chio-core-types` and the
Chio signing wrapper; it depends on no pairing or elliptic-curve library.
Federation does not ship a parallel selective-disclosure path; projection,
commitment, presentation and verification are owned by this crate.

Dependencies: `chio-core-types` (receipt body, canonical JSON, Merkle code,
signing wrapper) and `chio-workflow` (workflow receipt body, step record).

Every error path returns a stable `DisclosureError` whose `code()` yields one
of section 12's canonical strings. `TODO(pq-code)`: the public surface
(presentation type, `verify` signature, `VerifiedDisclosure`).

---

## 11. Test Corpus Expectations

The implementation ships, at minimum, these fixtures under its own
`tests/fixtures/` directory. Signatures come from the known-answer test
signer ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 18), so the fixtures are
reproducible.

1. `chio-receipt-roundtrip.json`: a `ChioReceipt` with `disclosure`,
   signed over the wrapper under `chio.receipt.v1`; a presentation reveals
   `tool_server`, `tool_name` and `decision`; verifies per section 9.
2. `workflow-receipt-three-steps-disclose-one.json`: reveals only step 1's
   `(step_index, server_id, tool_name, outcome)`; steps 0 and 2 hidden.
3. `3vendor-buyer-auditor.json`: the section 6.4 worked example.
4. `every-subset.json`: every subset of indexes of a small receipt
   verifies.
5. `negative-flipped-bit.json`: one bit changed in a value, a salt, an index
   or a path node -> `audit_path_invalid` or `leaf_recompute_failed`.
6. `negative-root-mismatch.json` -> `root_mismatch`.
7. `negative-wrong-presenter.json`: signed by a key other than the subject
   -> `presenter_not_subject`.
8. `negative-replayed-presentation.json`: a valid presentation checked
   under another nonce or audience -> `presentation_binding_mismatch`.
9. `negative-unknown-projection.json` -> `unknown_projection_version`.
10. `negative-step-index-9.json`: references step message 9 ->
    `index_invalid`.

CI MUST regenerate each fixture and diff against checked-in canonical
JSON to guard against silent format drift, mirroring
[CHIO_PHEROMONE.md](./CHIO_PHEROMONE.md) section 12.

---

## 12. Failure Modes

All rejections are fail-closed; verifiers return an error and surface no
revealed value. Error codes (all prefixed `disclosure.`) are stable strings.
`TODO(pq-code)`: confirm the code strings against `DisclosureError`.

| Code | Cause |
|---|---|
| `envelope_invalid` | Presentation JSON fails the section 8 schema. |
| `subject_receipt_unresolved` | The presentation's `receipt` is missing or fails strict decoding. |
| `subject_receipt_mismatch` | `subject_receipt_sha256` mismatches the carried receipt body. |
| `receipt_signature_invalid` | The receipt's ML-DSA-87 signature fails, or its signer is not trusted for the Receipt role. |
| `commitment_missing` | The receipt carries no `disclosure` member. |
| `unknown_projection_version` | Version unknown, or disagrees with the receipt's `disclosure.projection_version`. |
| `root_mismatch` | `root` or `message_count` disagrees with the receipt's `disclosure`. |
| `index_invalid` | A position is out of range, repeated, out of order, or reserved (6.2). |
| `unknown_field` | A revealed index names a field outside the projection. |
| `leaf_recompute_failed` | A revealed value cannot be encoded per the projection. |
| `audit_path_invalid` | A Merkle audit path does not lead to the committed root. |
| `presenter_not_subject` | `presenter` is not the receipt's subject key. |
| `presentation_signature_invalid` | The presentation's ML-DSA-87 signature fails. |
| `presentation_binding_mismatch` | `verifier_nonce` or `audience` differs from the verifier's own. |

Error envelopes follow `chio.error.v1`; see `spec/errors/README.md`.

---

## 13. Open Questions for v1 Review

1. **Canonical ordering rule.** This spec picks alphabetical (5.1);
   [CHIO_PHEROMONE.md](./CHIO_PHEROMONE.md) section 11 has not committed to
   a deposit projection. Review SHOULD confirm alphabetical for both.
2. **SD-JWT VC mapping.** The salted-hash construction is close to SD-JWT.
   Review SHOULD decide whether an SD-JWT VC mapping for EUDI-facing
   verifiers is worth a separate profile.
