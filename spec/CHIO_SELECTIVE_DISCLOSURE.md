# Chio Receipt Presentations

**Status:** v1 wire format. Draft for the post-quantum cutover; normative
once the cutover merges. Until then the code on `main` does not implement
this document.

This specification defines the v1 presentation format and verification
contract for **chio receipts and workflow receipts**. A presentation is a
set of complete signed receipts plus one statement that the holder signs.
The statement binds the receipts to one verifier nonce and one audience.

A presentation hides nothing from its verifier. It reveals every receipt it
carries, whole, to that verifier. Its value is audience-bound,
holder-attested vouching and freshness, not hiding. Section 2.2 states this
in full.

Every signature in this document is ML-DSA-87 over the signing wrapper v2
(PROTOCOL.md section 4.5, [CHIO-PQ-1.md](CHIO-PQ-1.md)). There is no second
signature scheme and no separate disclosure key.

Markers: `TODO(pq-code)` names a value that the implementation fixes and this
text must then match.

The keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, SHOULD NOT, MAY
are to be interpreted as described in RFC 2119. Canonical JSON
serialisation follows RFC 8785 (JCS): UTF-8, sorted object keys, no
insignificant whitespace, exact-form numbers.

---

## 1. Motivation

A holder often needs to show a verifier that it holds a signed receipt and
stands behind it. A plain copy of a receipt does not do this. Anyone with a
copy can forward it, and a copy says nothing about who sent it, to whom or
when.

A presentation adds those facts. The receipt's subject signs a statement
that names the receipts, the verifier's nonce and the audience. The verifier
learns that the subject vouched for these receipts to this verifier, now.
Another party cannot replay the presentation to a different verifier or
under a different nonce.

---

## 2. Scope

### 2.1 In v1

- A presentation, `chio.sd.presentation.v1`, that carries one or more
  complete signed receipts and a statement signed by their subject key
  (section 4).
- The receipts are
  [`ChioReceipt`](../crates/core/chio-core-types/src/receipt/body.rs) and
  [`WorkflowReceipt`](../crates/platform/chio-workflow/src/receipt.rs)
  values, exactly as their producers signed them.
- The implementation crate
  [`chio-selective-disclosure`](../crates/trust/chio-selective-disclosure/src/lib.rs).

### 2.2 What a presentation reveals

A presentation reveals every receipt it carries, whole, to its verifier.
The verifier sees every member of every carried receipt body.

The receipt body holds almost every field in the clear. Tool parameters are
carried in the clear. `parameter_hash` and `content_hash` are unsalted
SHA-256 digests, so a verifier can test a guess for the hashed value.

Every presentation of one receipt carries the same receipt id and the same
receipt signature. Verifiers can correlate presentations of one receipt with
each other and with the producer.

This specification defines no hiding of receipt fields.

### 2.3 Existing per-field openings

Some receipt metadata blocks carry per-field salted commitments. The MCP
root exchange also carries delegation-context subject, tenant and claim
commitments. These exist in the code on `main` today
(`crates/core/chio-core-types/src/receipt/commitment.rs` and
`crates/core/chio-core-types/src/receipt/disclosure.rs`).

- A commitment is `{alg, value, salt_ref}`, with `alg` equal to
  `sha256-salted`. Its value is `SHA-256(domain || salt || preimage)` with a
  32-byte salt. The commitment's position in the receipt selects the domain.
- The salt never enters a signed body.
- A holder opens commitments with a `chio.receipt-disclosure.v1` document:
  `{schema, receipt_id, openings}`. Each opening is
  `{salt_ref, salt, payload}`. The document is unsigned and
  self-verifying. A verifier recomputes each commitment over its own copy of
  the preimage.

A presentation does not carry or sign a `chio.receipt-disclosure.v1`
document. This specification does not change that mechanism.

---

## 3. Who Presents

A presentation is signed by the key that each carried receipt names as its
subject: the `KeyId` bound to the caller in the capability the receipt
exercised. A party that holds a copy of a receipt but not the subject key
cannot present it. All receipts in one presentation MUST name the same
subject key. `TODO(pq-code)`: name the receipt member that carries the
subject `KeyId`, for both `ChioReceipt` and `WorkflowReceipt`.

---

## 4. Presentation Schema

The presentation has two parts: the signed receipts and a signed statement.
The statement's registered schema id is `chio.sd.presentation.v1`. Its
signature is ML-DSA-87 over the signing wrapper v2 under that id. The
wrapper body is the canonical JSON of `statement`. `TODO(pq-code)`: register
`chio.sd.presentation.v1` in `spec/schemas/registry.json` with its role.

All objects below have `"type": "object", "additionalProperties": false`
(elided for brevity). `HEX64` is shorthand for
`{"type":"string","pattern":"^[0-9a-f]{64}$"}`. `TS` is
`{"type":"integer","minimum":0}`, Unix seconds.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "chio.sd.presentation.v1",
  "required": ["receipts", "statement", "signature"],
  "properties": {
    "receipts": { "type": "array", "minItems": 1,
                  "items": { "$ref": "#/$defs/carried" } },
    "statement": { "$ref": "#/$defs/statement" },
    "signature": { "type": "string" }
  },
  "$defs": {
    "carried": {
      "required": ["kind", "receipt"],
      "properties": {
        "kind": { "enum": ["chio_receipt", "workflow_receipt"] },
        "receipt": { "type": "object" }
      }
    },
    "statement": {
      "required": ["schema", "receipt_sha256", "presenter",
        "verifier_nonce", "audience", "issued_at"],
      "properties": {
        "schema": { "const": "chio.sd.presentation.v1" },
        "receipt_sha256": { "type": "array", "minItems": 1, "items": HEX64 },
        "presenter": HEX64,
        "verifier_nonce": { "type": "string" },
        "audience": { "type": "string" },
        "issued_at": TS,
        "expires_at": TS
      }
    }
  }
}
```

`TODO(pq-code)`: confirm the member names `receipts`, `kind`,
`receipt_sha256`, `presenter`, `issued_at` and `expires_at`, and the
timestamp unit.

- `receipts[i].receipt` is the complete signed receipt: its signing body,
  its `signer` `KeyId` and its 4,627-byte ML-DSA-87 signature, exactly as
  the producer signed them. A signed receipt is about 6 KB.
- `statement.receipt_sha256[i]` is the SHA-256 of the canonical JSON of
  `receipts[i]`'s signing body, in the same order. The two arrays have the
  same length.
- `statement.presenter` is the `KeyId` of the signing key.
- `statement.verifier_nonce` is the nonce the verifier issued.
  `statement.audience` names the verifier.
- `statement.issued_at` is when the holder signed. `statement.expires_at`,
  when present, is later than `issued_at`.
- `signature` is a `sig1.` value ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 6).
- The presentation carries no `algorithm` member and no full public key.
  The presenter's key comes from the verifier's trust configuration or from
  an unsigned `keys` side table, which proves the key bytes and grants no
  trust.

Presentations are canonical-JSON-encoded per RFC 8785 before storage and
transport.

### 4.1 Worked example: 3-vendor buyer auditor

The 3-vendor cross-vendor fixture has a buyer auditor that checks the refund
step. The holder presents the workflow receipt as one `workflow_receipt`
entry, with the auditor's nonce and audience. The auditor verifies per
section 5. It then applies its own rule (`cost.amount_minor <= 25000` with
scale 2) to the refund step's cost.

The auditor sees the whole workflow receipt. This includes the customer,
every step and every cost.

---

## 5. Verification Algorithm

A conforming verifier MUST execute these steps in order. Any failure aborts
with the corresponding code from section 9.

```text
verify(presentation, expected_nonce, expected_audience, now, max_age):
  1.  validate presentation against the section 4 schema
                                              -> envelope_invalid
  2.  for each receipts[i]:
        a. decode receipt strictly per kind   -> subject_receipt_unresolved
        b. require sha256_hex(canonical_json(signing body))
           == statement.receipt_sha256[i]     -> subject_receipt_mismatch
        c. resolve the receipt's signer KeyId to a key trusted for the
           Receipt role, rebuild the signing wrapper and verify the
           ML-DSA-87 signature                -> receipt_signature_invalid
        d. require statement.presenter == the receipt's subject KeyId
                                              -> presenter_not_subject
  3.  resolve statement.presenter to its key and verify the ML-DSA-87
      signature over the wrapper under chio.sd.presentation.v1
                                              -> presentation_signature_invalid
  4.  require statement.verifier_nonce == expected_nonce and
      statement.audience == expected_audience -> presentation_binding_mismatch
  5.  require issued_at <= now and now - issued_at <= max_age;
      if expires_at is present, require now < expires_at
                                              -> presentation_stale
  6.  return Ok(VerifiedPresentation { receipts,
                                       result: signature-verified })
```

The result is *signature-verified* ([CHIO-PQ-1.md](CHIO-PQ-1.md) section
11). A verifier that also needs a receipt to be *archive-verified* checks
its inclusion under a sealed checkpoint head separately.

A key carried only in an unsigned `keys` side table proves which bytes the
id names and grants no trust. A presentation whose receipt is missing or
does not decode MUST fail closed (`disclosure.subject_receipt_unresolved`).
`TODO(pq-code)`: the clock-skew allowance for step 5.

---

## 6. Cross-Spec Consistency

- [CHIO_PHEROMONE.md](./CHIO_PHEROMONE.md) section 11 points to this
  specification for deposits. A signed deposit is presented the same way,
  whole.
- [CHIO_BILATERAL_COSIGN_INVOCATION.md](./CHIO_BILATERAL_COSIGN_INVOCATION.md):
  a presentation binds to the verifier context through
  `statement.verifier_nonce` and `statement.audience`. A presentation
  carries a receipt that the bilateral envelope signs over. It does not
  replace the envelope.

---

## 7. Implementation Crate Placement

The implementation lives in
[`chio-selective-disclosure`](../crates/trust/chio-selective-disclosure/src/lib.rs).
It is part of the default build and has no feature flag. It needs only
SHA-256, canonical JSON and the Chio signing wrapper. It depends on no
pairing or elliptic-curve library.

Dependencies: `chio-core-types` (receipt body, canonical JSON, signing
wrapper) and `chio-workflow` (workflow receipt body).

Every error path returns a stable `DisclosureError` whose `code()` yields one
of section 9's canonical strings. `TODO(pq-code)`: the public surface
(presentation type, `verify` signature, `VerifiedPresentation`).

---

## 8. Test Corpus Expectations

The implementation ships, at minimum, these fixtures under its own
`tests/fixtures/` directory. Signatures come from the known-answer test
signer ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 18), so the fixtures are
reproducible.

1. `chio-receipt-roundtrip.json`: one `ChioReceipt`, signed over the wrapper
   under `chio.receipt.v1`, presented and verified per section 5.
2. `workflow-receipt-roundtrip.json`: one `WorkflowReceipt`, signed over the
   wrapper under `chio.workflow-receipt.v1`, presented and verified.
3. `3vendor-buyer-auditor.json`: the section 4.1 worked example.
4. `two-receipts-one-subject.json`: two receipts with the same subject in
   one presentation.
5. `negative-flipped-bit.json`: one bit changed in a carried receipt body
   -> `subject_receipt_mismatch` or `receipt_signature_invalid`.
6. `negative-wrong-presenter.json`: signed by a key other than the subject
   -> `presenter_not_subject`.
7. `negative-mixed-subjects.json`: two receipts with different subjects
   -> `presenter_not_subject`.
8. `negative-replayed-presentation.json`: a valid presentation checked
   under another nonce or audience -> `presentation_binding_mismatch`.
9. `negative-expired.json`: checked after `expires_at` or past `max_age`
   -> `presentation_stale`.

CI MUST regenerate each fixture and diff against checked-in canonical
JSON to guard against silent format drift, mirroring
[CHIO_PHEROMONE.md](./CHIO_PHEROMONE.md) section 12.

---

## 9. Failure Modes

All rejections are fail-closed. A verifier returns an error and surfaces no
receipt. Error codes (all prefixed `disclosure.`) are stable strings.
`TODO(pq-code)`: confirm the code strings against `DisclosureError`.

| Code | Cause |
|---|---|
| `envelope_invalid` | Presentation JSON fails the section 4 schema, or the two arrays differ in length. |
| `subject_receipt_unresolved` | A carried `receipt` is missing or fails strict decoding. |
| `subject_receipt_mismatch` | A `receipt_sha256` entry mismatches its carried receipt body. |
| `receipt_signature_invalid` | A receipt's ML-DSA-87 signature fails, or its signer is not trusted for the Receipt role. |
| `presenter_not_subject` | `presenter` is not the subject key of every carried receipt. |
| `presentation_signature_invalid` | The statement's ML-DSA-87 signature fails, or the presenter key does not resolve. |
| `presentation_binding_mismatch` | `verifier_nonce` or `audience` differs from the verifier's own. |
| `presentation_stale` | `issued_at` is in the future or older than the verifier allows, or `expires_at` has passed. |

Error envelopes follow `chio.error.v1`; see `spec/errors/README.md`.
