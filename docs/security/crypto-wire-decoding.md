# Cryptographic wire decoding

`chio-core-types` decodes public keys, signatures, seals, key ids and seeds from
untrusted text. A successful parse creates transport material, not verified
authority. Callers must still verify signatures, identity, role, time, scope
and policy at their authorization boundary.

This page is a guide to the single-suite (`chio-pq-1`) wire grammar. The
normative rules are in [CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 6
(encodings) and section 5 (key identity). Where this page and the spec differ,
the spec wins.

## One grammar, one shape per value

Chio has one cryptographic suite and no algorithm negotiation. Every key and
signature value has exactly one shape: a fixed label, a dot, then base64url
without padding (RFC 4648 section 5). There is no composite value, no
algorithm member and no prefix that selects a scheme. The label says which
value it is, and the position in the artifact says which label is expected.

| Label | Content | Raw bytes | Text length (characters, with label) |
| --- | --- | --- | --- |
| `pk1.` | ML-DSA-87 public key | 2,592 | 3,460 |
| `sig1.` | ML-DSA-87 signature | 4,627 | 6,175 |
| `rpk1.` | SLH-DSA-SHA2-256s public key | 64 | 91 |
| `rsig1.` | SLH-DSA-SHA2-256s signature (seal) | 29,792 | 39,729 |

Hex values:

| Value | Text form |
| --- | --- |
| `KeyId` | Exactly 64 lowercase hexadecimal characters, no prefix (32 bytes) |
| Signing seed | The 32-byte FIPS 204 seed, as 64 hexadecimal characters |
| Digest | SHA-256, as 64 lowercase hexadecimal characters |

A `KeyId` is the SHA-256 of a domain string, a private kind constant and the
raw key bytes ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 5). The kind
constant is a hash input only. It does not appear in any text or binary form.
An uppercase hex digit, a `0x` prefix or any length other than 64 characters
is refused. `TODO(pq-code)`: confirm the seed and digest parsers apply the
same lowercase-only rule as `KeyId`.

## Decoding order

Each value is decoded in this order. Every step fails closed, and a later step
never runs after an earlier one fails:

1. **Label.** The label matches the label expected at that position. A
   `pk1.` value where `rpk1.` is expected, or the reverse, is refused, and so
   is a `sig1.` value where `rsig1.` is expected.
2. **Total length.** The text length equals the length in the table above.
   This check runs before any byte is decoded.
3. **Canonical base64url.** No padding, no characters outside the base64url
   alphabet, and zero trailing bits in the last character.
4. **Decoded length.** The decoded byte count equals the raw length in the
   table.
5. **Key check.** A public key passes the FIPS 204 or FIPS 205 public-key
   decoding check.

A signature or seal that passes these steps is still only bytes. The
cryptographic verifier applies the full FIPS 204 or FIPS 205 checks, and the
caller decides whether the key is trusted for the expected role
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 8).

## Allocation bounds

Every accepted value has one exact length, so the parser needs no scan and no
growable buffer:

- The parser checks the exact text length (step 2) before it decodes. An
  oversized or undersized value is refused without decoding any of it.
- Each value decodes directly into a fixed-size array of the raw length.
- There is no nested or composite value, so there is no recursion and no
  recursion depth to bound.
- The largest text value Chio decodes is an `rsig1.` seal at 39,729
  characters. The largest raw value is the 29,792-byte seal.

`TODO(pq-code)`: confirm the private module name (today `crypto::wire`) and
that every label decodes into a fixed-size array with no intermediate vector.

These bounds cover the work the key, signature and hash parsers do. They do
not cover an enclosing transport buffer or a JSON deserializer's
escape-processing scratch buffer. Endpoints must keep their own body-size and
read-time limits. Parsing an artifact that carries many keys or signatures,
such as a delegation chain or a `keys` side table, needs an artifact-level
limit as well (see [sizes](#sizes)).

## Binary forms

No binary form carries a label or a kind byte. SQLite stores keys, signatures
and seals as raw BLOBs of exactly the raw lengths above, and the column type
says which value it holds. Key ids, digests and seeds stay hex in SQLite text
columns. A BLOB of any other length is refused on read.

## Keys carried beside an artifact

Signed bodies carry key ids, never full public keys. A full key travels in
pinned configuration, in the key directory, or in an unsigned `keys` side
table on the transport envelope. The side table is untrusted. The verifier
decodes each entry as a `pk1.` value, recomputes its `KeyId` from the bytes,
and refuses the whole table if two different keys produce one `KeyId`. An
entry never names its own id. [CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section
5.2 gives the exact procedure. A key found in the side table proves which bytes
a key id names. It grants no trust.

## What the parser refuses

Any value that is not one of the four labels above is refused at step 1. This
includes:

- bare hex keys and signatures of any length,
- `p256:` and `p384:` DER hex,
- any `hybrid:` value,
- a label from a suite the parser does not implement (for example a future
  `pk2.`; see [CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 13).

Non-string JSON values in a key, signature or key id position are refused.

## Sizes

ML-DSA-87 values are large, so artifact sizes grow. Typical sizes from
[CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 17:

| Item | Size |
| --- | --- |
| Receipt | about 6 KB |
| Capability at delegation depth 3 | about 25 KB |
| Sealed checkpoint head | about 46 KB |

A capability token does not fit in an HTTP header. It is presented once in a
request body and referenced afterwards by a random 32-byte handle bound to the
session that presented it ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section
17). DPoP proofs travel in the request body.

## Regression evidence

The wire tests cover, for each label:

- each step of the decoding order, with a value that fails only that step,
- a label swap in each direction (`pk1.` and `rpk1.`, `sig1.` and `rsig1.`),
- padding, a non-alphabet character and non-zero trailing bits,
- a value one character short and one character long, refused before
  decoding,
- borrowed and owned string deserialization, and non-string JSON values,
- canonical round trips of real keys, signatures and seals,
- a `keys` side table with two different keys for one `KeyId` (conformance
  negative vector 9 in [CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 19).

`TODO(pq-code)`: name the test files and the fuzz target once the wave-1
parser lands, and confirm the existing `tests/crypto_wire_bounds.rs` is
rewritten for the four labels.
