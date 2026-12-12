# Cryptographic wire decoding

This guide describes the proposed `chio-pq-1` cutover. The source review
below uses the local candidate
`9897f9d648e72783ecd9c9e227a20cc382255b0a`. Paths are relative to
`crates/core/chio-core-types/` at that revision unless stated otherwise.
The [suite specification](../../spec/CHIO-PQ-1.md) sections 5 and 6 govern
key identity and encodings. A successful parse establishes only the wire
shape. Callers must still check signatures, identity, role, time, scope
and policy.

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

### Hex values in the candidate

| Rust entry point | Accepted input | Output |
| --- | --- | --- |
| `KeyId::from_hex` | Exactly 64 lowercase hexadecimal characters without a prefix | `KeyId::to_hex` emits the same form. |
| `Keypair::from_seed_hex` | Exactly 64 ASCII hex digits of either case, optionally preceded by `0x` | The signer consumes 32 seed bytes. Never emit these in logs. |
| `Hash::from_hex` | Exactly 64 hex digits of either case, optionally preceded by `0x` | JSON serialization emits `0x` and 64 lowercase digits. `Hash::to_hex` omits the prefix. |

A `KeyId` hashes a domain string, a private kind constant and the raw key
bytes with SHA-256. The kind constant appears only in the hash input. A
generic hash parser would accept spellings that a key identifier must
refuse. Use the parser for the field and retain any stricter rule of the
artifact family. The seed parser above describes a Rust helper, not the
format of an operator seed file.

The [ABI 2 error assignments](../reference/BINDINGS_API.md#abi-2-error-assignments)
distinguish a malformed key ID (38) from a well-formed ID that cannot
be resolved for the required role (41). Neither case permits a signature
verification attempt.

See `src/crypto/key_id.rs`, `src/crypto/wire.rs` (`seed_from_hex`) and
`src/hashing.rs` (`Hash` and `hash_serde`).

## Decoding order

Section 6 specifies this order for the four labeled text forms. Stop at
the first failed check.

1. **Total length.** Compare the encoded byte length with the length
   for the expected type, including its label and dot. Do not trim,
   normalize or decode the input first.
2. **Label.** Match the expected label exactly, including case and dot.
   A different label cannot change the expected type.
3. **Canonical base64url.** No padding, no characters outside the base64url
   alphabet, and zero trailing bits in the last character.
4. **Decoded length.** The decoded byte count equals the raw length in the
   table.
5. **Key check.** A public key passes the FIPS 204 or FIPS 205 public-key
   decoding check.

**Two failures in one input.** For each of the four forms, start with
a valid value, uppercase its first letter and drop the final byte. The
decoder must report the length failure before inspecting the label.
Restore the missing byte while keeping the uppercase letter. The decoder
must now report the label failure before decoding any base64url data.
The original value is the positive control. For example, a `PK1.` value
of 3,459 bytes fails on length and one of 3,460 bytes fails on its label.

The candidate text constructors build typed bytes. For example,
`SealPublicKey::from_text` computes the key ID and `verify_seal` later
constructs the SLH-DSA verifying key. A text parse alone does not establish
cryptographic validity or trust. `TODO(pq-code)` Verify where each
public-key check runs at cutover and record the two-failure test for all
four labels.

## Allocation bounds

The candidate decodes into a fixed-length destination. No decoder grows
that destination in response to input. `src/crypto/base64url.rs` checks
the encoded length against the destination size in `decode_exact` and
validates the alphabet and unused bits as it decodes.

| Text | Decoder | Destination |
| --- | --- | --- |
| `pk1.` | `src/crypto/wire.rs`, `decode_public_key_text` | 2,592-byte array |
| `sig1.` | `src/crypto/wire.rs`, `decode_signature_text` | 4,627-byte array |
| `rpk1.` | `src/crypto/seal.rs`, `SealPublicKey::from_text` | 64-byte array |
| `rsig1.` | `src/crypto/seal.rs`, `SealSignature::from_text` | 29,792-byte vector converted to shared storage |

These sizes describe the destination for one value. They exclude copies,
shared storage, transport buffers and a JSON deserializer's scratch space.
Endpoints must bound body size, read time, delegation depth and the size
of any `keys` table separately.

## Binary forms

No binary form carries a label or a kind byte. SQLite stores keys, signatures
and seals as raw BLOBs of exactly the raw lengths above, and the column type
says which value it holds. Key ids, digests and seeds stay hex in SQLite text
columns. A BLOB of any other length is refused on read.

## Keys carried beside an artifact

A verifier can resolve a key ID from pinned configuration, the key
directory or an unsigned `keys` table on the transport envelope. The
table maps claimed key IDs to `pk1.` values. Recompute each ID from the
decoded key and compare it with the member name. Reject the entire table
on a mismatch or repeated member, even if the repeated value is identical.
Index the result by recomputed ID. The candidate implements these checks
in `src/crypto/key_set.rs` (`KeySetVisitor` and `from_untrusted_entries`).

The table supplies key bytes. Trust still requires a pin or enrollment
for the role expected by the verifier. See
[CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) sections 5.2 and 8.

## What the parser refuses

For a key, signature or seal, the expected label is mandatory. Refuse
all other spellings, including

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

The planned HTTP interface presents a token in a request body and returns
a random 32-byte handle. The server binds the handle to the presenting
peer certificate, proof of possession under the subject key, or both.
A session alone cannot bind a handle. See
[CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 17.

## Regression evidence

These are source references at the candidate revision, without execution
results. The signing and seal tests live in separate files.

| File | Tests and scope |
| --- | --- |
| `src/crypto.rs` | `key_id_hex_is_strict` checks case, length, whitespace and prefix rejection. |
| `tests/crypto_wire_bounds.rs` | `oversized_text_is_refused_before_decoding`, `wrong_label_padding_whitespace_and_case_are_refused` and `nonzero_trailing_bits_are_refused` exercise ML-DSA text. `serde_accepts_borrowed_and_owned_strings_without_requesting_a_copy` covers string inputs and invalid JSON types. `hash_serde_borrows_input_and_preserves_prefixed_wire_format` checks generic hash spelling. |
| `tests/seal.rs` | `seal_text_round_trips_and_strict_decoding_holds` covers both SLH-DSA labels, JSON, the alphabet and trailing bits. `ml_dsa_signature_is_not_a_seal` rejects a signing key or signature used as seal material. |
| `tests/key_set.rs` | `one_id_with_two_keys_rejects_the_whole_set` supplies a false claimed ID. It does not construct a SHA-256 collision. `deserialize_refuses_repeated_member_and_bad_id_text` covers duplicate names and malformed IDs. |

The repository target `fuzz/fuzz_targets/capability_receipt.rs` exercises
typed token and receipt parsing. It does not directly exercise all four
decoders. `TODO(pq-code)` Confirm fuzz coverage of each label and replay
the final conformance vectors against the reviewed implementation.
