# Cryptographic wire decoding

`chio-core-types` decodes public keys, signatures, signing seeds and hashes from
untrusted text. A successful parse creates transport material, not verified
authority. Callers must still verify signatures, identity, time, scope and policy
at their authorization boundary.

## Finite grammar and allocation bounds

Every Chio signature is ML-DSA-87 (FIPS 204). A public key has one text form:
`pk1.` followed by unpadded base64url. A signature has one text form: `sig1.`
followed by unpadded base64url. Release-manifest, sealed-archive and cold-root
seals use SLH-DSA-SHA2-256s (FIPS 205) with the text forms `rpk1.` and
`rsig1.`. The private `crypto::wire` module and `crypto::seal` decode these
forms. There is no other accepted spelling. Hex, `0x`-prefixed and
algorithm-prefixed key and signature text reject.

Decoding checks, in this order: the total text length against a suite
constant, the label, the base64url alphabet, and that unused trailing bits are
zero. The length check runs before any decoding, so oversized input rejects
without allocation. Padding, whitespace and the standard base64 alphabet
reject. Decoded values go directly into fixed-size arrays.

| Material | Decoded size | Text length |
| --- | --- | --- |
| Signing seed or hash | Exactly 32 bytes | 64 hex digits |
| ML-DSA-87 public key (`pk1.`) | Exactly 2,592 bytes | Exactly 3,460 characters |
| ML-DSA-87 signature (`sig1.`) | Exactly 4,627 bytes | Exactly 6,175 characters |
| SLH-DSA-SHA2-256s public key (`rpk1.`) | Exactly 64 bytes | Exactly 91 characters |
| SLH-DSA-SHA2-256s signature (`rsig1.`) | Exactly 29,792 bytes | Exactly 39,729 characters |

A key is named by its `KeyId`: SHA-256 over a domain tag, a kind constant and
the key bytes, written as 64 lowercase hex digits. Seal keys use a different
kind constant, so a seal key never resolves where a signing key is expected.

## Serialization compatibility

Keys and signatures serialize only in their labelled text form. Signing seeds
accept an optional lowercase `0x` prefix. Hash serialization keeps its `0x`
prefix, and hash input accepts it with or without the prefix. Hex digits in
seeds and hashes are case-insensitive. Borrowed and owned string deserializers
both work through one private string visitor shared by keys, signatures and
hashes, without asking the deserializer for a new owned string. Non-string
JSON values reject.

Length validation can change which error is returned for a value that has both
the wrong size and invalid content. Invalid material does not become accepted.

These bounds cover work performed by the crypto and hash parsers, not an
enclosing transport buffer or deserializer's escape-processing scratch buffer.
Endpoints must retain body-size and read-time limits. This change does not
establish an end-to-end memory bound for arbitrary JSON documents.

## Regression evidence

`tests/crypto_wire_bounds.rs` checks that oversized and deeply nested key and
signature text rejects with the length error, both through direct parsing and
through JSON deserialization. It also checks that a wrong length is reported
before a wrong label, that wrong labels, padding, whitespace and case changes
reject, that nonzero trailing bits reject, and that hex and algorithm-prefixed
forms reject. Property tests check that arbitrary text never panics and that
keys and signatures round-trip through their text form.

The existing `chio-tee-fips` workflow executes the wire tests
and checks their exact listed and executed inventory.
The same job builds `no_std` WASM with no default features.
A cross-target build is not a browser execution test.

On native `std` builds, ML-DSA-87 runs through `aws-lc-rs`. `no_std` and WASM
builds use a portable backend. Using `aws-lc-rs` alone is not evidence of a
validated FIPS module or a qualified deployment.
See the [launch ledger](launch-plan.md) for the
remaining full-runtime qualification gates.

## Compliance and product-truth review (October 1, 2026)

The [compliance and product-truth review](../history/reviews/2026-10-01-compliance-product-truth-review.md) re-verified at `122414b48e` the product defects behind the repository's compliance, security and supply-chain claims: 69 findings, 3 High. Open findings against cryptographic claims and verification:

- **KG9, Medium.** `crates/core/chio-core-types/src/crypto.rs:1029,1095` and its README still call
  the `fips` feature "FIPS 140-3 validated"; it builds `aws-lc-sys`, and no Chio build uses a module
  validated under FIPS 140-3.
- **KG15, Low.** The `aws-lc-rs` fork changes no compiled code but is the only cause of the red cargo-vet.
