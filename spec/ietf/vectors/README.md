# Detached signing-wrapper v2 examples

These are public, synthetic known-answer tests for the proposed Chio signing
profile. Anyone can reproduce the keys. Never enroll them or use the test
signer for live data.

The two cases use the registered schema names `chio.capability.v1` and
`chio.receipt.v1` to exercise domain separation. Their seven-byte probe
`{"a":1}` is deliberately invalid as a typed capability or receipt. A successful
wrapper check confers no authority. The JSON container and its field names
are test data only.

## Reproduce

Use Python 3 and OpenSSL with ML-DSA-87 and seed-only key import. The checks
were exercised with Python 3.11 and OpenSSL 3.6.3. If needed, set `OPENSSL`
to the full path of the OpenSSL executable. From this directory run

```sh
python3 verify.py
python3 verify.py --emit | cmp - signing-wrapper-v2.json
```

The first command verifies the stored examples and exercises the refusals.
The second regenerates and checks public synthetic signatures in temporary
storage and compares the JSON byte for byte. Neither command updates the
stored file. Its SHA-256 is
`fa3fcc294cf78961986aabd562cd449fc19727655ce369fa0de294d80ffb4fcc`.

## Byte recipe

1. For each lowercase role, `capability` or `receipt`, append the role to
   `chio.public.wrapper-probe.v2/` and hash the UTF-8 bytes with SHA-256.
   Use the 32-byte result as the ML-DSA-87 key generation seed.
2. Hash `chio.key-id.v1`, a zero octet, `pk1`, a zero octet and the 2,592
   encoded public key octets together with SHA-256. The 64 lowercase hex
   digits must match the role's independently fixed identifier in the
   verifier. Public key text is `pk1.` followed by unpadded base64url.
3. Start with the ASCII bytes of `chio.signing-wrapper.v2` and one zero
   octet. Append the raw SHA-512 digest of the UTF-8 schema name, then the
   raw SHA-512 digest of the canonical body. No newline occurs in either
   hash input. The result is 152 octets. The verifier checks the exact
   canonical probe bytes. It implements no general JSON canonicalizer.
4. Use pure ML-DSA-87 with the empty context on those 152 octets. Only the
   known-answer generator fixes the 32 randomness octets to zero. Normal
   hedged signing can produce different valid signatures. Encode the 4,627
   signature octets as `sig1.` followed by unpadded base64url.
5. The `former_*` fields authenticate an 88-byte control input using the
   same key, the v1 prefix and two SHA-256 digests. This checks that the
   control signature is well formed before testing its failure against v2.
   No protocol fallback is permitted.

## Refusals

For each role the verifier rejects the former signature on the current
wrapper, a changed body `{"a":2}`, the other schema name, the bare body and
a one-bit signature mutation. Five additional checks reject a mismatched
role, another role's identifier, another role's public key, a padded
signature and whitespace in the field that promises canonical bytes.

The recipe follows the detached probes in `xtask/src/pq_vectors.rs` and the
test-only signer in `crates/core/chio-core-types/src/crypto/kat.rs` at research
revision `f991dd1de084a580fa9a7ad973ded229fc5b5ef6`. These examples are an
independent OpenSSL rendering. They do not establish a Rust implementation
match, a complete conformance corpus, key custody or deployment readiness.

## Check the reader artifact

Run `node spec/ietf/vectors/check-appendix.mjs` from the repository root
with Node.js 26.7.0. This reads the prepped XML, unfolds the example,
checks its wrapper bytes, verifies the signature and rejects the same
signature over a changed schema and a changed body independently.
This path uses Node's OpenSSL backend and no private key.

## Threshold approval projection

Run `node spec/ietf/vectors/check-approval.mjs` with Node.js 26.7.0.
It creates ephemeral ML-DSA-87 keys and independently verifies outer,
link and root signatures. It compares the reconstructed projection
with an explicitly constructed unsigned object. Re-signing preserves
identity, while changing the issuer, a limit or application data named
`signature` changes it. A valid outer signature cannot rescue an
invalid embedded signature. The signed-token hash differs from the
required projection. These partial synthetic objects isolate identity
and do not exercise grant validation or a kernel.
