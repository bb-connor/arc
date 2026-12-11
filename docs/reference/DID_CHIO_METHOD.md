# `did:chio` Method

**Status:** profile for the `chio-pq-1` suite. Normative rules are in
[CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 5 (key identity) and
[PROTOCOL.md](../../spec/PROTOCOL.md) section 4.4 (identity).

---

## Overview

`did:chio` is the only DID method Chio accepts or emits. A `did:chio` names a
Chio key by its `KeyId`.

Format:

```text
did:chio:{64-hex-KeyId}
```

Example (the key id is illustrative):

```text
did:chio:3b9f0c2a7d14e8f65a0b1c9d2e3f4a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5
```

The method-specific identifier is exactly the `KeyId` that signed bodies
already carry in members such as `issuer`, `subject` and `signer`. The DID and
the body member are the same value, with and without the `did:chio:` prefix.

A `KeyId` is the SHA-256 of the domain string `chio.key-id.v1`, a zero byte,
a private kind constant and the raw public-key bytes. It is written as 64
lowercase hexadecimal characters. An uppercase hex digit, a `0x` prefix or any
other length is refused. [CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 5
defines it.

Chio accepts and emits no other DID method.

## Self-certifying binding

The DID does not contain the key. An ML-DSA-87 public key is 3,460 characters
as `pk1.` text, far too long to repeat in every issuer, subject and verifier
field. The DID holds the key's hash instead.

The binding is self-certifying. Anyone who holds the key proves that it
belongs to the DID by hashing it. No registry and no certificate authority is
involved. A bare DID no longer yields a key on its own: the verifier must
obtain the key bytes and check that their `KeyId` equals the DID.

A new key has a new `KeyId`, and so a new DID. Rotation from one key to the
next is recorded in the key directory, not in the DID.

## Resolution

A resolver obtains the public key for a `did:chio` from one of three sources,
and only these ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 5.2):

1. **Pinned configuration.** The verifier's configuration lists trusted key
   ids and their keys (trust mode A).
2. **The key directory.** The verifier pins a cold root and resolves keys
   through the key log of `chio-keyring` (trust mode B). In mode B the key is
   returned only if it is enrolled for the role the call site expects and its
   status at the artifact's anchored log position permits verification.
3. **The `keys` side table.** An unsigned table of `pk1.` keys carried beside
   the signed artifact on its transport envelope. This is how a credential,
   passport or presentation stays verifiable across trust domains with no
   network resolver. The resolver re-hashes every entry and refuses the whole
   table if two different keys share one `KeyId`.

Resolution proves which bytes a DID names. It grants no trust. Trust comes
from the role binding: the key id must also be pinned, or enrolled in the key
directory, for the role the verifier expects
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) sections 7 and 8).

The resolver lives in the `chio-did` crate and is exposed in the CLI:

```text
chio did resolve --did did:chio:...
chio did resolve --public-key pk1....
```

`TODO(pq-code)`: confirm the CLI flags, including how the CLI is given a key
source (pinned configuration, key directory or side table) for a bare DID.

## DID document

The DID document is a derived W3C view for consumers outside Chio. Chio never
parses a DID document to obtain a key. It always resolves the `KeyId` through
one of the three sources above.

The resolved document contains:

- `@context` with `https://www.w3.org/ns/did/v1` and the Multikey context
- one `verificationMethod` entry for the ML-DSA-87 key
- `authentication` referencing that entry
- `assertionMethod` referencing that entry

The verification method shape is:

```json
{
  "id": "did:chio:<KeyId>#<KeyId>",
  "type": "Multikey",
  "controller": "did:chio:<KeyId>",
  "publicKeyMultibase": "u<base64url(varint(0x1212) || key bytes)>"
}
```

The multicodec code `0x1212` (`mldsa-87-pub`) has draft status in the
multicodec table. `TODO(pq-code)`: confirm the document shape, the
verification method id and the multibase form against `chio-did` once it is
rewritten; the plan names both a Multikey view and an RFC 9964 `AKP` JWK view
for external consumers.

## Use in credentials and tokens

- **Credential and presentation proofs.** The proof names the issuer key as
  `did:chio:<KeyId>#<KeyId>` and carries the signature as a `sig1.` value. The
  signature is ML-DSA-87 over signing wrapper v2 under the artifact's schema
  id. The proof carries no key and no algorithm name. The proof `type` is a
  fixed constant with no year in it. `TODO(pq-code)`: the proof type name.
- **JWTs.** Chio-issued JWTs use RFC 9964 JOSE: `kty` `AKP`, `alg`
  `ML-DSA-87`, and `kid` equal to the signing key's `KeyId` in hex
  ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 4).
- **TLS.** A Chio leaf certificate carries one URI SAN `did:chio:<KeyId>`
  naming the service's Chio identity. `TODO(pq-code)`: confirm against
  `chio-pki`.

## Optional services

Resolvers may attach receipt-log service endpoints when the local environment
knows where a subject's receipt log is published.

Chio ships one service type here:

- `ChioReceiptLogService`

CLI example:

```text
chio did resolve \
  --did did:chio:... \
  --receipt-log-url https://trust.example.com/v1/receipts
```

That produces a `service` entry like:

```json
{
  "id": "did:chio:...#receipt-log",
  "type": "ChioReceiptLogService",
  "serviceEndpoint": "https://trust.example.com/v1/receipts"
}
```

Multiple `--receipt-log-url` flags are allowed. They are emitted
deterministically as `#receipt-log`, `#receipt-log-2`, and so on.

## Current boundary

In this profile:

- `did:chio` parsing over a `KeyId`, with lowercase-hex canonicalization
- resolution through pinned configuration, the key directory or the `keys`
  side table, with the `KeyId` recomputed from the key bytes
- DID document output for any resolved ML-DSA-87 key
- optional receipt-log service attachment
- Agent Passport verification on top of `did:chio`

Not in this profile:

- `did:chio:update` receipt flows
- external DID-method registration work
