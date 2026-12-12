# `did:chio` Method

**Status:** profile for the `chio-pq-1` suite. Normative rules are in
[CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 5 (key identity) and
[PROTOCOL.md](../../spec/PROTOCOL.md) sections 4.4 (identity) and 4.6 (key
log and revocation).

The key words MUST, MUST NOT, SHOULD and MAY are to be read as described in
RFC 2119 and RFC 8174 when, and only when, they appear in capitals.

---

## Overview

Wave 2 target (cards w2a, w2b). Not built.

`did:chio` is the only DID method Chio accepts or emits. A `did:chio` names a
Chio key by its `KeyId`. It holds no key.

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
lowercase hexadecimal characters. A parser MUST refuse an uppercase hex
digit, a `0x` prefix and any other length.
[CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 5 defines it.

Chio accepts and emits no other DID method. `did:web`, `did:key` and
`did:jwk` are refused as inputs.

There is no reader for the earlier key-bearing form of `did:chio`, in which
the 64 hex characters were a public key. Such a DID parses as a `KeyId`
that no resolver knows, and resolution refuses it as `Unresolved`.

## Self-certifying binding

Wave 2 target (cards w2a, w2b). Not built.

The DID does not contain the key. An ML-DSA-87 public key is 3,460 characters
as `pk1.` text, far too long to repeat in every issuer, subject and verifier
field. The DID holds the key's hash instead.

The binding is self-certifying. Anyone who holds the key proves that it
belongs to the DID by hashing it. No registry and no certificate authority is
involved. A bare DID never yields a key on its own: the verifier obtains the
key bytes from a resolver and checks that their `KeyId` equals the DID.

A new key has a new `KeyId`, and so a new DID. Rotation from one key to the
next is recorded in the key directory, not in the DID.

## Resolution

Wave 2 target (cards w2a, w2b). Not built.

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

Resolution rules:

1. Resolution is local. There is no network resolution.
2. The resolver asks the key source for the DID's `KeyId`. If the source has
   no key for it, resolution fails with `Unresolved`.
3. The resolver MUST check that the returned key's `KeyId` equals the DID,
   even when the source already re-hashes. If it differs, resolution fails
   with `KeyMismatch`.
4. Only an ML-DSA-87 public key resolves. A seal key (SLH-DSA, `rpk1.`) has a
   `KeyId` of the same shape, but its DID never resolves.
5. A text that lacks the `did:chio:` prefix fails with `InvalidPrefix`. A
   suffix that is not a valid `KeyId` fails with `InvalidMethodSpecificId`.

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

## Deactivation

Wave 2 target (cards w2a, w2b). Not built.

A `did:chio` has no create, update or deactivate operation of its own. Its
state is the state of its key in the key directory
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md), key status and revocation
section).

1. Positions are tree sizes. A DID is deactivated for every artifact
   anchored at or after its key's `deactivated_position`: the tree size that
   first includes the key's `Retire`, `Revoke` or `Suspend` event, or the
   `Recover` that replaces it. A resolver in mode B returns no key for such
   an artifact.
2. A DID resolves for an artifact anchored at `p` only when
   `activated_position <= p < deactivated_position`. The artifact is judged
   by the key-log events with `sequence < p`.
3. A provisional `Revoke` or `Retire` deactivates the DID provisionally. A
   verifier reports it as provisional until a sealed head covers it.
4. A deactivated DID is never reactivated. A key id is never re-used, and
   no event returns a key to `Active`. A replacement key has a new DID.

In mode A there is no key log, so deactivation is the removal of the key id
from pinned configuration. `TODO(pq-code)`: the DID resolution metadata, if
any, that reports deactivation to outside consumers.

## DID document

Wave 2 target (card w2b part B). Written, not merged.

The DID document is a derived W3C view for consumers outside Chio. Chio never
takes a key from a DID document. Keys come only through the key resolver,
from the three sources above. A document is built only from a DID whose
key has been resolved and checked. Chio's document reader checks a document
and returns no key.

The document contains:

- `@context`, exactly `["https://www.w3.org/ns/did/v1",
  "https://www.w3.org/ns/cid/v1"]`. The `cid/v1` context defines
  `JsonWebKey` and a protected, scoped `publicKeyJwk`. Both contexts are
  protected, and the terms they share are defined identically. The reader
  accepts this array and no other value.
- `id`, the DID.
- exactly one `verificationMethod` entry for the ML-DSA-87 key.
- `authentication` referencing that entry.
- `assertionMethod` referencing that entry.
- `service`, the optional services below.

The verification method is a `JsonWebKey` (W3C Controlled Identifiers 1.0,
section 2.2.3) whose `publicKeyJwk` is an `AKP` JWK (RFC 9964 section 3,
published May 2026 from draft-ietf-cose-dilithium-11):

```json
{
  "id": "did:chio:<KeyId>#key-1",
  "type": "JsonWebKey",
  "controller": "did:chio:<KeyId>",
  "publicKeyJwk": {
    "kty": "AKP",
    "alg": "ML-DSA-87",
    "pub": "<base64url, no padding, of the 2,592 public-key bytes>"
  }
}
```

1. The verification method id is always `did:chio:<KeyId>#key-1`. A DID
   names one key, so the fragment never varies.
2. `kty` MUST be `AKP` and `alg` MUST be `ML-DSA-87`. `pub` MUST be one
   canonical ML-DSA-87 public key in unpadded base64url. The JWK has no
   `kid`. The `KeyId` of the key decoded from `pub` MUST equal the DID's
   `KeyId`.
3. Unknown members are refused at every level: the document, the
   verification method, the JWK and each service. A JWK with `kid`, `priv`
   or `d` is refused.
4. Chio's reader accepts only this form. It MUST refuse a document whose
   verification method has any other `type`, a JWK with any other `kty` or
   `alg`, and a verification method id, controller or reference that is not
   this DID's.
5. An external DID resolver is outside Chio's control. It is boundary
   register row 23, `did-resolver-external`
   ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 16). A
   resolver that does not know `AKP` fails closed.

## Use in credentials and tokens

Wave 2 target (cards w2a, w2b). Not built.

- **Credential and presentation proofs.** The proof names the issuer key as
  `did:chio:<KeyId>#key-1` and carries the signature as a `sig1.` value. The
  signature is ML-DSA-87 over signing wrapper v2 under the artifact's schema
  id. The proof carries no key and no algorithm name. The proof `type` is a
  fixed constant with no year in it. `TODO(pq-code)`: the proof type name,
  fixed at the body freeze.
- **JWTs.** Chio-issued JWTs use RFC 9964 JOSE: `kty` `AKP`, `alg`
  `ML-DSA-87`, and `kid` equal to the signing key's `KeyId` in hex
  ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 4).
- **TLS.** A Chio leaf certificate carries one URI SAN `did:chio:<KeyId>`
  naming the service's Chio identity. `TODO(pq-code)`: confirm against
  `chio-pki`.

## Optional services

Resolvers may attach service endpoints when the local environment knows
where a subject's receipt log or passport status is published. The writer
and the reader apply the same rules, so every document Chio writes reads
back:

1. Every service id is a non-empty fragment of this DID. A foreign id is
   refused (`ForeignService`).
2. No service id repeats (`DuplicateService`).
3. Every `serviceEndpoint` is an `https` URL. An `http` endpoint is
   refused.

Chio ships two service types:

| Type | Fragment |
|---|---|
| `ChioReceiptLogService` | `#receipt-log` |
| `ChioPassportStatusService` | `#passport-status` |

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

Several services of one type are allowed. They are emitted
deterministically as `#receipt-log`, `#receipt-log-2`, and so on, and the
same way for `#passport-status`.

## Current boundary

In this profile:

- `did:chio` parsing over a `KeyId`, lowercase hex only
- local resolution through pinned configuration, the key directory or the
  `keys` side table, with the `KeyId` recomputed from the key bytes
- deactivation through the key directory
- DID document output for any resolved ML-DSA-87 key, with an `AKP`
  `JsonWebKey` verification method
- optional receipt-log and passport-status services
- Agent Passport verification on top of `did:chio`

Not in this profile:

- `did:chio:update` receipt flows
- external DID-method registration work
