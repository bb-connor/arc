# `did:chio` Method

**Status:** v1 profile

---

## Overview

`did:chio` names the ML-DSA-87 keys used by agents, kernels, and capability
authorities. The identifier is the key's `KeyId`: the SHA-256 of the public
key, written as 64 lowercase hex characters.

Format:

```text
did:chio:{64-lowercase-hex-key-id}
```

Example:

```text
did:chio:80f2b577472e6662f46ac2e029f4b2d1300f889bc767b3de1f7b63a4c562fd8f
```

The parser refuses upper case, a `0x` prefix, whitespace, a fragment, a query,
any other length, and every other DID method.

## Resolution

The identifier holds no key. The resolver in the `chio-did` crate looks the key
id up through a caller-supplied key resolver: a key directory, or the `keys`
table of a signed envelope. It then recomputes the id of the key it gets back
and refuses the key if the id differs from the DID's id. Resolution never
touches the network.

Whether a resolved key is trusted, current, revoked or suspended is the
resolver's decision. A resolver that withholds a key leaves the DID
unresolved. Production callers supply a resolver that withholds keys revoked
or suspended at the artifact's anchored position.

The resolved DID Document always contains:

- `@context: ["https://www.w3.org/ns/did/v1", "https://www.w3.org/ns/cid/v1"]`
- one `verificationMethod` entry at `#key-1`
- `authentication` referencing `#key-1`
- `assertionMethod` referencing `#key-1`

The verification method shape is:

```json
{
  "id": "did:chio:...#key-1",
  "type": "JsonWebKey",
  "controller": "did:chio:...",
  "publicKeyJwk": { "kty": "AKP", "alg": "ML-DSA-87", "pub": "<base64url>" }
}
```

`publicKeyJwk` is an `AKP` JWK (RFC 9964). `pub` is the 2,592-byte ML-DSA-87
public key in unpadded base64url. Chio's own reader accepts only this form.

## Optional Services

A resolver may attach service endpoints when the local environment knows where
a subject's receipt log or passport status is published. Every endpoint must be
an `https` URL.

Chio ships two service types:

- `ChioReceiptLogService`
- `ChioPassportStatusService`

A receipt-log service entry looks like this:

```json
{
  "id": "did:chio:...#receipt-log",
  "type": "ChioReceiptLogService",
  "serviceEndpoint": "https://trust.example.com/v1/receipts"
}
```

Several endpoints of one type are numbered in order: `#receipt-log`,
`#receipt-log-2`, and so on; passport status uses `#passport-status`,
`#passport-status-2`, and so on.

## Current Boundary

Shipped now:

- `did:chio` parsing and canonical rendering
- key-checked DID document resolution through a caller's key resolver
- `JsonWebKey` verification method output with an `AKP` ML-DSA-87 key
- optional receipt-log and passport-status service attachment
- Agent Passport verification on top of `did:chio`

Not shipped yet:

- `did:chio:update` receipt flows
- key rotation receipts
- external DID-method registration work
