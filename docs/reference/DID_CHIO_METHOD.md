# `did:chio` Method

**Status:** v1 profile

---

## Overview

`did:chio` is Chio's DID method for the ML-DSA-87 keys used by agents,
kernels, and capability authorities. The identifier names a key by its
`KeyId`: 64 lowercase hex characters, a SHA-256 digest of the public key.

Format:

```text
did:chio:{64-lowercase-hex-character-key-id}
```

Example:

```text
did:chio:80f2b577472e6662f46ac2e029f4b2d1300f889bc767b3de1f7b63a4c562fd8f
```

The parser requires `did:chio:` followed by exactly 64 lowercase hex
characters. Upper case, a `0x` prefix, other lengths, a fragment, a query, and
every other DID method are refused.

## Resolution

The resolver lives in the `chio-did` crate. The identifier holds only the key
id, not the key. Resolution never touches the network:

1. The caller supplies a key resolver, such as a key directory or the `keys`
   table of a signed envelope.
2. The resolver returns the public key for the DID's key id.
3. `chio-did` recomputes the id of that key and refuses it unless it equals
   the DID's key id.

A missing key leaves the DID unresolved. Only ML-DSA-87 signing keys resolve;
an SLH-DSA seal key never does. Whether a resolved key is trusted, current,
revoked, or suspended is a check for the resolver and the verifier.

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
  "publicKeyJwk": {
    "kty": "AKP",
    "alg": "ML-DSA-87",
    "pub": "..."
  }
}
```

`pub` is the 2,592-byte ML-DSA-87 public key in unpadded base64url (3,456
characters). It is the `pk1.` text form of the key without the `pk1.` label.

Chio's document reader accepts only this form. It refuses another
verification method type, `kty` or `alg`, a `pub` that is not one canonical
ML-DSA-87 key, an unknown member, and a key whose id is not the DID's key id.

## Optional Services

A resolved document can carry service entries. Each endpoint must be an HTTPS
URL. Chio ships two service types:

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

Several entries of one type get the ids `#receipt-log`, `#receipt-log-2`, and
so on. Passport status entries use `#passport-status`, `#passport-status-2`,
and so on.

## Current Boundary

Shipped now:

- `did:chio` parsing of a 64-character lowercase hex key id
- resolution through a caller's key resolver, with a key id check
- DID documents with one `JsonWebKey` verification method holding an `AKP`
  ML-DSA-87 key
- receipt-log and passport-status service entries
- Agent Passport verification on top of `did:chio`

Not shipped yet:

- `did:chio:update` receipt flows
- key rotation receipts
- external DID-method registration work
