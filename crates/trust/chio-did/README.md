# chio-did

`chio-did` parses and prints `did:chio` identifiers and resolves them to a
checked key. `did:chio:<64 lowercase hex>` names a `KeyId`, the SHA-256 name
of an ML-DSA-87 public key. The identifier holds no key: a key comes only from
a caller's `KeyResolver`, and resolution checks that the key hashes to the id.
Credentials use these identifiers for issuer and holder keys.

## Usage

Name a key, attach an HTTPS receipt-log endpoint, and resolve the DID through
the keys that arrived beside an artifact. Resolution performs no network
request; the endpoint is metadata supplied by the caller.

```rust
use std::str::FromStr;

use chio_core_types::crypto::KeySet;
use chio_core_types::Keypair;
use chio_did::{DidChio, DidService, ResolveOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = Keypair::from_seed(&[7; 32]).public_key();
    let did = DidChio::for_public_key(&key);
    let options = ResolveOptions::default().with_service(
        DidService::receipt_log(&did, 0, "https://trust.example.com/receipts")?
    );

    let keys = KeySet::from_untrusted_keys([key])?;
    let bound = DidChio::from_str(&did.to_string())?.resolve(&keys)?;
    assert_eq!(bound.did(), &did);

    let document = serde_json::to_string(&bound.document(&options)?)?;
    assert!(document.contains(r#""kty":"AKP""#));
    Ok(())
}
```

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `fuzz` | Off | Exposes the fuzz entry point and enables `arbitrary` and `serde_json`. |

## Guarantees

- `DidChio::from_str` requires `did:chio:` followed by exactly 64 lowercase hex
  characters, parsed by `KeyId::from_hex`. Upper case, `0x`, other lengths and
  every other DID method are refused.
- `DidChio` holds only the key id. No constructor keeps a key, and no function
  returns a key from the identifier alone.
- `DidChio::resolve` returns a `BoundDid` only when the resolver returns a key
  whose recomputed id is the DID's id. A missing key is `Unresolved`; a key with
  another id is `KeyMismatch`. Only ML-DSA-87 signing keys resolve, so a seal
  key's id never does.
- A key-bearing DID from before the cutover parses as a key id that no key
  hashes to, and is refused as `Unresolved`.
- `BoundDid::document` renders a W3C DID document whose one verification
  method, `#key-1`, is a `JsonWebKey` (W3C Controlled Identifiers 1.0, section
  2.2.3) with an `AKP` JWK: `kty` `AKP`, `alg` `ML-DSA-87`, `pub` the key in
  unpadded base64url (RFC 9964, published May 2026 from
  draft-ietf-cose-dilithium-11, section 3). Only a `BoundDid` builds one, so
  the key always hashes to the DID's id.
- Chio's document reader accepts only that form. Another verification method
  type, `kty` or `alg`, a `pub` that is not one canonical ML-DSA-87 key, an
  unknown member, a key whose id is not the DID's, a foreign method id,
  controller or reference, and a service that is not an HTTPS fragment of the
  DID are all refused. A resolver outside Chio that does not know `AKP` gets no
  key.
- `DidService::new` parses the URL and requires HTTPS. Direct construction or
  deserialization of public `DidService` fields bypasses that constructor.

## Status

Identifiers, resolution, the DID document view and its reader, and service
constructors are implemented. The reader does not hand out a key: keys come
only from a `KeyResolver`. Key trust, revocation and suspension are the resolver's
and the verifier's checks; service reachability and endpoint ownership require
caller checks.

## Related

- [Architecture](ARCHITECTURE.md)
- [Protocol identity](../../../spec/PROTOCOL.md#44-identity)
- [Credentials](../chio-credentials/README.md)

## License

[Workspace license](../../../LICENSE)
