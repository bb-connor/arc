# chio-did architecture

## Responsibility and boundary

The crate owns canonical `did:chio` identifiers and their resolution to a
checked key, and the W3C DID document view of a checked key. Its public
surface is `DidChio`, `BoundDid`, `DidDocument`, `DidError`, `ResolveOptions`,
`DidService` and the service type constants.

An identifier names a `KeyId`: the SHA-256 of a domain label, the signing-key
kind constant and the ML-DSA-87 public key bytes. A resolved `BoundDid` binds
the identifier to a key whose id was recomputed and compared. It does not
establish possession of the private key, key trust or admission to a kernel.
Consumers verify signatures and apply their own authority policy.

## Structure

| Source | Responsibility |
| --- | --- |
| `src/lib.rs` | DID parsing, resolution, service constructors, errors, unit tests. |
| `src/document.rs` | `BoundDid::document`, the `DidDocument` reader and writer, the `AKP` JWK, unit tests. |
| `src/fuzz.rs` | Feature-gated parser, resolution and service fuzz entry point. |
| `tests/integration_smoke.rs` | Resolution through a key set with service metadata. |

`DidChio` is a copyable newtype over `KeyId`. `BoundDid` keeps its DID and key
private, and only `DidChio::resolve` builds one. `DidService` exposes
serializable fields so consumers can exchange service metadata.

## Data and control flow

`FromStr` checks the exact `did:chio:` prefix, then hands the suffix to
`KeyId::from_hex`, which accepts exactly 64 characters of `[0-9a-f]`.
`Display` and Serde use the same text form; deserialization goes through
`FromStr`.

`DidChio::resolve` asks the caller's `KeyResolver` for the id. No key is
`Unresolved`. A key is accepted only if `PublicKey::id()`, which the key type
computes from its bytes, equals the DID's id; otherwise the result is
`KeyMismatch`. The check is made here even though `KeySet` re-hashes on load,
because a key directory is another `KeyResolver` implementation and the binding
must not depend on it.

`BoundDid::document` copies the bound DID and key and the services in
`ResolveOptions`, after checking that every service id is a non-empty fragment
of the DID, that no id repeats and that every endpoint is HTTPS. Serialization
writes the `@context` array of the DID v1 and Controlled Identifiers v1
contexts (in that order; `CID v1` defines `JsonWebKey` and `publicKeyJwk`, and
the two share no protected term with a different definition), one `JsonWebKey` method `#key-1` controlled by
the DID, `authentication` and `assertionMethod` naming it, and the services.
The method's `publicKeyJwk` is the RFC 9964 section 3 `AKP` JWK: `kty` `AKP`,
`alg` `ML-DSA-87` (required by RFC 9964) and `pub`, the 2,592 key bytes in
unpadded base64url (RFC 7515 section 2). `pub` is the `pk1.` key text without
its label and is decoded by the same strict decoder, which refuses padding,
other alphabets, non-zero trailing bits and any other length.

The reader (`Deserialize for DidDocument`) accepts exactly that `@context`
array and refuses unknown members at every level, so a private `priv` or `d` member, a `kid` or a second key form is an
error. It requires exactly one verification method with the DID's `#key-1` id
and the DID as controller, the key's recomputed id to equal the DID's
(`KeyMismatch` otherwise), `authentication` and `assertionMethod` to name
exactly that method, and the service rules above. Every document the writer
emits reads back to itself.

`ResolveOptions::with_service` appends service objects in caller order.
`DidService::receipt_log` and `passport_status` derive fragment identifiers and
call the HTTPS URL constructor. Ordinal zero has no numeric suffix; subsequent
ordinals use one-based suffixes beginning with `-2`.

## Trust and invariants

Only the `did:chio` method is parsed here. Every other DID method fails the
prefix check, and nothing resolves over the network.

`KeyResolver` returns only ML-DSA-87 signing keys. A seal key has an id of the
same shape under a different kind constant, so no signing key hashes to it and
its DID never resolves. A pre-cutover DID that carried key bytes parses as a
key id and is refused as `Unresolved`.

The document is a view for outside consumers. The reader returns no key;
Chio obtains keys only through a `KeyResolver`. An outside resolver that does
not know the `AKP` key type gets no key and fails closed.

Revocation and suspension are not decided here. A resolver that withholds a
revoked or suspended key makes the DID `Unresolved`.

HTTPS validation proves URL scheme and syntax. It does not contact the endpoint,
verify its owner, or bind the service to a signed document. A caller can
construct or deserialize a service with arbitrary public fields; use
constructors when their checks are required.

## Dependencies

`chio-core-types` provides `KeyId`, `PublicKey` and `KeyResolver`. `url` parses
service URLs, and Serde supplies the text form and service serialization.
`thiserror` names parser, resolution and constructor failures. `fuzz` adds
`arbitrary` and JSON decoding for fuzz inputs.

## Verification

Run `cargo test -p chio-did` for parser, resolution, key-mismatch, seal-key,
pre-cutover text, Serde, document shape and round trip, refused key types,
`kty`, `alg` and `pub` values, foreign references, service fragment and HTTPS
rejection cases.
The tests operate locally with deterministic keys. They exercise neither remote
DID discovery nor endpoint ownership.
