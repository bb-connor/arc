# chio-core-types

`chio-core-types` owns Chio's shared capability, receipt, manifest, session,
canonical JSON, hashing, and signing vocabulary. Kernels and adapters use this
substrate without importing the larger domain facade in `chio-core`.

## Usage

Validate raw JSON before using its canonical bytes as signed input:

```rust
use chio_core_types::canonical_json_bytes_from_str;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = canonical_json_bytes_from_str(r#"{"b":2,"a":1}"#)?;
    assert_eq!(bytes, br#"{"a":1,"b":2}"#);
    assert!(canonical_json_bytes_from_str(r#"{"a":1,"a":2}"#).is_err());
    Ok(())
}
```

Typed-value serializers cannot recover duplicate keys discarded by an earlier
parser. Select the strict raw-text entry point at an untrusted signing boundary.

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `default`  | Yes | Enables `std` and `tenant-index`. |
| `std`  | Yes | Enables hosted dependency features, `thiserror` and, off wasm32, the aws-lc-rs ML-DSA-87 backend; disabling defaults selects `no_std + alloc` source and the RustCrypto `ml-dsa` backend. |
| `kat`  | No | Exposes `crypto::kat::KatSigner`, a deterministic signer for known-answer vectors. Never for real keys. |
| `kani`  | No | Selects `sha2/force-soft` for portable SHA-256 verification. |
| `delegation`  | No | Compatibility no-op; recursive delegation is always compiled. |

Every signature is ML-DSA-87 (FIPS 204), pure and hedged, with an empty
context. Backend availability alone does not establish a deployment's
certification. WASM builds enable `getrandom/js` through a target-specific
dependency.

## Guarantees

- `canonical_json_bytes_from_str` rejects duplicate keys and invalid signing
  number representations before canonicalization.
- `CanonicalBytes<CanonicalJsonWitness>` exposes immutable serializer-produced
  bytes for signing and hashing.
- `validate_attenuation` requires the child's scope to be a subset of its parent.
- `sign_wrapped` and every artifact `sign` take a `&dyn Signer`, sign the
  152-byte signing wrapper over canonical bytes under a registered schema id,
  refuse an unregistered id, and verify each signature under the key the
  signer reports before returning it.
- `verify_wrapped` checks against the caller's pinned key and returns an error
  on any refusal.
- Public keys are `pk1.` text and signatures `sig1.` text; decoding refuses
  every other spelling. `PublicKey` equality compares its `KeyId`.
- `KeySet` indexes keys by the `KeyId` this crate recomputes from each key's
  bytes and refuses the whole set on a claimed id that does not match, two
  keys under one id, or a repeated entry.
- `RoleSigner` binds a signer to one of 40 `AuthorityRole`s and refuses,
  before the inner signer runs, any wrapper schema id whose row in the
  schema-to-role table names another role or that has no row. Only the two
  exempt roles sign JWS or DSSE input.
- `DisjointRoleKeys` rejects duplicate local pins on construction and reload.
  Flow, semantic root, key-log quorum and offline kernel recovery each have
  a separate role. Channel funding, reservation approval, release
  publication and economic anchoring also require separate keys.
  Verification still requires the local policy pin.
- The signed registry (`KNOWN_SIGNED_ARTIFACT_SCHEMAS`) holds 451 known
  schema ids. 40 of them, listed in `UNSIGNED_BODY_SCHEMAS`, tag unsigned
  bodies: they stay registered, have no role row, and every signing and
  verifying entry point refuses them. `EXEMPT_PAYLOAD_TYPES` lists DSSE
  payload types such as `chio.proof-room.bundle.v1`: they are not wrapper
  ids, have no role row, and only an `ExemptDsse` signer signs their DSSE
  input.
- `verify_seal` checks an SLH-DSA-SHA2-256s seal (`rpk1.` key, `rsig1.`
  signature, empty context) over a signing wrapper. The crate verifies seals
  and never makes them.
- `SignedSealDelegation` is the cold root's `chio.seal.key-delegation.v1`
  statement (card f1-seal): it delegates or revokes one seal key for exactly
  its class's scope set. `verify` checks the shape and the pinned cold
  root's seal and returns a `VerifiedSealDelegation`. The id is in
  `COLD_ROOT_SEAL_SCHEMAS` and has no role.
- `SignedOperatorEnrolment` is the cold root's
  `chio.seal.operator-enrolment.v1` statement (card f1-seal 5.3): out of
  log, it enrols or revokes the bootstrap key of one derived key-log id.
  `verify` checks the shape and the pinned cold root's seal and returns a
  `VerifiedOperatorEnrolment`. The id is in `COLD_ROOT_SEAL_SCHEMAS` and has
  no role.

## Status

The substrate is implemented and marked `publish = false` in this workspace.
It supplies validation primitives; callers own admission, trusted key selection,
clock inputs, replay state, and durable storage. Generated schema bindings are
regenerate-only artifacts outside the crate-root public exports.

## Related

- [Architecture](ARCHITECTURE.md)
- [Canonical JSON contract](../../../spec/PROTOCOL.md#41-canonical-json)
- [Unified facade](../chio-core/README.md)

## License

See the workspace [license](../../../LICENSE).
