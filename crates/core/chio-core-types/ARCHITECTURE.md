# chio-core-types architecture

## Responsibility and boundary

This crate owns shared protocol representations and their data/crypto helpers.
Its public surface includes capability tokens, scopes, receipts, manifests,
session messages, canonical JSON, ML-DSA-87 signing, hashes, and Merkle proofs.
It also exports shared evidence families consumed by runtime and domain crates.
The implementation is `no_std + alloc` when default features are disabled.
The default `std` feature enables hosted dependency features and error derives.
The substrate does not own a runtime, durable database, or trusted issuer set.

## Structure

`canonical.rs` implements serialization and immutable canonical-byte witnesses.
Its `signed_json.rs`, `untrusted.rs`, and `secret.rs` support distinct parsing
and secret-buffer paths.
`crypto.rs` and `crypto/` implement the `Signer` trait, the two ML-DSA-87
backends, the `pk1.`/`sig1.` text forms, `KeyId`, and verification helpers.
`capability/` splits scope, token, attenuation, validation, approval, identity,
and trust-policy concerns into separate modules.
`receipt/` splits bodies, decisions, signing, validation, metadata, lineage,
checkpoints, security, and economics.
`session/` separates identifiers, operations, payloads, ownership, and roots.
`manifest.rs`, `hashing.rs`, `merkle.rs`, and `merkle_steps.rs` supply shared
contract and digest primitives.
`src/_generated/` holds schema-derived artifacts outside crate-root exports.

## Data and control flow

Typed values pass through `serde_json::to_value` into canonical serialization.
Raw signing text instead enters `canonical_json_bytes_from_str`, which validates
input constraints before canonicalization.
`CanonicalBytes` wraps the resulting immutable buffer with a witness.
`Keypair::sign_wrapped` and the `&dyn Signer` helpers sign the 152-byte
signing wrapper v2 (prefix, SHA-512 of the schema id, SHA-512 of the body)
over that buffer under a registered schema id; an unregistered id refuses
before any signing call. Every signer outcome is verified under the key it
reports before it is returned. `verify_wrapped` and `verify_wrapped_bytes`
take the pinned key and the expected schema id from the caller. JWS signing
inputs and DSSE pre-authentication encoding are the only bytes signed without
the wrapper, through `SigningMessage::exempt` and `verify_exempt` with a named
`ExemptFormat`.
`KeySet` is the verifier's map from `KeyId` to `PublicKey`; it recomputes
every id and fails closed on any inconsistent entry. `RoleSigner` wraps a
`Signer` with one `AuthorityRole`. It checks each wrapper's schema digest
against the role's rows in `signed_artifact/roles.rs` (plus the two any-role
key-custody schemas) and refuses without calling the inner signer; a verifier
applies the same table through `ensure_schema_role`. Root seals are
SLH-DSA-SHA2-256s signatures made off-host; `verify_seal` checks one over a
wrapper under a pinned `SealPublicKey`, whose `KeyId` uses the `rpk1` kind so
it never equals a signing key's id.
Consumers can retain the canonical body without rebuilding it.
Capability attenuation compares a child scope with the parent scope.
Delegation-chain helpers additionally operate on signed link sequences.
Receipt and manifest consumers choose the applicable validation and signature
APIs before admitting artifacts to their own runtime.

## Trust and invariants

Canonical object keys use UTF-16 code-unit ordering.
Raw signing readers reject duplicate keys and unsafe number representations.
The typed-value serializer cannot detect keys an earlier parser discarded.
The witness constructor is private outside serializer-backed constructors.
`validate_attenuation` accepts only `child.is_subset_of(parent)`.
Signature validity and authority selection are separate caller concerns.
A valid signature does not establish revocation status or enforce invocation
budgets without runtime state.
There is one signature suite, ML-DSA-87, and no algorithm field on the wire.
`PublicKey` equality, hashing and ordering compare its SHA-256 `KeyId`, which
only this crate computes from the key bytes.
Feature selection alone supplies no certification or operational acceptance.

## Dependencies

Serde represents typed wire data; serde_json parses and constructs JSON values.
aws-lc-rs signs and verifies ML-DSA-87 on hosted `std` builds; RustCrypto
`ml-dsa` does so without `std` and on wasm32. RustCrypto `slh-dsa` verifies
SLH-DSA-SHA2-256s seals; no signing entry point of it is called outside tests.
SHA-2 supplies digest operations.
Ryu supports canonical number formatting; hex supplies wire digest encoding.
Zeroize supports secret-buffer handling.
`chio-security-types` supplies shared security contract types.
The `kat` feature adds a deterministic known-answer signer.
The `kani` feature selects software SHA-256 for verification work.
The delegation feature names remain compatibility switches with no gating effect.

## Verification

`tests/canonical_signature_boundary.rs` checks byte stability and signed-body
boundaries, including tampering cases.
`tests/signed_json.rs` exercises existing writers and strict signing readers.
`tests/untrusted_json.rs` exercises the separate untrusted JSON representation.
`tests/property_capability_algebra.rs` exercises scope algebra properties.
`tests/_generated_check.rs` checks generated artifact consistency.
Run `cargo test -p chio-core-types` for default coverage.
Run `cargo check -p chio-core-types --no-default-features` for portable source.
Run `cargo test -p chio-core-types --features kat` for the known-answer tests.
These tests exercise the substrate's encoding, signing, and scope rules.
Complete kernel deployments require their own integration evidence.
