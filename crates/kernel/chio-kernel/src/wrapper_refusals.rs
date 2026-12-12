//! Signatures every wrapper boundary refuses, made by the key that boundary
//! trusts: one over the raw canonical body and one over the wrapper under a
//! registered id the boundary does not verify.

use chio_core::canonical::{CanonicalBytes, CanonicalJsonWitness};
use chio_core::crypto::{verify_wrapped_bytes, Keypair, Signature};
use chio_test_support::stack::on_big_stack;
use ml_dsa::{ExpandedSigningKey, MlDsa87, B32};
use serde::Serialize;

/// Registered id that no kernel boundary verifies under.
const FOREIGN_SCHEMA_ID: &str = chio_core_types::CHIO_DECLASSIFICATION_GRANT_SCHEMA;

/// Both refused signatures over the canonical JSON of `body`, labelled for
/// assertion messages.
pub(crate) fn refused_signatures<T: Serialize>(
    key: &Keypair,
    body: &T,
) -> [(&'static str, Signature); 2] {
    refused_signatures_over(key, &CanonicalBytes::from_serializable(body).unwrap())
}

/// [`refused_signatures`] over canonical bytes the boundary already holds.
pub(crate) fn refused_signatures_over(
    key: &Keypair,
    canonical: &CanonicalBytes<CanonicalJsonWitness>,
) -> [(&'static str, Signature); 2] {
    let foreign = key
        .sign_wrapped(FOREIGN_SCHEMA_ID, canonical)
        .unwrap_or_else(|error| panic!("foreign wrapper signing failed: {error}"));
    let bare = bare_signature_control(key, FOREIGN_SCHEMA_ID, canonical, &foreign);
    [("raw canonical body", bare), ("foreign schema id", foreign)]
}

/// Change only the wrapper, keeping the signing key and canonical body fixed.
pub(crate) fn bare_signature_control(
    key: &Keypair,
    schema: &str,
    canonical: &CanonicalBytes<CanonicalJsonWitness>,
    wrapped: &Signature,
) -> Signature {
    let pinned = key.public_key();
    assert!(verify_wrapped_bytes(&pinned, schema, canonical, wrapped).is_ok());

    // Only the test signer can sign bare JSON. Portable ML-DSA needs a larger stack.
    let seed = key.seed_bytes();
    let public = pinned.clone();
    let body = canonical.as_bytes().to_vec();
    let bare = on_big_stack(move || {
        let signer = Box::new(ExpandedSigningKey::<MlDsa87>::from_seed(&B32::from(seed)));
        let verifier = signer.verifying_key();
        assert_eq!(verifier.encode().as_slice(), public.as_bytes().as_slice());
        let signature = signer
            .sign_deterministic(&body, &[])
            .unwrap_or_else(|_| panic!("bare ML-DSA signing failed"));
        let bare = Signature::from_bytes(signature.encode().as_slice())
            .unwrap_or_else(|_| panic!("invalid ML-DSA signature encoding"));
        let decoded = ml_dsa::Signature::<MlDsa87>::try_from(bare.as_bytes().as_slice())
            .unwrap_or_else(|_| panic!("invalid bare signature"));
        assert!(verifier.verify_with_context(&body, &[], &decoded));
        bare
    });
    assert!(matches!(
        verify_wrapped_bytes(&pinned, schema, canonical, &bare),
        Err(chio_core_types::Error::SignatureRejected)
    ));
    bare
}

/// A well-formed signature by `key` that covers none of the artifacts under
/// test.
pub(crate) fn unrelated_signature(key: &Keypair) -> Signature {
    key.sign_wrapped(
        FOREIGN_SCHEMA_ID,
        &CanonicalBytes::from_serializable(&"unrelated").unwrap(),
    )
    .unwrap()
}
