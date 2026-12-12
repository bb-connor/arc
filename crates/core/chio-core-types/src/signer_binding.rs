use alloc::format;

use crate::canonical::{CanonicalBytes, CanonicalJsonWitness};
use crate::crypto::{
    sign_checked_for_identity, PublicKey, Signer, SigningMessage, SigningOutcome, SigningWrapper,
};
use crate::error::{Error, Result};

/// Refuse to sign an artifact whose embedded key is not the signer's key.
pub(crate) fn ensure_signer_matches_embedded_key(
    signer: &dyn Signer,
    embedded_key: &PublicKey,
    artifact: &str,
    field: &str,
) -> Result<()> {
    let actual_key = signer.public_key()?;
    if *embedded_key == actual_key {
        return Ok(());
    }
    Err(Error::InvalidPublicKey(format!(
        "{artifact} {field} does not match signing key"
    )))
}

/// Retain the artifact's selected identity across a rotating signer call:
/// the outcome must come from `embedded_key` and verify under it.
pub(crate) fn sign_wrapped_for_embedded_key(
    embedded_key: &PublicKey,
    signer: &dyn Signer,
    schema_id: &str,
    canonical: &CanonicalBytes<CanonicalJsonWitness>,
) -> Result<SigningOutcome> {
    let wrapper = SigningWrapper::new(schema_id, canonical)?;
    sign_checked_for_identity(signer, embedded_key, SigningMessage::wrapper(&wrapper)).map_err(
        |error| match error {
            Error::InvalidPublicKey(_) | Error::SigningFailed(_) => Error::InvalidSignature(
                "signer returned an artifact from a different identity".into(),
            ),
            other => other,
        },
    )
}

#[cfg(test)]
#[path = "signer_binding_tests.rs"]
mod tests;
