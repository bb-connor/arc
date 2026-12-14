//! Authority pins come from trusted configuration or verified policy.
use crate::validate::FindingError;

use chio_core_types::crypto::{KeyId, RoleKeyResolver};
use chio_core_types::receipt::lineage::{SignedExportEnvelope, SignedExportPayload};

/// Require both the independent pin and enrollment for the schema role.
pub fn verify_pinned_envelope<T: SignedExportPayload + Clone>(
    envelope: &SignedExportEnvelope<T>,
    pinned_authority: &KeyId,
    label: &'static str,
    keys: &dyn RoleKeyResolver,
) -> Result<(), FindingError> {
    if envelope.signer != *pinned_authority {
        return Err(FindingError::AuthorityMismatch(label));
    }
    envelope
        .clone()
        .verify(keys)
        .map(|_| ())
        .map_err(|error| match error {
            chio_core_types::Error::UnresolvedSigner { .. } => {
                FindingError::UnresolvedSigner(label)
            }
            chio_core_types::Error::SignerKeyMismatch => FindingError::AuthorityMismatch(label),
            _ => FindingError::EnvelopeSignatureInvalid(label),
        })
}
