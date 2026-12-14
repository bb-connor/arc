//! Generic governance charters and case evaluation for the Chio protocol.
//!
//! This crate is used to author and evaluate governance charters and to
//! authorize governed actions against a signed lease. It defines the
//! capability-lease artifacts and action classes (scoped observation,
//! delegated action, narrow destructive), governance-receipt artifacts, and
//! verification helpers. It builds on the listing surface in `chio-listing`.

#![forbid(unsafe_code)]

use chio_core_types::{
    crypto::{AuthorityRole, RoleKeyResolver},
    ensure_schema_role,
    receipt::lineage::{SignedExportEnvelope, SignedExportPayload},
    Error,
};
pub use chio_listing as listing;
use error::GovernanceAuthorizationError;

pub mod authorization;
pub mod error;
pub mod evaluation;
pub mod generic;
pub mod lease;
pub(crate) mod validation;

// Call sites fix the expected role. B1 resolves the registered
// role and signer ID, checks key identity, then verifies the wrapper.
fn verify_export<T: SignedExportPayload + Clone>(
    envelope: &SignedExportEnvelope<T>,
    role: AuthorityRole,
    keys: &dyn RoleKeyResolver,
) -> Result<(), GovernanceAuthorizationError> {
    ensure_schema_role(T::SCHEMA_ID, role)
        .and_then(|()| envelope.clone().verify(keys))
        .map(|_| ())
        .map_err(|error| match error {
            Error::SignatureRejected => GovernanceAuthorizationError::InvalidSignature,
            Error::UnresolvedSigner { role } => {
                GovernanceAuthorizationError::UnresolvedSigner { role }
            }
            other => GovernanceAuthorizationError::Crypto(other.to_string()),
        })
}

#[cfg(test)]
mod tests;
