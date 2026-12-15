//! Keep the external launch pin across the core receipt signing operation.
use super::CageReceiptError;
use chio_core::crypto::{
    registered_wrapper_schema_role, PublicKey, RoleSigner, Signer, SigningMessage, SigningOutcome,
};
use chio_core::error::{Error, Result};
use chio_core::receipt::body::CHIO_RECEIPT_SCHEMA;

pub(super) struct PinnedReceiptSigner<'a> {
    signer: &'a RoleSigner,
    trusted: &'a PublicKey,
}

impl<'a> PinnedReceiptSigner<'a> {
    pub(super) fn new(
        signer: &'a RoleSigner,
        trusted: &'a PublicKey,
    ) -> std::result::Result<Self, CageReceiptError> {
        // The signer must hold the role the schema table gives the receipt
        // schema, refused here by name before any custody call.
        if registered_wrapper_schema_role(CHIO_RECEIPT_SCHEMA) != Some(signer.role()) {
            return Err(CageReceiptError::UntrustedSigner);
        }
        Ok(Self { signer, trusted })
    }

    fn require_pin(&self, actual: &PublicKey) -> Result<()> {
        // PublicKey equality alone compares IDs.
        if actual.id() != self.trusted.id() || actual.as_bytes() != self.trusted.as_bytes() {
            return Err(Error::SignerKeyMismatch);
        }
        Ok(())
    }
}

impl Signer for PinnedReceiptSigner<'_> {
    fn public_key(&self) -> Result<PublicKey> {
        let key = self.signer.public_key()?;
        self.require_pin(&key)?;
        Ok(key)
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
        // The backend may rotate after the initial body selection. Check the
        // active key on both sides of custody and the atomic outcome itself.
        self.public_key()?;
        let outcome = self.signer.sign(message)?;
        self.require_pin(&outcome.public_key)?;
        self.public_key()?;
        Ok(outcome)
    }
}

pub(super) fn signing_error(error: Error) -> CageReceiptError {
    match error {
        Error::SignerKeyMismatch => CageReceiptError::UntrustedSigner,
        Error::InvalidSignature(_) | Error::SignatureRejected => CageReceiptError::InvalidSignature,
        other => CageReceiptError::Chio(other),
    }
}
