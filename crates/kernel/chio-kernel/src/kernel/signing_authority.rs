//! Shared boot-selected authority for proposals and ordinary receipts.

use super::*;
use chio_core::crypto::{AuthorityRole, RoleSigner, Signer};
use chio_core::receipt::signing::ReceiptSigningHandle;
use chio_kernel_core::{ReceiptSigner, ReceiptSigningError};

/// Immutable receipt signing backend.
pub(super) struct KernelSigningAuthority {
    pub(super) backend: Arc<dyn Signer>,
}

impl KernelSigningAuthority {
    pub(super) fn classical(keypair: &Keypair) -> Self {
        Self {
            backend: Arc::new(keypair.clone()),
        }
    }
}

/// Sign a receipt body with `signer` bound to [`AuthorityRole::Receipt`].
///
/// The key is the one the caller signs receipts with today; the role binding
/// makes the core signer refuse every schema outside the receipt role.
pub(crate) fn sign_receipt_with_handle(
    body: chio_core::receipt::body::ChioReceiptBody,
    signer: Arc<dyn Signer>,
    handle: ReceiptSigningHandle,
) -> Result<chio_core::receipt::body::ChioReceipt, ReceiptSigningError> {
    let role_signer = RoleSigner::new(AuthorityRole::Receipt, signer);
    let receipt_signer = ReceiptSigner::new(&role_signer)?;
    chio_kernel_core::sign_receipt_with_handle(body, &receipt_signer, handle)
}

/// Kernel error text for a refused receipt signature.
pub(crate) fn receipt_signing_failed(error: ReceiptSigningError) -> KernelError {
    let message = match error {
        ReceiptSigningError::RoleMismatch { role } => {
            format!("receipt signer is bound to role {role}, not receipt")
        }
        ReceiptSigningError::SignerKeyMismatch => {
            "kernel signing key does not match receipt body kernel_key".to_string()
        }
        // WYSIWYS mismatch: the body claimed a `content_hash` the signer
        // could not reproduce from the canonical content, so the signature
        // is refused fail-closed.
        ReceiptSigningError::ContentHashMismatch {
            recomputed,
            claimed,
        } => format!(
            "receipt content_hash mismatch: body claimed {claimed} but signer \
             recomputed {recomputed} over the canonical content (WYSIWYS refused)"
        ),
        ReceiptSigningError::AdmissionMismatch => {
            "receipt body does not match verified admission".to_string()
        }
        ReceiptSigningError::SigningFailed(reason) => reason,
    };
    KernelError::ReceiptSigningFailed(message)
}

/// The identity `backend` signs receipts with now. An unreadable identity
/// refuses signing.
pub(crate) fn signing_identity(backend: &dyn Signer) -> Result<chio_core::PublicKey, KernelError> {
    backend
        .public_key()
        .map_err(|error| KernelError::ReceiptSigningFailed(error.to_string()))
}

impl ChioKernel {
    pub(super) fn freeze_receipt_signing_identity(
        &self,
    ) -> Result<crate::tool_outcome::FrozenReceiptSigningIdentityV1, KernelError> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let key = self.receipt_signing_public_key()?;
            Ok(crate::tool_outcome::FrozenReceiptSigningIdentityV1::new(
                key,
            ))
        }))
        .map_err(|_| {
            KernelError::ReceiptSigningFailed("receipt identity callback panicked".into())
        })?
    }

    pub(super) fn require_original_receipt_signer(
        &self,
        identity: &crate::tool_outcome::FrozenReceiptSigningIdentityV1,
    ) -> Result<(), KernelError> {
        let current = self.freeze_receipt_signing_identity()?;
        // Only a retained identity naming another signer is an item
        // refusal. Restoring that signer makes the operation recoverable.
        if identity.public_key() != current.public_key() {
            return Err(KernelError::AdmissionRecovery(Box::new(
                crate::admission_operation::AdmissionRecoveryError::Item {
                    kind: crate::admission_operation::AdmissionRecoveryFailureKind::ContractChanged,
                    detail: "original receipt signing authority is unavailable".into(),
                },
            )));
        }
        Ok(())
    }

    /// Current ordinary receipt signer. This is distinct from the classical
    /// capability authority returned by [`Self::public_key`].
    pub fn receipt_signing_public_key(&self) -> Result<chio_core::PublicKey, KernelError> {
        signing_identity(self.signing_authority.backend.as_ref())
    }

    /// The receipt signing backend, refused when its current identity is
    /// unreadable.
    pub(super) fn receipt_signing_backend(&self) -> Result<&dyn Signer, KernelError> {
        let backend = self.signing_authority.backend.as_ref();
        signing_identity(backend)?;
        Ok(backend)
    }
}
