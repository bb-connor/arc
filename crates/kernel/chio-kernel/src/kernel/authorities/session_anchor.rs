//! A session transition can use only the original installation's Receipt slot.

use super::KernelAuthorities;
use crate::kernel::session_ops::SessionAnchorAttempt;
use crate::KernelError;
use chio_core_types::crypto::AuthorityRole;
use chio_core_types::session::{SessionAnchor, CHIO_SESSION_ANCHOR_SCHEMA};

impl KernelAuthorities {
    pub(in crate::kernel) fn sign_session_anchor(
        &self,
        attempt: SessionAnchorAttempt<'_>,
    ) -> Result<SessionAnchor, KernelError> {
        let mismatch = || {
            KernelError::ReceiptSigningFailed(
                "invalid session anchor signature or Receipt selection".into(),
            )
        };
        let body = attempt.into_body(self)?;
        let slot = &self.receipt;
        if slot.signer.role() != AuthorityRole::Receipt
            || body.schema != CHIO_SESSION_ANCHOR_SCHEMA
            || body.kernel_key.id() != slot.id
            || body.kernel_key.as_bytes() != slot.key.as_bytes()
        {
            return Err(mismatch());
        }
        // The installed FrozenSigner also checks the backend's returned
        // key bytes. Verify the complete wrapper under the independent pin.
        let anchor = SessionAnchor::sign(body.clone(), &slot.signer).map_err(|_| mismatch())?;
        if anchor.kernel_key.as_bytes() != slot.key.as_bytes()
            || anchor.body() != body
            || !anchor.verify_signature(&slot.key).map_err(|_| mismatch())?
        {
            return Err(mismatch());
        }
        Ok(anchor)
    }
}
