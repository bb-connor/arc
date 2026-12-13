//! Receipt lineage can only be signed for an admitted Finding memory write.
use super::KernelAuthorities;
use crate::kernel::responses::FindingLineageAttempt;
use crate::KernelError;
use chio_core_types::crypto::AuthorityRole;
use chio_core_types::receipt::lineage::ReceiptLineageStatement;

impl KernelAuthorities {
    /// A retry must authenticate the existing statement against the same
    /// independently constructed body. Never sign over conflicting history.
    pub(in crate::kernel) fn sign_or_verify_finding_lineage(
        &self,
        attempt: FindingLineageAttempt<'_>,
        retained: Option<ReceiptLineageStatement>,
    ) -> Result<ReceiptLineageStatement, KernelError> {
        let slot = &self.receipt;
        if slot.signer.role() != AuthorityRole::Receipt || slot.id != slot.key.id() {
            return Err(KernelError::OutputWithheld);
        }
        let body = attempt.into_body(self, &slot.key)?;
        let invalid = || {
            KernelError::ReceiptSigningFailed(
                "Finding lineage does not match the original Receipt authority".into(),
            )
        };
        let statement = match retained {
            Some(existing) => existing,
            None => {
                ReceiptLineageStatement::sign(body.clone(), &slot.signer).map_err(|_| invalid())?
            }
        };
        if statement.body() != body
            || statement.kernel_key.as_bytes() != slot.key.as_bytes()
            || !statement
                .verify_signature(&slot.key)
                .map_err(|_| invalid())?
        {
            return Err(invalid());
        }
        Ok(statement)
    }
}
