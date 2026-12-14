//! The remote authority cannot select a signer for a terminal outcome.
use super::*;
use chio_kernel::admission_operation::AdmissionAuthorityUse;

impl RemoteAdmissionAuthority {
    pub(super) fn commit_enrolled_projection(
        &self,
        projection: &AdmissionTerminalProjection,
    ) -> Result<AdmissionTerminal, ReceiptStoreError> {
        let enrolled = self.enrolled.as_ref().ok_or(ReceiptStoreError::Fenced)?;
        let source = self
            .load_by_operation_id(&projection.context().operation_id)
            .map_err(operation_as_receipt_error)?
            .ok_or_else(|| ReceiptStoreError::NotFound("admission operation".to_owned()))?;
        let binding = source.binding();
        let usage = AdmissionAuthorityUse::Fresh;
        // This owned credential keeps the host rotation lease through the
        // acknowledgement. The response cannot supply a replacement identity.
        let original = enrolled
            .authorities
            .resolve(binding, AdmissionAuthorityUse::Fresh)
            .map_err(operation_as_receipt_error)?;
        original
            .require_binding(binding, usage)
            .map_err(operation_as_receipt_error)?;
        let slots = enrolled.current().map_err(operation_as_receipt_error)?;
        let signer = slots.receipt().map_err(|_| ReceiptStoreError::Fenced)?;
        let (envelope, expected) =
            SignedAdmissionTerminalProjectionV1::from_verified_with_terminal(
                &source,
                projection,
                &self.admission_projection_capabilities(),
                &signer,
                &original,
            )
            .map_err(|error| ReceiptStoreError::Conflict(error.to_string()))?;
        enrolled.current().map_err(operation_as_receipt_error)?;
        original
            .require_binding(binding, usage)
            .map_err(operation_as_receipt_error)?;
        let response: AdmissionTerminalWire = self
            .call(
                AdmissionAuthorityAction::CommitTerminalProjection,
                &CommitTerminalProjectionWire {
                    projection: envelope,
                },
            )
            .map_err(commit_error)?;
        // Once sent, a changed owner or a contradictory acknowledgement
        // cannot tell us whether the remote commit took effect.
        if enrolled.current().is_err() || original.require_binding(binding, usage).is_err() {
            return Err(ReceiptStoreError::OutcomeUnknown(
                "original admission authority changed during terminal commit".into(),
            ));
        }
        check_acknowledgement(expected, response)
    }
}

fn commit_error(error: RemoteAdmissionError) -> ReceiptStoreError {
    match error {
        RemoteAdmissionError::Transport(_) | RemoteAdmissionError::Protocol(_) => {
            ReceiptStoreError::OutcomeUnknown("remote terminal commit was not acknowledged".into())
        }
        RemoteAdmissionError::Authority(_) => receipt_error(error),
    }
}

fn check_acknowledgement(
    expected: AdmissionTerminal,
    response: AdmissionTerminalWire,
) -> Result<AdmissionTerminal, ReceiptStoreError> {
    let returned = AdmissionTerminal {
        operation_id: response.operation_id,
        state: response.state,
        replay: response.replay,
    };
    if returned != expected {
        return Err(ReceiptStoreError::OutcomeUnknown(
            "terminal acknowledgement differs from the verified projection".into(),
        ));
    }
    Ok(expected)
}

#[cfg(test)]
#[path = "projection_tests.rs"]
mod tests;
