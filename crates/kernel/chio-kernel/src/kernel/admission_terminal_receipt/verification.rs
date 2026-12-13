use super::{
    AdmissionCleanupAction, AdmissionCleanupActionKind, AdmissionCleanupActionState,
    AdmissionOperation, KernelError,
};

/// A terminal receipt is the operation's sole forward-only outbox. Establish
/// uniqueness before filtering by state. A completed row alongside a pending
/// row is conflicting evidence, even if the pending payload looks correct.
pub(super) fn terminal_action(
    actions: Vec<AdmissionCleanupAction>,
    operation: &AdmissionOperation,
) -> Result<AdmissionCleanupAction, KernelError> {
    let mut receipts = actions
        .into_iter()
        .filter(|action| action.kind() == AdmissionCleanupActionKind::TerminalReceipt);
    let action = receipts.next().ok_or_else(|| {
        KernelError::Internal(format!(
            "terminal operation {} has no exact signed receipt action",
            operation.operation_id()
        ))
    })?;
    if receipts.next().is_some()
        || action.operation_id() != operation.operation_id()
        || action.request_binding_hash() != operation.request_binding_hash()
        || !matches!(
            action.state(),
            AdmissionCleanupActionState::Pending
                | AdmissionCleanupActionState::Claimed
                | AdmissionCleanupActionState::Completed
        )
    {
        return Err(KernelError::Internal(
            "terminal operation changed its signed receipt action binding".to_string(),
        ));
    }
    Ok(action)
}

#[cfg(test)]
mod tests;
