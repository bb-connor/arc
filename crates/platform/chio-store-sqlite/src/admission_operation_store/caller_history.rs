//! Borrow the original evidence for one caller report in the owner's transaction.
use super::{caller_dispatch_context, execution_nonce, invariant, retained_request};
use chio_kernel::admission_operation::{
    AdmissionAuthorityUse, AdmissionOperationStoreError, AdmissionOperationV1,
    OriginalAdmissionAuthorities, OriginalAdmissionAuthority,
};
use chio_kernel::caller_delivery::CallerDeliveryHistory;
use rusqlite::Connection;

/// The caller supplies the operation checked in this same snapshot. Loading it
/// again through the participant projection would re-enter outcome validation.
pub(crate) fn with_caller_history<T>(
    connection: &Connection,
    operation: &AdmissionOperationV1,
    authorities: &dyn OriginalAdmissionAuthorities,
    apply: impl FnOnce(Option<&CallerDeliveryHistory<'_>>) -> Result<T, AdmissionOperationStoreError>,
) -> Result<T, AdmissionOperationStoreError> {
    if !operation
        .provider_attempt()
        .is_some_and(|attempt| attempt.is_caller_report())
    {
        return apply(None);
    }
    if connection.is_autocommit() {
        return Err(invariant(
            "caller history requires the operation's transaction",
        ));
    }
    let original = retained_request::load_retained_request_tx(connection, operation)?
        .ok_or_else(|| invariant("caller history lost its original request"))?;
    let frame = caller_dispatch_context::load(connection, operation)?
        .ok_or_else(|| invariant("caller history lost its dispatch context"))?;
    // Keep the exact authority used to verify the reservation at its original time.
    let (nonce, authority) =
        execution_nonce::verify_reservation_with_authority(connection, operation, authorities)?
            .ok_or_else(|| invariant("caller history lost its nonce reservation"))?;
    authority.require_binding(operation.binding(), AdmissionAuthorityUse::Historical)?;
    apply(Some(&CallerDeliveryHistory {
        authority: &authority,
        operation,
        original: &original,
        nonce: &nonce,
        frame: &frame,
        authorities,
    }))
}

/// Historical evidence authenticates the signed return. The first writer also
/// needs independent, still-live permission for the same two original slots.
/// The provider must fence this grant until completion of the transaction.
pub(crate) fn fresh_caller_authority(
    history: &CallerDeliveryHistory<'_>,
) -> Result<OriginalAdmissionAuthority, AdmissionOperationStoreError> {
    let fresh = execution_nonce::checked_authority(
        history.operation,
        AdmissionAuthorityUse::Fresh,
        history.authorities,
    )?;
    let prior = history.authority;
    if fresh.dispatch_key() != prior.dispatch_key()
        || fresh.dispatch_key().as_bytes() != prior.dispatch_key().as_bytes()
        || fresh.receipt_key() != prior.receipt_key()
        || fresh.receipt_key().as_bytes() != prior.receipt_key().as_bytes()
    {
        return Err(AdmissionOperationStoreError::Fenced);
    }
    Ok(fresh)
}
