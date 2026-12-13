//! Original native capture and exact post-return artifacts, not caller markers.
use super::*;

pub(super) fn require_original(
    connection: &Connection,
    operation: &AdmissionOperationV1,
    initialized: &SecurityParticipantStateInitialization,
    intent: &NativeSecurityOutputJoinRequestV1,
    require_payload: bool,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<(), AdmissionOperationStoreError> {
    operation.validate()?;
    if operation.state() != AdmissionOperationState::Finalizing
        || operation.binding().kind() != AdmissionOperationKind::ToolDispatch
        || operation.native_dispatch_ledger_digest().is_none()
        || operation
            .provider_attempt()
            .is_none_or(|attempt| attempt.is_caller_report() && !attempt.is_native_caller_report())
    {
        return Err(invalid(
            "native output requires original kernel-owned capture",
        ));
    }
    super::super::dispatch_ledger::verify_capture_attachment_initialized(
        connection,
        operation,
        Some(initialized),
    )?;
    let original =
        super::super::super::retained_request::load_retained_request_tx(connection, operation)?
            .ok_or_else(|| invalid("native output lacks its original retained request"))?;
    original.validate_native_security_authority(&initialized.admission_binding()?)?;
    let joined =
        super::super::history::load_for_operation(connection, operation.binding().operation_id())?
            .ok_or_else(|| invalid("native output cannot adopt an absent input join"))?;
    if joined.authority != initialized.authority
        || joined.initialization != initialized.digest
        || &joined.request.key != intent.key()
        || AdmissionOperationV1::from_persisted(joined.operation)?.version() >= operation.version()
    {
        return Err(invalid(
            "native output differs from its original input custody",
        ));
    }
    if let Some(raw) = crate::tool_outcome_store::verify_native_output_artifacts(
        connection,
        operation,
        intent,
        require_payload,
        authorities,
    )? {
        if operation
            .provider_attempt()
            .is_some_and(|attempt| attempt.is_native_caller_report())
        {
            let frame = super::super::super::caller_dispatch_context::load(connection, operation)?
                .ok_or_else(|| invalid("native caller output lost physical release custody"))?;
            let (nonce, authority) =
                super::super::super::execution_nonce::verify_reservation_with_authority(
                    connection,
                    operation,
                    authorities,
                )?
                .ok_or_else(|| invalid("native caller output lost physical nonce issuance"))?;
            let custody = raw
                .caller_delivery_evidence
                .as_ref()
                .ok_or_else(|| {
                    invalid("native caller output requires private signed delivery evidence")
                })?
                .validate_native_original(
                    &authority,
                    operation,
                    &original,
                    &nonce,
                    &frame,
                    authorities,
                )
                .map_err(invalid)?;
            if raw.security_invocation_context.as_ref() != Some(custody.security_context()) {
                return Err(invalid(
                    "native caller output changed its frozen release identity",
                ));
            }
        }
        original.validate_native_security_context(
            raw.security_invocation_context
                .as_ref()
                .ok_or_else(|| invalid("native output lacks its admitted security identity"))?,
        )?;
        let request = chio_core::canonical::UntrustedJsonText::from_wire(
            raw.request_canonical_json.as_bytes(),
            64 * 1024 * 1024,
        )
        .and_then(|input| input.decode_signed())
        .map_err(invalid)?;
        original.validate_request_material(&request)?;
    }
    Ok(())
}
