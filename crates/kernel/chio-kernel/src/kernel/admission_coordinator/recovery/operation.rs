//! One retained operation's recovery step; no invocation can be dispatched here.

use super::*;
use crate::admission_operation::{AdmissionRecoveryFailureKind as Kind, AdmissionRecoveryPhase};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use chio_kernel_core::VerifiedCapability;

pub(super) fn phase(operation: &AdmissionOperationV1) -> AdmissionRecoveryPhase {
    match operation.state() {
        AdmissionOperationState::Finalizing => AdmissionRecoveryPhase::Returned,
        AdmissionOperationState::DispatchCommitted => AdmissionRecoveryPhase::CommittedUnknown,
        AdmissionOperationState::Prepared
        | AdmissionOperationState::BrokerAttemptRegistered
        | AdmissionOperationState::BudgetAuthorized
        | AdmissionOperationState::ApprovalReserved
        | AdmissionOperationState::ReadyToDispatch
        | AdmissionOperationState::CapturePending
        | AdmissionOperationState::ApprovalRequired => AdmissionRecoveryPhase::BeforeDispatch,
        _ => AdmissionRecoveryPhase::Inspection,
    }
}

/// Startup recovery has no caller to deliver to. Once the terminal refusal is
/// committed and traced, a failed federation step withholds only the bilateral
/// artifacts: the operation stays terminal, and a caller replay delivers or
/// fails closed through its own federation step.
fn terminalized_without_caller(
    result: Result<ToolCallResponse, KernelError>,
) -> Result<(), KernelError> {
    match result {
        Ok(_)
        | Err(KernelError::DeliveryFailedAfterReceipt {
            step: crate::kernel::ReceiptDeliveryStep::Federation,
            ..
        }) => Ok(()),
        Err(error) => Err(error),
    }
}

pub(super) struct OriginalRefusal<'a> {
    pub(super) original_signing: (&'a KernelAuthoritySnapshot, &'a VerifiedCapability),
    pub(super) original_request: &'a ToolCallRequest,
    pub(super) governed_admission: Option<&'a ValidatedGovernedAdmission>,
    gate: super::super::refusal::RefusalAuthority<'a>,
}

impl ChioKernel {
    /// Select the original signed attempt from independent custody. The
    /// retained request corroborates it but omits attempt credentials.
    pub(super) fn with_original_refusal(
        &self,
        operation: &AdmissionOperationV1,
        now: u64,
        apply: impl FnOnce(OriginalRefusal<'_>) -> Result<(), KernelError>,
    ) -> Result<bool, KernelError> {
        self.with_original_tool_recovery(operation, now, |recovery, retained, authority| {
            let binding = operation.binding();
            let (original_request, governed_admission) =
                recovery.require_original_attempt_fresh(binding, authority)?;
            retained
                .validate_request_material(original_request)
                .map_err(durable_store_error)?;
            let original_signing =
                recovery.require_original_fresh(binding, original_request, authority)?;
            // The caller-wait branch can claim a lease without signing.
            // Require the original participant evidence before that claim too.
            let approval = super::super::refusal::durable_approval_evidence(
                self,
                super::super::refusal::ApprovalPurpose::Refusal,
                operation,
                retained,
                original_request,
                governed_admission,
            )?;
            apply(OriginalRefusal {
                original_signing,
                original_request,
                governed_admission,
                gate: super::super::refusal::RefusalAuthority::new(
                    self, operation, authority, approval,
                ),
            })
        })
    }

    /// Require original custody only for branches that can change the operation.
    /// Neither the retained row nor a reconstructed request selects authority.
    fn with_original_tool_recovery(
        &self,
        operation: &AdmissionOperationV1,
        now: u64,
        apply: impl FnOnce(
            &OriginalToolRecovery,
            &crate::admission_operation::RetainedToolAdmissionRequestV1,
            &OriginalAdmissionAuthority,
        ) -> Result<(), KernelError>,
    ) -> Result<bool, KernelError> {
        let runtime = self.durable_runtime()?;
        let binding = operation.binding();
        let recovery = runtime
            .original_tool_recoveries
            .resolve(binding, AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?;
        // Read back the exact operation under its fence after the provider
        // callback. This also validates the retained request against binding.
        let retained = self
            .load_original_request_for_finalization(operation, now)?
            .ok_or_else(DurableAdmissionRuntime::authority_mismatch)?;
        let authority = runtime.original_authority(binding, AdmissionAuthorityUse::Fresh)?;
        let frozen = retained.frozen_receipt_signing_identity().public_key();
        if frozen.id() != authority.receipt_key().id()
            || frozen.as_bytes() != authority.receipt_key().as_bytes()
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        apply(&recovery, &retained, &authority)?;
        Ok(true)
    }

    pub(super) fn recover_one_admission(
        &self,
        operation: &AdmissionOperationV1,
        now: u64,
    ) -> Result<bool, KernelError> {
        if operation.binding().kind() != AdmissionOperationKind::ToolDispatch {
            return Err(failure::item_failure(
                Kind::UnsupportedState,
                "retained operation requires its owning non-tool coordinator",
            ));
        }
        match operation.state() {
            state if state.is_terminal() => Ok(false),
            AdmissionOperationState::AwaitingCallerReport => Ok(false),
            AdmissionOperationState::DispatchCommitted => {
                self.with_original_refusal(operation, now, |mut original| {
                    if self.retain_authenticated_caller_wait(operation, now, &mut original.gate)? {
                        return Ok(());
                    }
                    let refusal = DurableRefusalResponse {
                        original_signing: original.original_signing,
                        denial: &Denial::new(
                            ClientDenialCode::KernelUnavailable,
                            "dispatch outcome is unknown after recovery",
                        ),
                        cancelled: false,
                        matched_grant_index: None,
                        metadata: None,
                        original_request: original.original_request,
                        governed_admission: original.governed_admission,
                    };
                    terminalized_without_caller(
                        self.terminalize_dispatch_committed_admission(
                            operation, now, None, refusal,
                        ),
                    )
                })
            }
            AdmissionOperationState::Prepared
                if self.durable_nonce_issuance_is_live(operation, now)? =>
            {
                Ok(false)
            }
            AdmissionOperationState::ReadyToDispatch
                if self.durable_caller_reservation_is_live(operation, now)? =>
            {
                Ok(false)
            }
            AdmissionOperationState::Prepared
            | AdmissionOperationState::BrokerAttemptRegistered
            | AdmissionOperationState::BudgetAuthorized
            | AdmissionOperationState::ApprovalReserved
            | AdmissionOperationState::ReadyToDispatch
            | AdmissionOperationState::CapturePending => {
                self.with_original_refusal(operation, now, |original| {
                    let policy = serde_json::json!({
                        "authority": "startup-recovery",
                        "cause": "no-authoritative-budget-participant",
                    });
                    let refusal = DurableRefusalResponse {
                        original_signing: original.original_signing,
                        denial: &Denial::new(
                            ClientDenialCode::Denied,
                            "admission recovered before dispatch",
                        ),
                        cancelled: true,
                        matched_grant_index: None,
                        metadata: None,
                        original_request: original.original_request,
                        governed_admission: original.governed_admission,
                    };
                    terminalized_without_caller(self.compensate_durable_admission_before_dispatch(
                        operation, policy, now, None, refusal,
                    ))
                })
            }
            AdmissionOperationState::ApprovalRequired => {
                let deadline = operation
                    .parked_approval_deadline_unix_ms()
                    .map_err(failure::operation_error)?;
                let Some(deadline) = deadline.filter(|deadline| *deadline <= now) else {
                    return Ok(false);
                };
                self.with_original_refusal(operation, now, |original| {
                    let policy = serde_json::json!({
                        "authority": "startup-recovery",
                        "cause": "approval-deadline-elapsed",
                        "proposal_deadline_unix_ms": deadline,
                    });
                    let refusal = DurableRefusalResponse {
                        original_signing: original.original_signing,
                        denial: &Denial::new(
                            ClientDenialCode::GovernedTransactionDenied,
                            "approval proposal deadline elapsed before dispatch",
                        ),
                        cancelled: false,
                        matched_grant_index: None,
                        metadata: None,
                        original_request: original.original_request,
                        governed_admission: original.governed_admission,
                    };
                    terminalized_without_caller(self.compensate_durable_admission_before_dispatch(
                        operation, policy, now, None, refusal,
                    ))
                })
            }
            AdmissionOperationState::Finalizing => {
                let retained_request = self
                    .load_original_request_for_finalization(operation, now)?
                    .ok_or_else(DurableAdmissionRuntime::authority_mismatch)?;
                let mut admission = DurableToolAdmission {
                    attempt_launch: crate::admission_operation::AdmissionDispatchLaunchV1::default(
                    ),
                    _live_owner: None,
                    operation: operation.clone(),
                    aggregate_quota: None,
                    supplemental_quota: None,
                    retained_request: Some(retained_request),
                    issued_nonce: None,
                    nonce_preflight: None,
                };
                let returned = self.load_durable_tool_return(&admission)?;
                let request = returned.recovery_request().map_err(tool_outcome_error)?;
                self.with_original_tool_recovery(operation, now, |recovery, retained, authority| {
                    retained
                        .validate_request_material(&request)
                        .map_err(durable_store_error)?;
                    let (snapshot, verified) = recovery.require_original_fresh(
                        operation.binding(),
                        &request,
                        authority,
                    )?;
                    let evaluation_id = uuid::Uuid::now_v7().to_string();
                    RECEIPT_EVALUATION_SCOPE_KEY.sync_scope(evaluation_id, || {
                        self.finalize_durable_tool_return(
                            snapshot,
                            verified,
                            &mut admission,
                            &request,
                            &returned,
                        )
                    })?;
                    Ok(())
                })
            }
            _ => Err(failure::item_failure(
                Kind::UnsupportedState,
                "retained operation has no supported tool-admission recovery step",
            )),
        }
    }
}
