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

impl ChioKernel {
    /// Require original custody only for branches that can change the operation.
    /// Neither the retained row nor a reconstructed request selects authority.
    fn with_original_tool_recovery(
        &self,
        operation: &AdmissionOperationV1,
        now: u64,
        returned_request: Option<&ToolCallRequest>,
        apply: impl FnOnce((&KernelAuthoritySnapshot, &VerifiedCapability)) -> Result<(), KernelError>,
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
        let request = match returned_request {
            Some(request) => request,
            None => retained.request_for_revalidation(),
        };
        retained
            .validate_request_material(request)
            .map_err(durable_store_error)?;
        let authority = runtime.original_authority(binding, AdmissionAuthorityUse::Fresh)?;
        let frozen = retained.frozen_receipt_signing_identity().public_key();
        if frozen.id() != authority.receipt_key().id()
            || frozen.as_bytes() != authority.receipt_key().as_bytes()
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        let signing = recovery.require_original_fresh(binding, request, &authority)?;
        apply(signing)?;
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
                self.with_original_tool_recovery(operation, now, None, |original_signing| {
                    if self.retain_authenticated_caller_wait(operation, now)? {
                        return Ok(());
                    }
                    let refusal = DurableRefusalResponse {
                        original_signing,
                        denial: &Denial::new(
                            ClientDenialCode::KernelUnavailable,
                            "dispatch outcome is unknown after recovery",
                        ),
                        cancelled: false,
                        matched_grant_index: None,
                        metadata: None,
                        verified_payee_binding: None,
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
                self.with_original_tool_recovery(operation, now, None, |original_signing| {
                    let policy = serde_json::json!({
                        "authority": "startup-recovery",
                        "cause": "no-authoritative-budget-participant",
                    });
                    let refusal = DurableRefusalResponse {
                        original_signing,
                        denial: &Denial::new(
                            ClientDenialCode::Denied,
                            "admission recovered before dispatch",
                        ),
                        cancelled: true,
                        matched_grant_index: None,
                        metadata: None,
                        verified_payee_binding: None,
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
                self.with_original_tool_recovery(operation, now, None, |original_signing| {
                    let policy = serde_json::json!({
                        "authority": "startup-recovery",
                        "cause": "approval-deadline-elapsed",
                        "proposal_deadline_unix_ms": deadline,
                    });
                    let refusal = DurableRefusalResponse {
                        original_signing,
                        denial: &Denial::new(
                            ClientDenialCode::GovernedTransactionDenied,
                            "approval proposal deadline elapsed before dispatch",
                        ),
                        cancelled: false,
                        matched_grant_index: None,
                        metadata: None,
                        verified_payee_binding: None,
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
                self.with_original_tool_recovery(
                    operation,
                    now,
                    Some(&request),
                    |(snapshot, verified)| {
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
                    },
                )
            }
            _ => Err(failure::item_failure(
                Kind::UnsupportedState,
                "retained operation has no supported tool-admission recovery step",
            )),
        }
    }
}
