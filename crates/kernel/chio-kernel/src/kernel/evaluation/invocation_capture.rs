//! Invocation capture for a budgeted dispatch outside durable admission.

use super::*;
use crate::budget_store::BudgetInvocationCaptureDecision;
use crate::kernel::responses::ResponseAuthority;

/// The admitted state a non-durable monetary dispatch captures from.
pub(super) struct NonDurableInvocationCapture<'a> {
    pub(super) request: &'a ToolCallRequest,
    pub(super) cap: &'a CapabilityToken,
    pub(super) budget_mutation: &'a mut PreExecutionBudgetMutation,
    pub(super) now: u64,
    pub(super) matched_grant_index: usize,
    pub(super) extra_metadata: &'a Option<serde_json::Value>,
    pub(super) budget_lease_acquired: bool,
    pub(super) validated_governed_admission: Option<&'a ValidatedGovernedAdmission>,
    pub(super) pre_invocation_guard_output: &'a crate::kernel::PreInvocationGuardOutput,
}

impl ChioKernel {
    /// Capture the invocation of a non-durable budget hold. A replay of an
    /// already captured invocation and an unconfirmed capture both deny with
    /// the retained metadata; the denial is the response to return.
    pub(super) fn capture_non_durable_invocation(
        &self,
        authority: ResponseAuthority<'_>,
        capture: NonDurableInvocationCapture<'_>,
    ) -> Result<Option<ToolCallResponse>, KernelError> {
        let NonDurableInvocationCapture {
            request,
            cap,
            budget_mutation,
            now,
            matched_grant_index,
            extra_metadata,
            budget_lease_acquired,
            validated_governed_admission,
            pre_invocation_guard_output,
        } = capture;
        authority.require_verified(request)?;
        match self.capture_invocation(cap, budget_mutation) {
            Ok(BudgetInvocationCaptureDecision::Captured(_)) => Ok(None),
            Ok(BudgetInvocationCaptureDecision::AlreadyCaptured(_)) => {
                let denial = Denial::new(
                    ClientDenialCode::ReplayDenied,
                    "monetary invocation was already dispatched",
                );
                self.with_pre_invocation_guard_output(pre_invocation_guard_output, || {
                    self.build_capture_replay_deny_response(
                        authority,
                        request,
                        &denial,
                        now,
                        matched_grant_index,
                        cap,
                        budget_mutation,
                        extra_metadata.clone(),
                        budget_lease_acquired,
                        validated_governed_admission,
                    )
                })
                .map(Some)
            }
            Err(error) => {
                let internal_reason = error.to_string();
                warn!(
                    request_id = %request.request_id,
                    reason = %redacted!(&internal_reason),
                    "budget invocation capture could not be confirmed"
                );
                let denial = Denial::new(
                    ClientDenialCode::KernelUnavailable,
                    "budget invocation capture could not be confirmed",
                );
                self.with_pre_invocation_guard_output(pre_invocation_guard_output, || {
                    self.build_deny_response_with_metadata_and_payee_binding(
                        authority,
                        request,
                        &denial,
                        now,
                        Some(matched_grant_index),
                        RefusalReceiptMetadata::new(
                            self.ambiguous_invocation_capture_receipt_metadata(
                                budget_mutation,
                                extra_metadata.clone(),
                            ),
                            IdentityDisposition::Retained,
                        ),
                        validated_governed_admission,
                    )
                })
                .map(Some)
            }
        }
    }
}
