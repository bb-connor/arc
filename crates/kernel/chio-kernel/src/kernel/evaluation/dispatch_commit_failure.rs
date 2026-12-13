//! Keep definite pre-commit rejection distinct from an unconfirmed store commit.

use super::evaluation_helpers::PreDispatchCleanupDeny;
use super::*;
use crate::kernel::credential_reservation::DispatchCredentialReservation;

impl ChioKernel {
    /// Keep the resources and original verification together if arming fails.
    /// Durable dispatch was already committed and can only resume its own saga.
    pub(super) fn refuse_unarmed_dispatch(
        &self,
        refusal: crate::kernel::effect_obligation::EntryRefusal<'_>,
        request: &ToolCallRequest,
        original_signing: (
            &crate::kernel::authorities::KernelAuthoritySnapshot,
            &chio_kernel_core::VerifiedCapability,
        ),
        timestamp: u64,
        matched_grant_index: usize,
        budget_lease_acquired: bool,
    ) -> Result<ToolCallResponse, KernelError> {
        let inputs = refusal.inputs;
        if let Some(admission) = inputs.admission.as_ref() {
            return Err(KernelError::DurableOutcomePending {
                operation_id: admission.operation_id().to_owned(),
            });
        }
        let denial = Denial::from_error(&refusal.error);
        self.build_pre_commit_credential_rejection_response(
            PreDispatchCleanupDeny {
                request,
                denial: &denial,
                timestamp,
                matched_grant_index,
                cap: &request.capability,
                budget_mutation: &inputs.budget,
                payment_authorization: inputs.payment.as_ref(),
                durable_operation: None,
                runtime_admission_metadata: inputs.metadata,
                validated_governed_admission: inputs.validated_governed_admission.as_ref(),
                original_signing,
                budget_lease_acquired,
            },
            inputs.credentials,
            &inputs.evidence,
        )
    }

    /// A rejected security or local-freeze decision never authorizes a tool
    /// effect. Resolve this attempt's reversible credentials before signing the
    /// denial, preserving prior payment or irreversible nonce retention.
    pub(super) fn build_pre_commit_credential_rejection_response(
        &self,
        cleanup: PreDispatchCleanupDeny<'_>,
        credentials: DispatchCredentialReservation<'_>,
        evidence: &crate::kernel::PreInvocationGuardOutput,
    ) -> Result<ToolCallResponse, KernelError> {
        let mut reason = cleanup.denial.detail().to_owned();
        let disposition = if cleanup.payment_authorization.is_some() {
            credentials.retention_disposition()
        } else {
            match credentials.rollback_before_dispatch_with_disposition() {
                Ok(disposition) => disposition,
                Err(error) => {
                    reason = format!("{reason}; {error}");
                    PaymentCredentialDisposition::RetentionOutcomeUnknown
                }
            }
        };
        self.with_pre_invocation_guard_output(evidence, || {
            self.build_pre_dispatch_cleanup_deny_response_with_credentials(
                PreDispatchCleanupDeny {
                    denial: &Denial::new(cleanup.denial.code(), reason),
                    ..cleanup
                },
                disposition,
            )
        })
    }

    pub(super) fn build_durable_dispatch_failure_response(
        &self,
        failure: DurableDispatchCommitError,
        cleanup: PreDispatchCleanupDeny<'_>,
        credentials: DispatchCredentialReservation<'_>,
        evidence: &crate::kernel::PreInvocationGuardOutput,
        security_outcome: Option<SecurityDispatchOutcomeHandle>,
    ) -> Result<ToolCallResponse, KernelError> {
        let response = self.with_pre_invocation_guard_output(evidence, || {
            match failure {
                DurableDispatchCommitError::RejectedBeforeCommit(_) => self
                    .build_pre_commit_credential_rejection_response(cleanup, credentials, evidence),
                DurableDispatchCommitError::CommitUnconfirmed(_) => {
                    // Do not infer nonexecution from an error returned after
                    // entering the store. Original holds and credentials remain
                    // owned for authoritative recovery, never optimistic refund.
                    self.build_deny_response_with_metadata_and_payee_binding(
                        cleanup.request,
                        cleanup.denial,
                        cleanup.timestamp,
                        Some(cleanup.matched_grant_index),
                        RefusalReceiptMetadata::new(
                            self.ambiguous_dispatch_receipt_metadata(
                                cleanup.budget_mutation,
                                cleanup.payment_authorization,
                                cleanup.runtime_admission_metadata,
                            ),
                            IdentityDisposition::Retained,
                        ),
                        cleanup.validated_governed_admission,
                    )
                }
            }
        });
        if let Some(outcome) = security_outcome {
            outcome.record_dispatch_failed()?;
        }
        response
    }
}
