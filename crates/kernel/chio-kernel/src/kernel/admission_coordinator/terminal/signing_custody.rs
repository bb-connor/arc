//! Read the physical dispatch and resolution under the operation's existing
//! lease. Never renew a lease, acquire another hold, or reissue a nonce here.

use super::*;
use crate::caller_delivery::CallerDeliveryHistory;
use crate::kernel::admission_coordinator::original_tool_recovery::same_key;

impl TerminalEvidence<'_> {
    pub(super) fn recheck(
        &self,
        kernel: &ChioKernel,
        runtime: &DurableAdmissionRuntime,
    ) -> Result<(), KernelError> {
        let operation = self.admission.operation();
        let binding = operation.binding();
        let id = binding.operation_id();
        operation.validate()?;
        let retained = self
            .admission
            .original_retained_request()
            .ok_or_else(mismatch)?;
        let attempt = operation.provider_attempt().ok_or_else(mismatch)?;
        let commit = operation.dispatch_commit().ok_or_else(mismatch)?;
        let caller = attempt.is_caller_report();
        let transport = if caller {
            DispatchTransport::CallerReport
        } else {
            DispatchTransport::KernelToolServer
        };
        let requirements = binding.participant_requirements();
        if operation.state() != AdmissionOperationState::Finalizing
            || binding.kind() != AdmissionOperationKind::ToolDispatch
            || binding.coordinator_authority_id().as_str() != runtime.fence.store_uuid.as_str()
            || !requirements.broker_attempt
            || !requirements.budget_capture
            || requirements.approval
            || requirements.channel
            || requirements.credit_exposure
            || requirements.supplemental_authorization
            || retained.matching_grants_require_dpop()
            || self.request.federated_origin_kernel_id.is_some()
            || attempt.operation_id != id.as_str()
            || attempt.transport_id != transport.transport_id(&self.request.server_id)
            || if caller {
                retained
                    .authority_profile()
                    .caller_executor()
                    .is_none_or(|executor| attempt.transport_key_epoch != executor.key_epoch)
            } else {
                attempt.transport_key_epoch > operation.coordinator_lease_epoch()
            }
            || attempt.attempt_id != format!("attempt:{}", id.as_str())
            || commit.provider_attempt.as_ref() != Some(attempt)
            || caller != operation.caller_dispatch_context_digest().is_some()
            || caller != self.returned.raw.caller_delivery_evidence().is_some()
            || caller != self.returned.caller_report_digest().is_some()
            || (caller && !requirements.execution_nonce)
            || self.returned.raw.receipt_signing_identity()
                != retained.frozen_receipt_signing_identity()
            || !self
                .returned
                .raw
                .matches_compacted_original_request(retained)
            || !self.outcome.same_immutable_outcome(&self.returned.outcome)
        {
            return Err(mismatch());
        }
        self.outcome
            .require_retained_attachment(operation)
            .map_err(tool_outcome_error)?;
        let raw = self
            .returned
            .raw
            .canonical_blob()
            .map_err(tool_outcome_error)?;
        self.outcome
            .validate_canonical_blob(operation, &raw)
            .map_err(tool_outcome_error)?;

        let guard = runtime.lock_mutations()?;
        let now = runtime.refresh_trusted_time(self.context.trusted_time_unix_ms)?;
        let (current, original) = runtime
            .store
            .load_retained_tool_request(id, &runtime.fence, now)
            .map_err(durable_store_error)?
            .ok_or_else(mismatch)?;
        if current != *operation || original.canonical_bytes() != retained.canonical_bytes() {
            return Err(mismatch());
        }
        if self
            .returned
            .raw
            .caller_delivery_evidence()
            .is_some_and(|evidence| evidence.report.report.completed_at_unix_ms > now)
        {
            return Err(mismatch());
        }
        if let Some(preflight) = kernel.load_durable_nonce_preflight(operation, now)? {
            if preflight.identity() != &self.admission.nonce_preflight_identity(self.grant_index)?
                || preflight.hold()
                    != crate::admission_operation::AdmissionNoncePreflightHoldDisposition::Reversed
            {
                return Err(mismatch());
            }
        }
        self.require_payment(runtime)?;
        let reservation = if requirements.execution_nonce {
            let reserved = runtime
                .store
                .load_execution_nonce_reservation(id, &runtime.fence, now)
                .map_err(durable_store_error)?
                .ok_or_else(mismatch)?;
            reserved
                .require_operation_bound_profile()
                .map_err(durable_store_error)?;
            if operation.execution_nonce_id() != Some(reserved.nonce_id())
                || operation
                    .execution_nonce_issuance_digest()
                    .is_none_or(|digest| digest.as_str() != sha256_hex(reserved.canonical_bytes()))
                || !same_key(reserved.issuer(), self.original.dispatch_key())
                || self
                    .admission
                    .issued_execution_nonce()
                    .is_some_and(|nonce| nonce.canonical_bytes() != reserved.canonical_bytes())
                || self
                    .request
                    .execution_nonce
                    .as_ref()
                    .is_some_and(|nonce| nonce != reserved.signed_nonce())
            {
                return Err(mismatch());
            }
            if !caller {
                // A local return cannot supply the caller's signed frame
                // time. Require the signed window to cover recorded return.
                self.original
                    .verify_reservation(
                        reserved.canonical_bytes(),
                        operation,
                        retained,
                        self.outcome.recorded_at_unix_ms(),
                    )
                    .map_err(durable_store_error)?;
            }
            Some(reserved)
        } else {
            if operation.execution_nonce_id().is_some()
                || operation.execution_nonce_issuance_digest().is_some()
                || self.admission.issued_execution_nonce().is_some()
                || self.request.execution_nonce.is_some()
            {
                return Err(mismatch());
            }
            None
        };
        let frame = if caller {
            Some(
                runtime
                    .store
                    .load_caller_dispatch_context(id, &runtime.fence, now)
                    .map_err(durable_store_error)?
                    .ok_or_else(mismatch)?,
            )
        } else {
            None
        };
        let (outcome, evaluation) = runtime
            .qualified_terminal_records(operation)
            .map_err(tool_outcome_error)?;
        let resolved = runtime
            .outcome_store
            .load_resolved_output_by_operation(id)
            .map_err(durable_outcome_store_error)?
            .ok_or_else(mismatch)?;
        let stored = runtime
            .outcome_store
            .load_raw_invocation_by_operation(id)
            .map_err(durable_outcome_store_error)?
            .ok_or_else(mismatch)?;
        if &outcome != self.outcome
            || &evaluation != self.evaluation
            || stored.canonical_blob().map_err(tool_outcome_error)?.bytes() != raw.bytes()
            || resolved.bytes() != self.resolved.canonical_content.as_slice()
            || outcome
                .resolved_output_ref()
                .is_none_or(|(reference, _)| reference != resolved.blob_ref())
        {
            return Err(mismatch());
        }
        ToolOutcomeTerminalEvidenceV1::from_records(operation, self.context, &outcome, &evaluation)
            .map_err(tool_outcome_error)?;
        drop(guard);

        if let Some(frame) = frame {
            let history = runtime.original_authority(binding, AdmissionAuthorityUse::Historical)?;
            if !same_key(history.dispatch_key(), self.original.dispatch_key())
                || !same_key(history.receipt_key(), self.original.receipt_key())
            {
                return Err(mismatch());
            }
            // Authenticate the exact executor response, original Dispatch
            // signature, nonce, capture and Receipt slot once more. Never
            // derive authority from the report digest in public metadata.
            outcome
                .decode_canonical_bytes_with_history(
                    &CallerDeliveryHistory {
                        authority: &history,
                        operation,
                        original: retained,
                        nonce: reservation.as_ref().ok_or_else(mismatch)?,
                        frame: &frame,
                        authorities: runtime.original_authorities.as_ref(),
                    },
                    raw.bytes(),
                )
                .map_err(tool_outcome_error)?;
            let frozen: Value = chio_core::canonical::UntrustedJsonText::from_wire(
                frame.kernel_context_json(),
                crate::admission_operation::AdmissionCallerDispatchContextV1::MAX_KERNEL_CONTEXT_BYTES,
            ).and_then(|input| input.decode_signed()).map_err(|_| mismatch())?;
            if frozen.get("matched_grant_index").and_then(Value::as_u64)
                != u64::try_from(self.grant_index).ok()
            {
                return Err(mismatch());
            }
        }
        kernel.require_caller_output_release(self.returned, self.request)?;
        let enrollment =
            runtime.fresh_terminal_enrollment(self.admission.operation.binding(), self.original)?;
        let fresh = runtime.fresh_terminal_authority(self.admission, self.original)?;
        let (snapshot, verified) =
            enrollment.require_original_fresh(binding, self.request, &fresh)?;
        if !std::ptr::eq(snapshot, self.snapshot)
            || !verified.same_verified_body(self.verified)
            || verified.evaluated_at() != self.verified.evaluated_at()
        {
            return Err(mismatch());
        }
        // No signer or original-authority provider runs under this lock.
        let _guard = runtime.lock_mutations()?;
        let now = runtime.refresh_trusted_time(now)?;
        runtime
            .store
            .revalidate_recovery_claim(operation, self.lease.untrusted_claim(), now, &runtime.fence)
            .map_err(durable_store_error)
    }

    fn require_payment(&self, runtime: &DurableAdmissionRuntime) -> Result<(), KernelError> {
        let operation = self.admission.operation();
        let binding = operation.binding();
        let Some(expected) = self.journal else {
            return if !self.admission.requires_payment() && self.financial.is_none() {
                Ok(())
            } else {
                Err(mismatch())
            };
        };
        let journal = runtime
            .store
            .load_payment_journal(self.admission.operation_id(), &runtime.fence)
            .map_err(|_| mismatch())?
            .ok_or_else(mismatch)?;
        if !self.admission.requires_payment()
            || self.financial.is_none()
            || &journal != expected
            || journal.validate().is_err()
            || journal.state != PaymentJournalState::Settled
            || journal.operation_id != self.admission.operation_id()
            || journal.request_namespace_digest != binding.request_namespace_digest().as_str()
            || journal.request_id != binding.request_id().as_str()
            || journal.capability_id != self.verified.id()
            || journal.hold_id.as_deref()
                != operation.budget_hold_id().map(AdmissionIdentifier::as_str)
            || usize::try_from(journal.grant_index).ok() != Some(self.grant_index)
        {
            return Err(mismatch());
        }
        Ok(())
    }
}
