//! Release checkpoints are neither output evaluation nor fresh dispatch authority.
//! Live callbacks run outside the mutation sequencer; fenced persistence resumes
//! only after the callback has completed and its owner has been consumed.

use super::*;
use crate::admission_operation::{
    AdmissionAuthorityUse, AdmissionRecoveryLease, OriginalAdmissionAuthority,
};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::tool_outcome::{
    AcknowledgedSecurityReleaseV1, SecurityReleaseArtifacts, SecurityReleaseRecordV1,
};
use chio_core_types::crypto::AuthorityRole;

#[path = "security_release/native_caller.rs"]
mod native_caller;

pub(super) struct DurableSecurityReleaseInput<'a> {
    /// Authenticated request selection retained by the original owner.
    pub snapshot: &'a KernelAuthoritySnapshot,
    pub admission: &'a DurableToolAdmission,
    pub raw: &'a RawInvocationOutcomeV1,
    pub outcome: &'a ToolOutcomeRecordV1,
    pub evaluation: &'a PostReturnEvaluationRecordV1,
    pub output: &'a ToolCallOutput,
    pub resolved_output: &'a [u8],
    pub lease: &'a AdmissionRecoveryLease,
    pub trusted_now_unix_ms: u64,
}

fn recovery_required(error: impl std::fmt::Display) -> KernelError {
    KernelError::SecurityDispatchOutcomeRecoveryRequired(format!(
        "durable security release requires authoritative recovery: {error}"
    ))
}

impl DurableAdmissionRuntime {
    // Resolve independently of stored evidence, outside the mutation sequencer.
    // Even a valid credential must match the original request and output.
    fn release_authority(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admission: &DurableToolAdmission,
        raw: &RawInvocationOutcomeV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalAdmissionAuthority, KernelError> {
        let authority = self
            .original_authority(admission.operation.binding(), usage)
            .map_err(recovery_required)?;
        if authority.receipt_key().id() == authority.dispatch_key().id()
            || !raw
                .receipt_signing_identity()
                .matches_receipt_key(authority.receipt_key())
            || admission
                .original_retained_request()
                .is_some_and(|original| {
                    !original
                        .frozen_receipt_signing_identity()
                        .matches_receipt_key(authority.receipt_key())
                })
            || authority.dispatch_key() != snapshot.dispatch_key()
            || authority.dispatch_key().as_bytes() != snapshot.dispatch_key().as_bytes()
            || !snapshot.matches_active_key(AuthorityRole::Dispatch, authority.dispatch_key())
            || !snapshot.matches_active_key(AuthorityRole::Receipt, authority.receipt_key())
        {
            return Err(recovery_required(
                "release differs from the original Receipt or Dispatch selection",
            ));
        }
        Ok(authority)
    }
}

impl ChioKernel {
    pub(super) fn verify_durable_security_release(
        &self,
        admission: &DurableToolAdmission,
        raw: &RawInvocationOutcomeV1,
        outcome: &ToolOutcomeRecordV1,
        evaluation: &PostReturnEvaluationRecordV1,
    ) -> Result<Option<SecurityReleaseRecordV1>, KernelError> {
        if !raw.requires_security_release().map_err(recovery_required)? {
            return Ok(None);
        }
        let record = self
            .durable_runtime()?
            .outcome_store
            .lookup_security_release(admission.operation.binding().operation_id())
            .map_err(recovery_required)?;
        if let Some(record) = &record {
            record
                .validate_against(&admission.operation, raw, outcome, evaluation)
                .map_err(recovery_required)?;
        }
        Ok(record)
    }

    pub(super) fn require_durable_security_release(
        &self,
        admission: &DurableToolAdmission,
        raw: &RawInvocationOutcomeV1,
        outcome: &ToolOutcomeRecordV1,
    ) -> Result<(), KernelError> {
        if !raw.requires_security_release().map_err(recovery_required)? {
            return Ok(());
        }
        let evaluation = self
            .durable_runtime()?
            .outcome_store
            .lookup_post_return_evaluation(admission.operation.binding().operation_id())
            .map_err(recovery_required)?
            .ok_or_else(|| recovery_required("release evaluation is absent"))?;
        self.verify_durable_security_release(admission, raw, outcome, &evaluation)?
            .ok_or_else(|| recovery_required("release checkpoint is absent"))?;
        Ok(())
    }

    pub(super) fn complete_durable_security_release(
        &self,
        input: DurableSecurityReleaseInput<'_>,
        permit: Option<SecurityRequestLifecycleHandle>,
    ) -> Result<(), KernelError> {
        let required = input
            .raw
            .requires_security_release()
            .map_err(recovery_required)?;
        if !required {
            return if permit.is_none() {
                Ok(())
            } else {
                Err(recovery_required(
                    "live owner was omitted from the frozen requirement",
                ))
            };
        }
        if self
            .verify_durable_security_release(
                input.admission,
                input.raw,
                input.outcome,
                input.evaluation,
            )?
            .is_some()
        {
            return if permit.is_none() {
                Ok(())
            } else {
                Err(recovery_required(
                    "a checkpoint cannot retire another live owner",
                ))
            };
        }
        let permit = match permit {
            Some(permit) => Some(permit),
            None => self.recover_native_caller_release_owner(
                input.snapshot,
                input.admission,
                input.raw,
            )?,
        }
        .ok_or_else(|| {
            recovery_required(
                "the original release owner is unavailable; fresh admission cannot replace it",
            )
        })?;
        let runtime = self.durable_runtime()?;
        let fresh = || {
            runtime.release_authority(
                input.snapshot,
                input.admission,
                input.raw,
                AdmissionAuthorityUse::Fresh,
            )
        };
        let acknowledged = AcknowledgedSecurityReleaseV1::acknowledge(
            permit,
            SecurityReleaseArtifacts {
                operation: &input.admission.operation,
                raw: input.raw,
                outcome: input.outcome,
                evaluation: input.evaluation,
                output: input.output,
                resolved_output: input.resolved_output,
            },
            runtime.fence.clone(),
            input.trusted_now_unix_ms,
            self.authority_clock().as_ref(),
            |context| {
                // Both live and recovered owners pass this boundary. Preparation
                // can itself mutate state and must not confer later release rights.
                fresh()?
                    .require_binding(context.operation().binding(), AdmissionAuthorityUse::Fresh)
                    .map_err(recovery_required)?;
                self.prepare_durable_native_output(
                    input.snapshot,
                    input.admission,
                    input.lease,
                    context,
                )?;
                fresh()?
                    .require_binding(context.operation().binding(), AdmissionAuthorityUse::Fresh)
                    .map_err(recovery_required)
            },
        )?;
        self.reach_durable_finalization_cutpoint(
            DurableFinalizationCutpoint::SecurityReleaseAcknowledged,
        );
        // A live callback can outlast its authority. Resolve before locking,
        // then bind the fresh credential to the exact checkpoint operation.
        let native = input
            .admission
            .original_native_security_authority_binding()
            .is_some();
        if native {
            // The final release callback consumed the owner. It cannot
            // authorize checkpointing if the original tool custody was lost.
            let retained = input
                .admission
                .original_retained_request()
                .ok_or_else(|| recovery_required("missing native release request"))?;
            let context = input
                .raw
                .security_invocation_context()
                .ok_or_else(|| recovery_required("missing native release context"))?;
            let request = input.raw.recovery_request().map_err(recovery_required)?;
            super::super::security_dispatch::callback("native release checkpoint", || {
                self.require_fresh_native_workload(
                    &input.admission.operation,
                    retained,
                    &request,
                    context,
                )
            })?;
        }
        let checkpoint = fresh()?;
        let _guard = runtime.lock_mutations()?;
        checkpoint
            .require_binding(
                input.admission.operation.binding(),
                AdmissionAuthorityUse::Fresh,
            )
            .map_err(recovery_required)?;
        if native {
            let now = runtime
                .refresh_trusted_time(input.trusted_now_unix_ms)
                .map_err(recovery_required)?;
            let (current, original) = super::native_acquisition::store_call(|| {
                runtime.store.load_retained_tool_request(
                    input.admission.operation.binding().operation_id(),
                    &runtime.fence,
                    now,
                )
            })
            .map_err(recovery_required)?
            .ok_or_else(|| recovery_required("native release admission disappeared"))?;
            if current != input.admission.operation
                || input
                    .admission
                    .original_retained_request()
                    .is_none_or(|retained| retained.canonical_bytes() != original.canonical_bytes())
            {
                return Err(recovery_required("native release admission changed"));
            }
        }
        // Do not renew or replace the original operation lease after an
        // unlocked callback. The physical checkpoint write must reject an
        // expired lease, a changed owner, or substituted finalization records.
        let recorded = runtime
            .outcome_store
            .record_security_release(&acknowledged, input.lease)
            .map_err(recovery_required)?;
        if &recorded != acknowledged.record() {
            return Err(recovery_required(
                "checkpoint acknowledgement changed its binding",
            ));
        }
        let readback = self
            .verify_durable_security_release(
                input.admission,
                input.raw,
                input.outcome,
                input.evaluation,
            )?
            .ok_or_else(|| recovery_required("acknowledged checkpoint is absent"))?;
        if readback != recorded {
            return Err(recovery_required("checkpoint readback changed its binding"));
        }
        self.reach_durable_finalization_cutpoint(
            DurableFinalizationCutpoint::SecurityReleaseCheckpointed,
        );
        Ok(())
    }
}
