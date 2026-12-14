//! Release-only recovery from physically captured native caller custody and
//! independently authenticated original delivery. Ordinary live native owners
//! remain non-reconstructible. Nothing here creates dispatch authority.
use super::super::native_acquisition::store_call;
use super::*;
use crate::kernel::admission_coordinator::original_tool_recovery::same_key;
use crate::tool_outcome::DurableSecurityReleaseContext;

struct NativeCallerReleaseOwner {
    fresh: OriginalAdmissionAuthority,
    captured: AdmissionOperationV1,
    context: SecurityInvocationContext,
}

impl SecurityRequestLifecyclePermit for NativeCallerReleaseOwner {
    fn ensure_final_release(self: Box<Self>) -> Result<(), KernelError> {
        Err(recovery_required(
            "native caller release requires the exact durable output",
        ))
    }

    fn ensure_final_release_with_output(
        self: Box<Self>,
        context: &DurableSecurityReleaseContext<'_>,
    ) -> Result<(), KernelError> {
        if context.operation() != &self.captured
            || context.operation().state() != AdmissionOperationState::Finalizing
            || context.security_context() != &self.context
        {
            return Err(recovery_required(
                "native caller release changed its original finalization",
            ));
        }
        self.fresh
            .require_binding(context.operation().binding(), AdmissionAuthorityUse::Fresh)
            .map_err(recovery_required)?;
        // The shared finalizer independently commits the guarded native output
        // join before consuming this owner, then checkpoints the exact lease.
        Ok(())
    }
}

impl ChioKernel {
    pub(in crate::kernel::admission_coordinator) fn recover_native_caller_release_owner(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admission: &DurableToolAdmission,
        raw: &RawInvocationOutcomeV1,
    ) -> Result<Option<SecurityRequestLifecycleHandle>, KernelError> {
        if !admission
            .operation
            .provider_attempt()
            .is_some_and(ProviderAttemptBindingV1::is_native_caller_report)
        {
            return Ok(None);
        }
        let original = admission
            .original_retained_request()
            .ok_or_else(|| recovery_required("native caller original request is absent"))?;
        self.validate_original_authority_profile(original)?;
        let evidence = raw
            .caller_delivery_evidence()
            .ok_or_else(|| recovery_required("native caller release lacks signed delivery"))?;
        let runtime = self.durable_runtime()?;
        let guard = runtime.lock_mutations()?;
        let now = runtime.refresh_trusted_time(0)?;
        let operation_id = admission.operation.binding().operation_id();
        let (operation, physical_original) = store_call(|| {
            runtime
                .store
                .load_retained_tool_request(operation_id, &runtime.fence, now)
        })?
        .ok_or_else(|| recovery_required("native caller original capture is absent"))?;
        if operation != admission.operation
            || physical_original.canonical_bytes() != original.canonical_bytes()
        {
            return Err(recovery_required("native caller original capture changed"));
        }
        let frame = store_call(|| {
            runtime
                .store
                .load_caller_dispatch_context(operation_id, &runtime.fence, now)
        })?
        .ok_or_else(|| recovery_required("native caller release frame is absent"))?;
        let nonce = store_call(|| {
            runtime
                .store
                .load_execution_nonce_reservation(operation_id, &runtime.fence, now)
        })?
        .ok_or_else(|| recovery_required("native caller nonce history is absent"))?;
        let ledger = store_call(|| {
            runtime
                .store
                .load_native_dispatch_ledger(operation_id, &runtime.fence, now)
        })?
        .ok_or_else(|| recovery_required("native caller ledger is absent"))?;
        let capture = store_call(|| {
            runtime
                .store
                .load_native_dispatch_capture(operation_id, &runtime.fence, now)
        })?
        .ok_or_else(|| recovery_required("native caller physical budget capture is absent"))?;
        if capture.operation != operation
            || admission
                .issued_execution_nonce()
                .is_none_or(|issued| issued.canonical_bytes() != nonce.canonical_bytes())
            || evidence.report.report.completed_at_unix_ms > now
        {
            return Err(recovery_required(
                "native caller capture or delivery time changed",
            ));
        }
        drop(guard);
        // Resolve outside the mutation sequencer. Historical authentication
        // binds both slots and the exact persisted delivery, never a new start.
        let history = runtime.release_authority(
            snapshot,
            admission,
            raw,
            AdmissionAuthorityUse::Historical,
        )?;
        if !same_key(history.dispatch_key(), nonce.issuer()) {
            return Err(recovery_required(
                "native caller nonce differs from the original Dispatch selection",
            ));
        }
        let custody = evidence
            .validate_native_original(
                &history,
                &operation,
                original,
                &nonce,
                &frame,
                runtime.original_authorities.as_ref(),
            )
            .map_err(recovery_required)?;
        let context = self.restore_caller_return_context(snapshot, admission, &frame, now)?;
        // The evidence verifier above reconstructs the complete expected body
        // from the fenced nonce, executor pin and frame, then verifies both
        // signatures. Do not re-enter the start issuer here: that would repeat
        // the entire native history walk inside an already deep finalizer and
        // generate an authorization that release-only recovery does not need.
        let canonical =
            canonical_json_bytes(original.request_for_revalidation()).map_err(recovery_required)?;
        let raw_request = raw.recovery_request().map_err(recovery_required)?;
        if ledger.record_digest != *custody.ledger_digest()
            || ledger.canonical_record != custody.ledger_bytes()
            || context.security_invocation_context.as_ref() != Some(custody.security_context())
            || canonical_json_bytes(&raw_request).map_err(recovery_required)? != canonical
            || raw.security_invocation_context() != Some(custody.security_context())
        {
            return Err(recovery_required(
                "native caller release differs from authenticated original custody",
            ));
        }
        let original_binding = crate::tool_outcome::OriginalSecurityDispatchBindingV1::from_ledger(
            &ledger,
            custody.security_context(),
        )
        .map_err(recovery_required)?;
        if context.original_security_dispatch_binding.as_deref() != Some(&original_binding)
            || raw.original_security_dispatch_binding() != Some(&original_binding)
        {
            return Err(recovery_required(
                "native caller original dispatch binding changed",
            ));
        }
        // Returning a lifecycle owner enables the finalizer to prepare output.
        // Require fresh authority before that step, and retain it through release.
        let fresh =
            runtime.release_authority(snapshot, admission, raw, AdmissionAuthorityUse::Fresh)?;
        if !same_key(fresh.receipt_key(), history.receipt_key())
            || !same_key(fresh.dispatch_key(), history.dispatch_key())
        {
            return Err(recovery_required(
                "native caller release authority changed since admission",
            ));
        }
        let dispatch_commitment_id = original_binding.dispatch_commitment_id().clone();
        let dispatch = SecurityPreDispatchContext {
            request: original.request_for_revalidation(),
            canonical_request: &canonical,
            security_context: custody.security_context(),
            dispatch_commitment_id: &dispatch_commitment_id,
        };
        Ok(Some(SecurityRequestLifecycleHandle::new(
            Box::new(NativeCallerReleaseOwner {
                fresh,
                captured: operation,
                context: custody.security_context().clone(),
            }),
            &dispatch,
        )))
    }
}
