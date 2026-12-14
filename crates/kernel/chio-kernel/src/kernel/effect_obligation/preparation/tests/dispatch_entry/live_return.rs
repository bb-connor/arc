//! The same dispatch owner must supply the original admission and the actual
//! classified return. An invalid live attempt cannot consume recovery custody.
use super::*;
use crate::kernel::effect_obligation::{
    cancellation::live, TOOL_REPORTED_CANCELLATION_AFTER_DISPATCH, URL_ELICITATION_AFTER_DISPATCH,
};

fn cancelled() -> KernelError {
    KernelError::RequestCancelled {
        request_id: "request-a".into(),
        reason: "untrusted transport detail".into(),
    }
}

#[test]
fn terminal_returns_keep_the_admitted_subject_clock_and_rail_state_once() -> TestResult {
    for (error, detail, state) in [
        (
            cancelled(),
            TOOL_REPORTED_CANCELLATION_AFTER_DISPATCH,
            PaymentAuthorizationState::Held,
        ),
        (
            KernelError::UrlElicitationsRequired {
                message: "untrusted URL".into(),
                elicitations: Vec::new(),
            },
            URL_ELICITATION_AFTER_DISPATCH,
            PaymentAuthorizationState::Held,
        ),
        (
            KernelError::HotPathDeadlineExceeded {
                stage: crate::HotPathStage::Dispatch,
                budget_ms: 37,
            },
            "hot-path deadline exceeded at dispatch: budget 37ms",
            PaymentAuthorizationState::PrepaidFinal,
        ),
    ] {
        let a = FaultAdmission::with_limits(Some(1), None)?;
        let mut inputs = entry_inputs(&a, state)?;
        inputs.arm_cancellation(&a.kernel)?;
        let counter = &a.slot.backend.signatures;
        let before = counter.load(Ordering::SeqCst);
        let prepared = live::prepare(&a.kernel, &mut inputs, &error)?;
        let r = prepared.receipt();
        assert!(r.verify_signature_for_subject(&a.slot.pin, &a.subject.id())?);
        assert_eq!(r.timestamp, a.started_ms / 1000);
        assert!(matches!(&r.decision,Some(Decision::Cancelled{reason}) if reason==detail));
        let fault = inputs.prepared.fault.as_ref().ok_or("missing fallback")?;
        let meta = r.metadata.as_ref().ok_or("missing metadata")?;
        let nonce = chio_core_types::receipt::signing::CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY;
        assert_ne!(
            meta.get(nonce)
                .and_then(Value::as_str)
                .ok_or("missing live nonce")?,
            fault.body.id.as_str()
        );
        assert_eq!(
            r.id,
            chio_core_types::receipt::body::chio_receipt_id(&r.body())?
        );
        assert_eq!(meta["receipt_context"]["evaluation_id"], "entry-a");
        assert_eq!(meta["chio_runtime"]["evaluation_started_at"], a.started_ms);
        assert_eq!(meta["chio_runtime"]["identity_disposition"], "terminal");
        assert!(meta["chio_runtime"].get("post_effect_fault").is_none());
        assert_eq!(meta["financial"]["payment_reference"], "rail-a");
        match state {
            PaymentAuthorizationState::Held => {
                assert_eq!(meta["financial"]["payment_authorization_retained"], true)
            }
            PaymentAuthorizationState::PrepaidFinal => {
                assert_eq!(meta["financial"]["settlement_status"], "settled")
            }
        }
        assert!(live::prepare(&a.kernel, &mut inputs, &error).is_err());
        assert_eq!(counter.load(Ordering::SeqCst), before + 1);
    }
    Ok(())
}

fn refuses_before_signing(
    change: impl FnOnce(&mut PostEffectInputs<'_>) -> TestResult,
) -> TestResult {
    let a = FaultAdmission::with_limits(Some(1), None)?;
    let mut inputs = entry_inputs(&a, PaymentAuthorizationState::Held)?;
    inputs.arm_cancellation(&a.kernel)?;
    let counter = &a.slot.backend.signatures;
    let before = counter.load(Ordering::SeqCst);
    change(&mut inputs)?;
    assert!(live::prepare(&a.kernel, &mut inputs, &cancelled()).is_err());
    assert_eq!(counter.load(Ordering::SeqCst), before);
    assert!(inputs.prepared.original.cancellation.is_some());
    Ok(())
}

#[test]
fn changed_payment_and_unsupported_live_metadata_never_reach_signer() -> TestResult {
    refuses_before_signing(|inputs| {
        inputs.payment.as_mut().ok_or("missing hold")?.state =
            PaymentAuthorizationState::PrepaidFinal;
        Ok(())
    })?;
    refuses_before_signing(|inputs| {
        inputs.metadata = Some(serde_json::json!({"caller_claim":"unconfirmed"}));
        Ok(())
    })?;
    refuses_before_signing(|inputs| {
        inputs
            .evidence
            .evidence
            .push(chio_core_types::receipt::metadata::GuardEvidence {
                guard_name: "late".into(),
                verdict: true,
                details: None,
            });
        Ok(())
    })?;
    refuses_before_signing(|inputs| {
        inputs
            .prepared
            .fault
            .as_mut()
            .ok_or("missing recovery")?
            .canonical_content = b"true".to_vec();
        Ok(())
    })?;
    refuses_before_signing(|inputs| {
        inputs.prepared.native_allow = NativeAllowCustody::Transferred;
        Ok(())
    })?;
    refuses_before_signing(|inputs| {
        inputs.prepared.evaluation_timestamp += 1;
        Ok(())
    })?;
    refuses_before_signing(|inputs| {
        inputs
            .prepared
            .fault
            .as_mut()
            .ok_or("missing fallback")?
            .body
            .id
            .push('x');
        Ok(())
    })
}

#[test]
fn live_return_uses_the_held_snapshot_and_recovery_refuses_the_replacement() -> TestResult {
    let a = FaultAdmission::with_limits(Some(1), None)?;
    let mut inputs = entry_inputs(&a, PaymentAuthorizationState::Held)?;
    // Both ordinary evaluation paths close Allow before entering dispatch.
    inputs.prepared.hold_native_allow();
    inputs.arm_cancellation(&a.kernel)?;
    let replacement = TestReceiptSlot::new();
    let roles = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: replacement.signer(),
            dispatch: replacement.counted_role(AuthorityRole::Dispatch, Keypair::generate()),
            capability: replacement.counted_role(AuthorityRole::Capability, Keypair::generate()),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?;
    let installed = a.kernel.reload_authorities(
        &a.snapshot,
        Arc::new(roles),
        &Default::default(),
        &Default::default(),
        &Default::default(),
    )?;
    assert!(installed.matches_active_key(AuthorityRole::Receipt, &replacement.pin));
    assert!(!installed.matches_active_key(AuthorityRole::Receipt, &a.slot.pin));
    let old_count = a.slot.backend.signatures.load(Ordering::SeqCst);
    let new_count = replacement.backend.signatures.load(Ordering::SeqCst);
    let result = live::prepare(&a.kernel, &mut inputs, &cancelled())?;
    assert!(result
        .receipt()
        .verify_signature_for_subject(&a.slot.pin, &a.subject.id())?);
    inputs.prepared.original.verify_receipt(result.receipt())?;
    let recovery = crate::kernel::effect_obligation::cancellation::CancellationAuthorities::new(
        &a.kernel.authorities,
    );
    let fault = inputs.prepared.fault.as_ref().ok_or("missing recovery")?;
    assert_eq!(fault.body.timestamp, 0);
    assert!(matches!(
        recovery.sign(&inputs.prepared.original, fault, a.started_ms),
        Err(KernelError::OperationConflict { .. })
    ));
    assert_eq!(
        a.slot.backend.signatures.load(Ordering::SeqCst),
        old_count + 1
    );
    assert_eq!(
        replacement.backend.signatures.load(Ordering::SeqCst),
        new_count
    );
    Ok(())
}

#[test]
fn a_failed_live_attempt_cannot_be_resubmitted_after_repair() -> TestResult {
    let a = FaultAdmission::with_limits(Some(1), None)?;
    let mut inputs = entry_inputs(&a, PaymentAuthorizationState::Held)?;
    inputs.arm_cancellation(&a.kernel)?;
    let count = a.slot.backend.signatures.load(Ordering::SeqCst);
    inputs.prepared.evaluation_timestamp += 1;
    assert!(live::prepare(&a.kernel, &mut inputs, &cancelled()).is_err());
    inputs.prepared.evaluation_timestamp -= 1;
    assert!(live::prepare(&a.kernel, &mut inputs, &cancelled()).is_err());
    assert_eq!(a.slot.backend.signatures.load(Ordering::SeqCst), count);
    let recovery = crate::kernel::effect_obligation::cancellation::CancellationAuthorities::new(
        &a.kernel.authorities,
    );
    let fault = inputs.prepared.fault.as_ref().ok_or("missing recovery")?;
    let recovered = recovery.sign(&inputs.prepared.original, fault, a.started_ms)?;
    let nonce = chio_core_types::receipt::signing::CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY;
    assert_eq!(
        recovered
            .metadata
            .as_ref()
            .and_then(|v| v.get(nonce))
            .and_then(Value::as_str),
        Some(fault.body.id.as_str()),
    );
    assert_eq!(
        recovered.id,
        chio_core_types::receipt::body::chio_receipt_id(&recovered.body())?,
    );
    assert!(recovered.verify_signature_for_subject(&a.slot.pin, &a.subject.id())?);
    assert_eq!(a.slot.backend.signatures.load(Ordering::SeqCst), count + 1);
    Ok(())
}

#[test]
fn missing_dispatch_or_unclassified_return_cannot_authorize_a_receipt() -> TestResult {
    let a = FaultAdmission::with_limits(Some(1), None)?;
    let mut inputs = entry_inputs(&a, PaymentAuthorizationState::Held)?;
    let before = a.slot.backend.signatures.load(Ordering::SeqCst);
    assert!(live::prepare(&a.kernel, &mut inputs, &cancelled()).is_err());
    inputs.arm_cancellation(&a.kernel)?;
    let ordinary = KernelError::Internal("transport".into());
    assert!(live::prepare(&a.kernel, &mut inputs, &ordinary).is_err());
    assert_eq!(a.slot.backend.signatures.load(Ordering::SeqCst), before);
    Ok(())
}
