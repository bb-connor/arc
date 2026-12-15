//! Exercise the kernel's production capture and both host lookup paths.

use super::*;
use crate::admission_operation::{OriginalToolEnrollment, OriginalToolRotationGuard};
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) fn capture(
    fixture: &Fixture,
) -> Result<OriginalToolEnrollment, AdmissionOperationStoreError> {
    OriginalToolEnrollment::capture(
        &fixture.binding,
        fixture.original.clone(),
        &fixture.admission,
        &fixture.request,
        &fixture.retained,
    )
}

#[derive(Default)]
pub(super) struct Lease {
    binding: Option<AdmissionOperationBindingV1>,
    retired: AtomicBool,
}

impl Lease {
    pub(super) fn current(binding: &AdmissionOperationBindingV1) -> Arc<Self> {
        Arc::new(Self {
            binding: Some(binding.clone()),
            ..Self::default()
        })
    }
}

impl OriginalToolRotationGuard for Lease {
    fn require_current(
        &self,
        binding: &AdmissionOperationBindingV1,
    ) -> Result<(), AdmissionOperationStoreError> {
        let Some(original) = &self.binding else {
            return Err(AdmissionOperationStoreError::Unavailable("no lease".into()));
        };
        if original != binding || self.retired.load(Ordering::Relaxed) {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        Ok(())
    }
}

#[test]
fn only_fresh_custody_returns_the_original_verified_attempt() -> TestResult {
    use AdmissionAuthorityUse::{Fresh, Historical};

    let fixture = Fixture::new()?;
    let enrollment = capture(&fixture)?;
    let binding = &fixture.binding;
    assert_eq!(enrollment.binding(), binding);
    let (authority, recovery) = enrollment.fresh(binding, Lease::current(binding))?;
    authority.require_binding(binding, Fresh)?;
    assert!(same_key(authority.receipt_key(), &key(11).public_key()));
    assert!(same_key(authority.dispatch_key(), &key(12).public_key()));
    assert!(authority.exempt_dsse_key().is_none());
    let (original, verified) =
        recovery.require_original_fresh(binding, &fixture.request, &authority)?;
    assert!(std::ptr::eq(original, fixture.original.as_ref()));
    assert!(verified.same_verified_body(&fixture.admission));
    let (attempt, governed) = recovery.require_original_attempt_fresh(binding, &authority)?;
    assert!(governed.is_none());
    assert_eq!(
        canonical_json_bytes(attempt)?,
        canonical_json_bytes(&fixture.request)?
    );

    let (prior, historical) = enrollment.historical(binding)?;
    prior.require_binding(binding, Historical)?;
    historical.require_original_historical(binding, &fixture.request, &prior)?;
    assert_store_fenced(prior.require_binding(binding, Fresh));
    assert_fenced(historical.require_original_attempt_fresh(binding, &prior));
    assert_fenced(historical.require_original_attempt_fresh(binding, &authority));
    assert_fenced(recovery.require_original_attempt_fresh(binding, &prior));
    assert_fenced(historical.require_original_fresh(binding, &fixture.request, &authority));
    assert_fenced(recovery.require_original_historical(binding, &fixture.request, &prior));
    Ok(())
}

#[test]
fn lookup_refuses_a_different_tenant_or_request() -> TestResult {
    let mut fixture = Fixture::new()?;
    let enrollment = capture(&fixture)?;
    let (other, _) = enroll(&fixture.original, &fixture.request, "tenant-b")?;
    fixture.retained.validate_binding(&other)?;
    assert_ne!(other.operation_id(), fixture.binding.operation_id());
    assert_store_fenced(enrollment.historical(&other));
    assert_store_fenced(enrollment.fresh(&other, Lease::current(&other)));
    let binding = &fixture.binding;
    assert_store_fenced(enrollment.fresh(binding, Lease::current(&other)));
    let (authority, recovery) = enrollment.fresh(binding, Lease::current(binding))?;
    let (prior, historical) = enrollment.historical(binding)?;
    fixture.request.arguments = serde_json::json!({"document": "B"});
    let changed = capture(&fixture).err();
    assert!(
        matches!(&changed, Some(AdmissionOperationStoreError::Invariant(detail))
            if detail == "request differs from its retained admission material"),
        "{changed:?}"
    );
    assert_request_differs(recovery.require_original_fresh(binding, &fixture.request, &authority));
    assert_request_differs(historical.require_original_historical(
        binding,
        &fixture.request,
        &prior,
    ));
    Ok(())
}

#[test]
fn matching_bytes_and_snapshot_do_not_join_independent_captures() -> TestResult {
    let fixture = Fixture::new()?;
    let first = capture(&fixture)?;
    let second = capture(&fixture)?;
    let binding = &fixture.binding;
    let lease = Lease::current(binding);
    let (authority, _) = first.fresh(binding, lease.clone())?;
    let (_, recovery) = second.fresh(binding, lease)?;
    assert_fenced(recovery.require_original_attempt_fresh(binding, &authority));
    assert_fenced(recovery.require_original_fresh(binding, &fixture.request, &authority));
    let (prior, _) = first.historical(binding)?;
    let (_, historical) = second.historical(binding)?;
    assert_fenced(historical.require_original_historical(binding, &fixture.request, &prior));
    Ok(())
}

#[test]
fn capture_refuses_local_verification_and_substituted_pins() -> TestResult {
    let fixture = Fixture::new()?;
    let local = verify_capability(
        &fixture.request.capability,
        fixture.original.as_ref(),
        &FixedClock::new(110),
    )
    .map_err(|_| "local capability verification failed")?;
    let mut changed = policy();
    changed.grants[0].max_invocations = Some(2);
    for (snapshot, verified) in [
        (fixture.original.clone(), &local),
        (snapshot(15, 12, 13)?, &fixture.admission),
        (snapshot(11, 12, 15)?, &fixture.admission),
        (
            snapshot_for_policy(11, 12, 13, &changed)?,
            &fixture.admission,
        ),
    ] {
        assert_store_fenced(OriginalToolEnrollment::capture(
            &fixture.binding,
            snapshot,
            verified,
            &fixture.request,
            &fixture.retained,
        ));
    }
    Ok(())
}

#[test]
fn capture_authenticates_the_envelope_even_when_the_row_agrees() -> TestResult {
    let mut fixture = Fixture::new()?;
    let mut body = fixture.request.capability.body();
    body.expires_at -= 1;
    let other = CapabilityToken::sign(body, fixture.original.authorities().capability())?;
    assert!(other.verify_signature(&key(13).public_key())?);
    fixture.request.capability.signature = other.signature.clone();
    assert!(fixture
        .admission
        .matches_verified_token_body(&fixture.request.capability));
    (fixture.binding, fixture.retained) = enroll(&fixture.original, &fixture.request, "tenant-a")?;
    fixture.retained.validate_binding(&fixture.binding)?;
    assert_store_fenced(capture(&fixture));

    // A valid signature on a different body cannot reuse the original verification.
    fixture.request.capability = other;
    (fixture.binding, fixture.retained) = enroll(&fixture.original, &fixture.request, "tenant-a")?;
    fixture.retained.validate_binding(&fixture.binding)?;
    assert_store_fenced(capture(&fixture));
    Ok(())
}

#[test]
fn both_fresh_credentials_recheck_their_own_guard() -> TestResult {
    let fixture = Fixture::new()?;
    let enrollment = capture(&fixture)?;
    let binding = &fixture.binding;
    let unleased = enrollment.fresh(binding, Arc::new(Lease::default())).err();
    assert!(
        matches!(&unleased, Some(AdmissionOperationStoreError::Unavailable(detail))
            if detail == "no lease"),
        "{unleased:?}"
    );
    let lease = Lease::current(binding);
    let (authority, recovery) = enrollment.fresh(binding, lease.clone())?;
    let (current, other) = enrollment.fresh(binding, Lease::current(binding))?;
    // The two production providers may resolve the same enrollment separately.
    recovery.require_original_attempt_fresh(binding, &current)?;
    other.require_original_attempt_fresh(binding, &authority)?;
    lease.retired.store(true, Ordering::Relaxed);
    assert_store_fenced(enrollment.fresh(binding, lease));
    assert_store_fenced(authority.require_binding(binding, AdmissionAuthorityUse::Fresh));
    assert_fenced(recovery.require_original_attempt_fresh(binding, &current));
    assert_fenced(other.require_original_attempt_fresh(binding, &authority));
    other.require_original_attempt_fresh(binding, &current)?;
    let (prior, historical) = enrollment.historical(binding)?;
    historical.require_original_historical(binding, &fixture.request, &prior)?;
    Ok(())
}

#[test]
fn either_fresh_half_keeps_the_rotation_lease_alive() -> TestResult {
    let fixture = Fixture::new()?;
    let enrollment = capture(&fixture)?;
    let binding = &fixture.binding;
    for drop_authority_first in [true, false] {
        let lease = Lease::current(binding);
        let weak = Arc::downgrade(&lease);
        let (authority, recovery) = enrollment.fresh(binding, lease)?;
        if drop_authority_first {
            drop(authority);
            assert!(weak.upgrade().is_some());
            drop(recovery);
        } else {
            drop(recovery);
            assert!(weak.upgrade().is_some());
            drop(authority);
        }
        assert!(weak.upgrade().is_none());
    }
    Ok(())
}

#[test]
fn approval_required_by_the_binding_alone_prevents_plain_capture() -> TestResult {
    let mut fixture = Fixture::new()?;
    let plain = capture(&fixture)?;
    let binding = &fixture.binding;
    let required = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
        kind: binding.kind(),
        namespace: AuthenticatedRequestNamespace::from_authentication_context(
            binding.coordinator_authority_id().clone(),
            "tenant-a",
        )?,
        request_id: binding.request_id().clone(),
        capability_id: binding.capability_id().clone(),
        authorization_capability_hash: binding.authorization_capability_hash().clone(),
        request_binding: AdmissionRequestBindingV1::new_with_action_parameter_hash(
            binding.immutable_request_hash().clone(),
            binding.action_parameter_hash().clone(),
            AdmissionParticipantRequirements {
                approval: true,
                ..binding.participant_requirements()
            },
        )?,
        policy_hash: binding.policy_hash().clone(),
        effect_class: binding.effect_class(),
    })?;
    fixture.retained.validate_binding(&required)?;
    assert_eq!(required.replay_key(), binding.replay_key());
    assert_ne!(required.operation_id(), binding.operation_id());
    assert_store_fenced(plain.historical(&required));
    assert_store_fenced(plain.fresh(&required, Lease::current(&required)));
    fixture.binding = required;
    assert_store_fenced(capture(&fixture));
    Ok(())
}

#[test]
fn plain_capture_cannot_downgrade_an_approved_attempt() -> TestResult {
    let kernel = approval_kernel(sha256_hex(b"tool-policy"))?;
    let mut fixture = Fixture::with_snapshot(kernel.authority_snapshot())?;
    let _validated = approve_attempt(&kernel, &mut fixture, "enrollment-vote")?;
    assert!(fixture.binding.participant_requirements().approval);
    fixture
        .retained
        .validate_request_material(&fixture.request)?;
    assert_store_fenced(capture(&fixture));
    fixture.request = fixture.retained.request_for_revalidation().clone();
    assert!(fixture.request.approval_token.is_none());
    assert_store_fenced(capture(&fixture));
    Ok(())
}

#[test]
fn plain_capture_refuses_a_valid_transient_execution_nonce() -> TestResult {
    use crate::execution_nonce::{
        mint_execution_nonce, validate_execution_nonce, ExecutionNonceConfig, NonceBinding,
    };

    let mut fixture = Fixture::new()?;
    let request = &fixture.request;
    let binding = NonceBinding {
        subject_id: request.agent_id.clone(),
        request_id: request.request_id.clone(),
        capability_id: request.capability.id.clone(),
        tool_server: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        parameter_hash: sha256_hex(&canonical_json_bytes(&request.arguments)?),
    };
    let nonce = mint_execution_nonce(
        &fixture.original,
        binding.clone(),
        &ExecutionNonceConfig::default(),
        110,
    )?;
    validate_execution_nonce(&nonce, &fixture.original, &binding, 111)?;
    fixture.request.execution_nonce = Some(nonce);
    fixture
        .retained
        .validate_request_material(&fixture.request)?;
    assert_store_fenced(capture(&fixture));
    Ok(())
}
