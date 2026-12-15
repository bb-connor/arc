use super::*;
use chio_security_types::ports::ResponseDispatchApproval;

fn shorter_signed_request(
    fixture: &RealAdapterFixture,
    binding: &PreparedActiveResponseDispatchBinding,
) -> ActiveResponseAdmissionRequest {
    let original = fixture.native_request();
    let mut proof_body = original.authorization().submission_proof().body.clone();
    proof_body.expires_at_unix_ms = binding
        .authorized_at_unix_ms
        .checked_add(5_000)
        .test_unwrap();
    assert!(binding.authorized_at_unix_ms < proof_body.expires_at_unix_ms);
    assert!(
        proof_body.expires_at_unix_ms
            < original
                .authorization()
                .submission_proof()
                .body
                .expires_at_unix_ms
    );
    let submitter = Keypair::from_seed(&[0x83_u8; 32]);
    assert_eq!(proof_body.submitter, submitter.public_key());
    let proof = ActiveResponseSubmissionProof::sign(proof_body, &submitter).test_unwrap();
    assert_eq!(
        proof.verify_for_plan_submitter(&submitter.public_key().id()),
        Ok(())
    );
    assert_ne!(
        chio_kernel::active_response_submission_proof_digest(&proof).test_unwrap(),
        chio_kernel::active_response_submission_proof_digest(
            original.authorization().submission_proof()
        )
        .test_unwrap()
    );
    let artifact_ref =
        AdmissionArtifactRef::new("independent-shorter-signed-admission-artifact").test_unwrap();
    assert_ne!(
        chio_kernel::active_response_admission_artifact_payload_digest(
            original.authorization().plan_body(),
            original.authorization().operator_capability(),
            original.authorization().governed_intent(),
            &proof,
            &original.threshold_proposal().cloned(),
            original.approval_tokens(),
        )
        .test_unwrap(),
        chio_kernel::active_response_admission_artifact_payload_digest(
            original.authorization().plan_body(),
            original.authorization().operator_capability(),
            original.authorization().governed_intent(),
            original.authorization().submission_proof(),
            &original.threshold_proposal().cloned(),
            original.approval_tokens(),
        )
        .test_unwrap()
    );
    let authorization = ActiveResponseAuthorizationRequest::new(
        original.authorization().operator_capability().clone(),
        original.authorization().plan_body().clone(),
        original.authorization().governed_intent().clone(),
        proof,
    )
    .test_unwrap();
    ActiveResponseAdmissionRequest::new(
        chio_security_types::FreshLiveAdmission::new(original.response_plan().clone())
            .test_unwrap(),
        authorization,
        artifact_ref,
        original.threshold_proposal().cloned(),
        original.approval_tokens().to_vec(),
    )
    .test_unwrap()
}

fn assert_same_semantic_binding(
    a: &PreparedActiveResponseDispatchBinding,
    b: &PreparedActiveResponseDispatchBinding,
) {
    assert_eq!(a.tenant_id, b.tenant_id);
    assert_eq!(a.action_id, b.action_id);
    assert_eq!(a.plan_hash, b.plan_hash);
    assert_eq!(
        a.authorization_capability_hash,
        b.authorization_capability_hash
    );
    assert_eq!(a.governed_intent_hash, b.governed_intent_hash);
    assert_eq!(a.policy_decision_hash, b.policy_decision_hash);
    assert_eq!(a.executor_authority_id, b.executor_authority_id);
    assert_eq!(
        a.executor_authority_generation,
        b.executor_authority_generation
    );
    match (&a.approval, &b.approval) {
        (ResponseDispatchApproval::Automatic, ResponseDispatchApproval::Automatic) => {}
        (
            ResponseDispatchApproval::Governed {
                approval_set_hash: a,
                ..
            },
            ResponseDispatchApproval::Governed {
                approval_set_hash: b,
                ..
            },
        ) => assert_eq!(a, b),
        _ => panic!("approval requirement changed between identical semantic requests"),
    }
}

fn prove_counterpart_was_admissible_at_recorded_time(
    fixture: &RealAdapterFixture,
    binding: &PreparedActiveResponseDispatchBinding,
    counterpart: &ActiveResponseAdmissionRequest,
) {
    let original = fixture.native_request();
    assert_eq!(original.response_plan(), counterpart.response_plan());
    assert_eq!(
        canonical_json_bytes(original.authorization().operator_capability()).test_unwrap(),
        canonical_json_bytes(counterpart.authorization().operator_capability()).test_unwrap()
    );
    assert_eq!(
        original.authorization().governed_intent(),
        counterpart.authorization().governed_intent()
    );
    assert_eq!(
        original.threshold_proposal(),
        counterpart.threshold_proposal()
    );
    assert_eq!(original.approval_tokens(), counterpart.approval_tokens());
    assert_eq!(
        fixture
            .runtime
            .kernel
            .authority_clock_reading()
            .test_unwrap()
            .unix_millis()
            .get(),
        binding.authorized_at_unix_ms
    );

    // A separate real kernel and durable stores admit the counterpart through
    // the complete production signature, artifact, policy and threshold path.
    // This is neither a forged unsigned expiry nor an artifact mismatch.
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let paths = RealAdapterPaths::in_directory(directory.path());
    let runtime = build_real_adapter_runtime(
        &paths,
        &fixture.operator_authority,
        &fixture.executor_signer,
        &fixture.threshold_policy_authority,
        &fixture.operator_scope,
        &fixture.threshold_requirement,
        &fixture.finding,
        original.response_plan(),
        Arc::clone(&fixture.clock),
        false,
    );
    let original_bindings = runtime
        .kernel
        .verify_active_response_authorization(original.authorization())
        .test_unwrap();
    let counterpart_bindings = runtime
        .kernel
        .verify_active_response_authorization(counterpart.authorization())
        .test_unwrap();
    assert_eq!(
        original_bindings.authorization_capability_hash(),
        counterpart_bindings.authorization_capability_hash()
    );
    assert_eq!(
        original_bindings.governed_intent_hash(),
        counterpart_bindings.governed_intent_hash()
    );
    assert_eq!(
        original_bindings.plan_body_hash(),
        counterpart_bindings.plan_body_hash()
    );
    assert_eq!(
        original_bindings.declared_approval_requirement(),
        counterpart_bindings.declared_approval_requirement()
    );
    assert_eq!(
        original_bindings.executor_subject(),
        counterpart_bindings.executor_subject()
    );
    assert_eq!(
        original_bindings.authenticated_submitter(),
        counterpart_bindings.authenticated_submitter()
    );
    let counterpart_prepared = runtime
        .kernel
        .prepare_active_response_admission(counterpart)
        .test_unwrap();
    let counterpart_binding = counterpart_prepared
        .durable_dispatch_binding(counterpart.response_plan())
        .test_unwrap();
    assert_eq!(
        counterpart_binding.authorized_at_unix_ms,
        binding.authorized_at_unix_ms
    );
    assert_same_semantic_binding(binding, &counterpart_binding);
    assert_eq!(runtime.executor.calls(), 0);
    assert_eq!(runtime.effects.executions(), 0);
}

const COUNTERPART_REFUSED: &str =
    "active-response admission denied: fresh active-response kernel or request changed";

// The counterpart is a genuine, differently signed artifact whose shorter
// window has expired. Neither the commit nor the owner cancellation may use
// it against the admissible original, and the owner stays reserved.
fn exercise_shorter_signed_window(cancel: bool) {
    let (_initial_time, fixture) = stable_fixture(true);
    let original = fixture.native_request();
    let Fresh {
        request: owned,
        owner,
        prepared,
    } = prepare_fresh(&fixture.runtime.kernel, original);
    let binding = prepared
        .durable_dispatch_binding(original.response_plan())
        .test_unwrap();
    let counterpart = shorter_signed_request(&fixture, &binding);
    prove_counterpart_was_admissible_at_recorded_time(&fixture, &binding, &counterpart);
    let alternate_expiry = counterpart
        .authorization()
        .submission_proof()
        .body
        .expires_at_unix_ms;
    assert_eq!(alternate_expiry % 1_000, 0);
    let _expired_alternate = chio_test_support::clock::scope_unix_secs(alternate_expiry / 1_000);
    let now = fixture
        .runtime
        .kernel
        .authority_clock_reading()
        .test_unwrap()
        .unix_millis()
        .get();
    assert_eq!(now, alternate_expiry);
    assert!(
        now < original
            .authorization()
            .submission_proof()
            .body
            .expires_at_unix_ms
    );
    assert!(now < original.response_plan().expires_at_unix_ms);
    let expired = fixture
        .runtime
        .kernel
        .verify_active_response_authorization(counterpart.authorization())
        .test_unwrap_err();
    assert!(
        matches!(expired, KernelError::GovernedTransactionDenied(ref reason)
        if reason == "active-response authorization denied: signed submission proof is outside the plan or current validity window"),
        "{expired:?}"
    );
    let before = retained_state(&fixture, &prepared);

    let kernel = &fixture.runtime.kernel;
    let attempt = if cancel {
        kernel.cancel_fresh_active_response(&counterpart, owner, "operator cancel")
    } else {
        kernel
            .commit_fresh_active_response(&counterpart, owner)
            .map(drop)
    };
    let (refused, retained) = match attempt {
        Ok(()) => (Ok(()), None),
        Err(failure) => (Err(failure.error), failure.retry),
    };
    assert!(
        retained.is_some(),
        "a refused counterpart must leave the original owner reserved"
    );

    assert_eq!(retained_state(&fixture, &prepared), before,
        "a different genuine shorter-window artifact cancelled the admissible original: {refused:?}");
    assert!(
        matches!(refused, Err(KernelError::GovernedTransactionDenied(ref reason))
        if reason == COUNTERPART_REFUSED),
        "{refused:?}"
    );
    assert_eq!(fixture.runtime.executor.calls(), 0);
    assert_eq!(fixture.runtime.effects.executions(), 0);
    assert_eq!(retained_state(&fixture, &prepared), before);

    // The returned owner still cancels its own original exactly once.
    if let (true, Some(owner)) = (cancel, retained) {
        kernel
            .cancel_fresh_active_response(&owned, *owner, "operator cancel")
            .test_unwrap();
        assert_compensated(&fixture, &prepared);
    }
}

#[test]
fn different_signed_shorter_artifact_cannot_compensate_original_governed_commit() {
    exercise_shorter_signed_window(false);
}

#[test]
fn different_signed_shorter_artifact_cannot_cancel_original_governed_reservation() {
    exercise_shorter_signed_window(true);
}

#[path = "artifact_identity/canonical_pin.rs"]
mod canonical_pin;

/// The consumer binds the submission proof to the reserved plan's pinned
/// submitter before the reservation binds the artifact digest. A proof that
/// is internally consistent but names and is signed by another key never
/// verifies under its own carried key.
#[test]
fn a_self_consistent_proof_from_another_submitter_is_refused_before_reservation() {
    let (_initial_time, fixture) = stable_fixture(true);
    let original = fixture.native_request();
    let plan = original.response_plan();
    let authorization = original.authorization();
    let admitted_at = authorization.submission_proof().body.issued_at_unix_ms;
    let artifacts = |proof: ActiveResponseSubmissionProof| {
        AttestedFindingAdmissionArtifacts::new(
            original.admission_artifact_ref().clone(),
            authorization.operator_capability().clone(),
            authorization.governed_intent().clone(),
            proof,
            original.threshold_proposal().cloned(),
            original.approval_tokens().to_vec(),
        )
    };

    let pinned = artifacts(authorization.submission_proof().clone());
    assert!(pinned
        .verify_admission_artifacts(original.admission_artifact_ref(), plan, admitted_at)
        .is_ok());

    let impostor = Keypair::from_seed(&[0x84_u8; 32]);
    let mut body = authorization.submission_proof().body.clone();
    body.submitter = impostor.public_key();
    let forged = ActiveResponseSubmissionProof::sign(body, &impostor).test_unwrap();
    assert_eq!(
        forged.verify_for_plan_submitter(&impostor.public_key().id()),
        Ok(()),
        "the forged proof is internally consistent"
    );
    let refused = artifacts(forged)
        .verify_admission_artifacts(original.admission_artifact_ref(), plan, admitted_at)
        .test_unwrap_err();
    assert_eq!(refused, PortError::integrity_failure());
}
