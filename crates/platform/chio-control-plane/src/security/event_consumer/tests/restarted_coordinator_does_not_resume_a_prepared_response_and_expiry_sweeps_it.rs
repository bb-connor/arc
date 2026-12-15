use super::*;

/// A coordinator restarted while a response is prepared but not dispatch
/// committed never resumes it, even when it could execute. The row waits,
/// outcome unknown, and the expiry sweep closes it as never committed.
#[test]
fn restarted_coordinator_does_not_resume_a_prepared_response_and_expiry_sweeps_it() {
    let directory =
        chio_test_support::private_tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
    let store = Arc::new(
        SqliteSecurityStateStore::open(directory.path().join("restart-no-resume.sqlite"))
            .unwrap_or_else(|error| panic!("restart store: {error}")),
    );
    let findings = vec![authoritative_finding()];
    let publication = publish_recovery_batch(store.as_ref(), &findings);
    let key = recovery_outbox_key(&publication, 0);
    let effects = Arc::new(AtomicUsize::new(0));
    let initial = recovery_planner(
        Arc::clone(&store),
        &findings,
        Arc::new(RecoveryPolicy {
            artifacts_unavailable: false,
        }),
        Arc::new(RecoveryCoordinator::new(false, false, Arc::clone(&effects))),
        Arc::new(FixedClock(10_002)),
    );
    initial
        .resume_incomplete_pass(1)
        .unwrap_or_else(|error| panic!("prime restart plan: {error}"));
    let planned = store
        .load_attested_finding_response_outbox(&key)
        .unwrap_or_else(|error| panic!("load restart plan: {error}"))
        .unwrap_or_else(|| panic!("restart plan missing"));
    let expires_at_unix_ms = planned
        .publication
        .as_ref()
        .unwrap_or_else(|| panic!("restart publication missing"))
        .body
        .response_plan
        .expires_at_unix_ms;
    let bound = store
        .transition_attested_finding_response_outbox(
            &planned,
            AttestedFindingResponseOutboxTransition::AdmissionArtifactsBound {
                artifact_digest: Digest32::new([74_u8; 32]),
            },
        )
        .unwrap_or_else(|error| panic!("bind restart artifacts: {error}"));
    let dispatch_id = RecordId::new(format!("recovery-dispatch-{}", key.action_id.as_str()))
        .unwrap_or_else(|error| panic!("restart dispatch id: {error}"));
    // The process dies after persisting the prepared row, mid-response.
    store
        .transition_attested_finding_response_outbox(
            &bound,
            AttestedFindingResponseOutboxTransition::AdmissionPrepared {
                prepared_dispatch_binding: Box::new(prepared_binding_for_outbox(
                    &bound,
                    dispatch_id.clone(),
                )),
            },
        )
        .unwrap_or_else(|error| panic!("stage restart prepared row: {error}"));
    drop(initial);

    // A restarted coordinator that could execute refuses to resume.
    let restarted = recovery_planner(
        Arc::clone(&store),
        &findings,
        Arc::new(RecoveryPolicy {
            artifacts_unavailable: false,
        }),
        Arc::new(RecoveryCoordinator::new(false, false, Arc::clone(&effects))),
        Arc::new(FixedClock(expires_at_unix_ms.saturating_sub(1))),
    );
    let refusal = rejected(
        restarted.resume_incomplete_pass(1),
        "a restarted coordinator must not resume a prepared response",
    );
    assert_eq!(refusal.code().as_str(), "active_response.resume_refused");
    let waiting = store
        .load_attested_finding_response_outbox(&key)
        .unwrap_or_else(|error| panic!("load refused row: {error}"))
        .unwrap_or_else(|| panic!("refused row missing"));
    assert_eq!(
        waiting.admission_state,
        AttestedFindingResponseAdmissionState::Prepared
    );
    assert_eq!(
        waiting.completion_state,
        AttestedFindingResponseCompletionState::OutcomeUnknownAfterDispatch
    );
    assert!(!waiting.is_complete());
    assert_eq!(effects.load(Ordering::Acquire), 0);
    drop(restarted);

    // At expiry the sweep closes the work as never committed.
    let termination_calls = Arc::new(AtomicUsize::new(0));
    let sweeper = recovery_planner(
        Arc::clone(&store),
        &findings,
        Arc::new(RecoveryPolicy {
            artifacts_unavailable: false,
        }),
        Arc::new(RecoveryCoordinator::expired_never_committed(
            Arc::clone(&effects),
            Arc::clone(&termination_calls),
        )),
        Arc::new(FixedClock(expires_at_unix_ms)),
    );
    let closed = rejected(
        sweeper.resume_incomplete_pass(1),
        "the expired prepared response must close with its terminal error",
    );
    assert_eq!(closed.code().as_str(), "active_response.never_committed");
    let swept = store
        .load_attested_finding_response_outbox(&key)
        .unwrap_or_else(|error| panic!("load swept row: {error}"))
        .unwrap_or_else(|| panic!("swept row missing"));
    assert_eq!(
        swept.admission_state,
        AttestedFindingResponseAdmissionState::Expired
    );
    assert_eq!(swept.execution_dispatch_id, Some(dispatch_id));
    assert!(swept.is_complete());
    assert_eq!(termination_calls.load(Ordering::Acquire), 1);
    assert_eq!(effects.load(Ordering::Acquire), 0);
}
