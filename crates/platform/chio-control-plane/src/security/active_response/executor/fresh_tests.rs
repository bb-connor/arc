use super::super::tests::Harness;
use super::*;
use chio_security_types::ports::{PortError, ResponseDispatchCommitMode};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn fresh_governed_executes_once_and_only_ordinary_replay_maps_the_result() -> TestResult {
    let harness = Harness::new();
    let raw = harness.governed_request();
    let execute = || {
        harness
            .executor
            .execute_checked(&raw, DispatchMode::FreshGoverned)
    };
    let first = execute()?;
    assert!(!first.recovered());
    assert_eq!(harness.effect_executions(), 1);
    assert!(matches!(
        execute(),
        Err(ActiveResponseExecutorError::OutcomeUnknown(_))
    ));
    let replay = harness.executor.execute_source(&raw)?;
    assert!(replay.recovered());
    assert_eq!(first.proof_evidence_id(), replay.proof_evidence_id());
    assert_eq!(harness.effect_executions(), 1);
    Ok(())
}

#[test]
fn fresh_governed_rejects_automatic_and_both_resume_origins() -> TestResult {
    let harness = Harness::new();
    let mut raw = harness.governed_request();
    for origin in [
        ActiveResponseExecutionOrigin::CommittedAdmission,
        ActiveResponseExecutionOrigin::CommittedDispatch,
    ] {
        raw.origin = origin;
        assert!(matches!(
            harness
                .executor
                .execute_checked(&raw, DispatchMode::FreshGoverned),
            Err(ActiveResponseExecutorError::RejectedBeforeCommit(reason))
                if reason == "fresh governed execution requires a fresh governed admission"
        ));
    }
    assert_eq!(
        harness.executor.store.load_dispatch(&ResponseDispatchKey {
            tenant_id: raw.response_plan.tenant_id,
            dispatch_id: raw.dispatch_id,
        })?,
        ResponseDispatchLoadOutcome::Missing
    );
    assert!(matches!(
        harness
            .executor
            .execute_checked(&harness.automatic_request(), DispatchMode::FreshGoverned),
        Err(ActiveResponseExecutorError::RejectedBeforeCommit(reason))
                if reason == "fresh governed execution requires a fresh governed admission"
    ));
    assert_eq!(harness.effect_executions(), 0);
    Ok(())
}

fn committed(
    harness: &Harness,
) -> Result<(ResponseDispatchCommitRequest, ResponseDispatchRecord), Box<dyn std::error::Error>> {
    let raw = harness.governed_request();
    let request = harness.executor.validate_execution_request(raw.clone())?;
    let prepared = harness.executor.prepare_fresh_dispatch(&request, &raw)?;
    assert_eq!(prepared.authorization.body.approval, request.approval);
    let ResponseDispatchCommitOutcome::Committed(exact) =
        harness.executor.store.commit_dispatch(&prepared)?
    else {
        return Err("initial governed dispatch already existed".into());
    };
    Ok((prepared, exact))
}

#[test]
fn fresh_governed_commit_must_acknowledge_the_exact_preparation() -> TestResult {
    let harness = Harness::new();
    let (prepared, exact) = committed(&harness)?;
    let refuse = |outcome| {
        let result: Result<(), _> = fresh::dispatch(
            Ok(ResponseDispatchLoadOutcome::Missing),
            &prepared.authorization.body.approval,
            || Ok(prepared.clone()),
            |_| outcome,
            |_| panic!("an uncertain commitment reached execution"),
        );
        assert!(matches!(
            result,
            Err(ActiveResponseExecutorError::OutcomeUnknown(_))
        ));
    };
    refuse(Ok(ResponseDispatchCommitOutcome::Existing(exact.clone())));
    for error in [
        PortError::unavailable(),
        PortError::conflict(),
        PortError::invalid_data(),
        PortError::integrity_failure(),
    ] {
        refuse(Err(error));
    }
    let mut altered = exact.clone();
    altered.authorization.body.approval = ResponseDispatchApproval::Automatic;
    refuse(Ok(ResponseDispatchCommitOutcome::Committed(altered)));
    let mut altered = exact.clone();
    altered.response_plan.generation += 1;
    refuse(Ok(ResponseDispatchCommitOutcome::Committed(altered)));
    let mut altered = exact.clone();
    altered.initial_work.lease_expires_at_unix_ms -= 1;
    refuse(Ok(ResponseDispatchCommitOutcome::Committed(altered)));
    let mut altered = exact.clone();
    altered.initial_work.lease_owner_id = LeaseOwnerId::new("other-worker")?;
    refuse(Ok(ResponseDispatchCommitOutcome::Committed(altered)));
    let mut altered = exact.clone();
    altered.initial_work.fencing_token = 0;
    refuse(Ok(ResponseDispatchCommitOutcome::Committed(altered)));
    let late_failure: Result<(), _> = fresh::dispatch(
        Ok(ResponseDispatchLoadOutcome::Missing),
        &prepared.authorization.body.approval,
        || Ok(prepared.clone()),
        |_| Ok(ResponseDispatchCommitOutcome::Committed(exact)),
        |_| {
            Err(ActiveResponseExecutorError::RejectedBeforeCommit(
                "late failure".into(),
            ))
        },
    );
    assert!(matches!(
        late_failure,
        Err(ActiveResponseExecutorError::OutcomeUnknown(_))
    ));
    assert_eq!(harness.effect_executions(), 0);
    Ok(())
}

#[test]
fn fresh_governed_requires_the_same_current_record_and_live_initial_lease() -> TestResult {
    let harness = Harness::new();
    let (_, exact) = committed(&harness)?;
    let now = exact.authorization.body.authorized_at_unix_ms;
    fresh::require_current(&exact, &exact.response_plan, now)?;
    let mut advanced = exact.response_plan.clone();
    advanced.generation += 1;
    for (current, time) in [
        (&advanced, now),
        (
            &exact.response_plan,
            exact.initial_work.lease_expires_at_unix_ms,
        ),
        (&exact.response_plan, now - 1),
    ] {
        assert!(matches!(
            fresh::require_current(&exact, current, time),
            Err(ActiveResponseExecutorError::OutcomeUnknown(_))
        ));
    }

    Ok(())
}

#[test]
fn fresh_governed_requires_absence_and_the_original_approval_before_commit() -> TestResult {
    let harness = Harness::new();
    let (prepared, exact) = committed(&harness)?;
    for lookup in [
        Err(PortError::unavailable()),
        Ok(ResponseDispatchLoadOutcome::Found(Box::new(exact))),
    ] {
        let result: Result<(), _> = fresh::dispatch(
            lookup,
            &prepared.authorization.body.approval,
            || panic!("prepared a dispatch without proving absence"),
            |_| panic!("committed without proving absence"),
            |_| panic!("recovered a pre-existing dispatch"),
        );
        assert!(matches!(
            result,
            Err(ActiveResponseExecutorError::OutcomeUnknown(_))
        ));
    }
    let mut resumed = prepared.clone();
    resumed.mode = ResponseDispatchCommitMode::GovernedCommittedResume;
    let mut changed = prepared.clone();
    let ResponseDispatchApproval::Governed {
        admission_operation_version,
        ..
    } = &mut changed.authorization.body.approval
    else {
        return Err("expected governed preparation".into());
    };
    *admission_operation_version += 1;
    for invalid in [resumed, changed] {
        let refused: Result<(), _> = fresh::dispatch(
            Ok(ResponseDispatchLoadOutcome::Missing),
            &prepared.authorization.body.approval,
            || Ok(invalid),
            |_| panic!("committed a changed approval or resumed preparation"),
            |_| panic!("executed a changed approval or resumed preparation"),
        );
        assert!(matches!(
            refused,
            Err(ActiveResponseExecutorError::RejectedBeforeCommit(_))
        ));
    }
    assert_eq!(harness.effect_executions(), 0);
    Ok(())
}
