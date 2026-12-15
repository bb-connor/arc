use super::{
    checked_automatic_claim, dispatch, require_current, ActiveResponseExecutionOrigin,
    ActiveResponseExecutorError, DispatchMode,
};
use chio_security_types::ports::{
    ActionId, AutomaticResponsePreparationClaimOutcome, CanonicalBody, Digest32, LeaseOwnerId,
    PortError, PreparedActiveResponseDispatchBinding, RecordId, ResponseDispatchApproval,
    ResponseDispatchAuthorization, ResponseDispatchAuthorizationBody, ResponseDispatchCommitMode,
    ResponseDispatchCommitOutcome, ResponseDispatchCommitRequest, ResponseDispatchKey,
    ResponseDispatchLease, ResponseDispatchLoadOutcome, ResponseDispatchRecord, ResponsePlanRecord,
    ScheduledWork, TenantId, PREPARED_ACTIVE_RESPONSE_DISPATCH_BINDING_SCHEMA_VERSION,
    RESPONSE_DISPATCH_AUTHORIZATION_SCHEMA_VERSION,
};
use std::cell::Cell;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn candidate() -> TestResult<PreparedActiveResponseDispatchBinding> {
    Ok(PreparedActiveResponseDispatchBinding {
        schema_version: PREPARED_ACTIVE_RESPONSE_DISPATCH_BINDING_SCHEMA_VERSION,
        tenant_id: TenantId::new("tenant")?,
        action_id: ActionId::new("action")?,
        plan_hash: Digest32::new([1; 32]),
        dispatch_id: RecordId::new("dispatch")?,
        executor_authority_id: RecordId::new("executor")?,
        executor_authority_generation: 1,
        authorized_at_unix_ms: 10,
        authorization_capability_hash: Digest32::new([2; 32]),
        governed_intent_hash: Digest32::new([3; 32]),
        policy_decision_hash: Digest32::new([4; 32]),
        admission_artifact_fingerprint: Digest32::new([5; 32]),
        approval: ResponseDispatchApproval::Automatic,
    })
}

#[test]
fn claim_preserves_creation_and_prior_identity_without_promoting_a_retry() -> TestResult {
    use AutomaticResponsePreparationClaimOutcome::{Created, Existing};

    let candidate = candidate()?;
    let mut prior = candidate.clone();
    prior.authorized_at_unix_ms -= 1;
    prior.dispatch_id = RecordId::new("prior-dispatch")?;
    for outcome in [
        Created(Box::new(candidate.clone())),
        Existing(Box::new(candidate.clone())),
        Existing(Box::new(prior.clone())),
    ] {
        assert_eq!(
            checked_automatic_claim(&candidate, outcome.clone())?,
            outcome
        );
    }
    assert!(matches!(
        checked_automatic_claim(&candidate, Created(Box::new(prior))),
        Err(ActiveResponseExecutorError::OutcomeUnknown(_))
    ));
    Ok(())
}

#[test]
fn fresh_automatic_mode_rejects_every_other_origin_and_approval() -> TestResult {
    use ActiveResponseExecutionOrigin::{CommittedAdmission, CommittedDispatch, Fresh};
    use DispatchMode::{FreshAutomatic, FreshGoverned, Ordinary};

    let automatic = ResponseDispatchApproval::Automatic;
    let governed = ResponseDispatchApproval::Governed {
        admission_operation_id: RecordId::new("operation")?,
        admission_operation_version: 1,
        approval_set_hash: Digest32::new([6; 32]),
    };
    assert!(FreshAutomatic.requires_new_dispatch(Fresh, &automatic)?);
    assert!(FreshGoverned.requires_new_dispatch(Fresh, &governed)?);
    assert!(!Ordinary.requires_new_dispatch(CommittedDispatch, &automatic)?);
    for (mode, origin, approval) in [
        (FreshAutomatic, Fresh, &governed),
        (FreshAutomatic, CommittedAdmission, &automatic),
        (FreshAutomatic, CommittedDispatch, &automatic),
        (FreshGoverned, Fresh, &automatic),
    ] {
        assert!(matches!(
            mode.requires_new_dispatch(origin, approval),
            Err(ActiveResponseExecutorError::RejectedBeforeCommit(_))
        ));
    }
    Ok(())
}

// Exercise the acknowledgement boundary independently of dispatch construction.
fn dispatch_pair() -> TestResult<(ResponseDispatchCommitRequest, ResponseDispatchRecord)> {
    let binding = candidate()?;
    let response_plan = ResponsePlanRecord {
        tenant_id: binding.tenant_id.clone(),
        action_id: binding.action_id.clone(),
        generation: 1,
        state: RecordId::new("applying")?,
        canonical_body: CanonicalBody::new(b"{}".to_vec())?,
        body_hash: Digest32::new([7; 32]),
        due_at_unix_ms: None,
    };
    let authorization = ResponseDispatchAuthorization {
        body: ResponseDispatchAuthorizationBody {
            schema_version: RESPONSE_DISPATCH_AUTHORIZATION_SCHEMA_VERSION,
            key: ResponseDispatchKey {
                tenant_id: binding.tenant_id.clone(),
                dispatch_id: binding.dispatch_id,
            },
            action_id: binding.action_id.clone(),
            plan_hash: binding.plan_hash,
            response_body_hash: response_plan.body_hash,
            authorization_capability_hash: binding.authorization_capability_hash,
            governed_intent_hash: binding.governed_intent_hash,
            policy_decision_hash: binding.policy_decision_hash,
            admission_artifact_fingerprint: binding.admission_artifact_fingerprint,
            executor_authority_id: binding.executor_authority_id,
            executor_authority_generation: binding.executor_authority_generation,
            approval: binding.approval,
            authorized_at_unix_ms: binding.authorized_at_unix_ms,
        },
        canonical_body: CanonicalBody::new(b"{}".to_vec())?,
        body_hash: Digest32::new([8; 32]),
    };
    let initial_lease = ResponseDispatchLease {
        lease_owner_id: LeaseOwnerId::new("worker")?,
        lease_expires_at_unix_ms: 20,
    };
    let initial_work = ScheduledWork {
        tenant_id: binding.tenant_id,
        action_id: binding.action_id,
        lease_owner_id: initial_lease.lease_owner_id.clone(),
        lease_expires_at_unix_ms: initial_lease.lease_expires_at_unix_ms,
        fencing_token: 1,
    };
    Ok((
        ResponseDispatchCommitRequest {
            mode: ResponseDispatchCommitMode::Fresh,
            authorization: authorization.clone(),
            response_plan: response_plan.clone(),
            initial_lease,
        },
        ResponseDispatchRecord {
            authorization,
            response_plan,
            initial_work,
        },
    ))
}

#[test]
fn automatic_only_drives_this_attempts_exact_live_acknowledgement() -> TestResult {
    use ResponseDispatchCommitOutcome::{Committed, Existing};
    use ResponseDispatchLoadOutcome::{Found, Missing};

    let (prepared, record) = dispatch_pair()?;
    let mut changed = record.clone();
    changed.authorization.body.authorized_at_unix_ms -= 1;
    let mut stale = record.clone();
    stale.initial_work.fencing_token = 0;
    let prepare_count = Cell::new(0);
    let commit_count = Cell::new(0);
    let drive_count = Cell::new(0);
    let attempt = |lookup, outcome| {
        dispatch(
            lookup,
            &ResponseDispatchApproval::Automatic,
            || {
                prepare_count.set(prepare_count.get() + 1);
                Ok(prepared.clone())
            },
            |_| {
                commit_count.set(commit_count.get() + 1);
                outcome
            },
            |accepted| {
                drive_count.set(drive_count.get() + 1);
                require_current(accepted, &prepared.response_plan, 10)
            },
        )
    };
    for lookup in [
        Ok(Found(Box::new(record.clone()))),
        Err(PortError::unavailable()),
    ] {
        assert!(matches!(
            attempt(lookup, Ok(Committed(record.clone()))),
            Err(ActiveResponseExecutorError::OutcomeUnknown(_))
        ));
    }
    assert_eq!(
        (prepare_count.get(), commit_count.get(), drive_count.get()),
        (0, 0, 0)
    );
    for outcome in [
        Ok(Existing(record.clone())),
        Ok(Committed(changed)),
        Ok(Committed(stale)),
        Err(PortError::unavailable()),
    ] {
        assert!(matches!(
            attempt(Ok(Missing), outcome),
            Err(ActiveResponseExecutorError::OutcomeUnknown(_))
        ));
    }
    assert_eq!(
        (prepare_count.get(), commit_count.get(), drive_count.get()),
        (4, 4, 0)
    );
    attempt(Ok(Missing), Ok(Committed(record.clone())))?;
    assert_eq!(
        (prepare_count.get(), commit_count.get(), drive_count.get()),
        (5, 5, 1)
    );
    assert!(matches!(
        require_current(&record, &prepared.response_plan, 20),
        Err(ActiveResponseExecutorError::OutcomeUnknown(reason))
            if reason == "fresh dispatch no longer has its initial live response and lease"
    ));
    Ok(())
}

#[test]
fn automatic_preparation_wait_cannot_commit_after_expiry_or_clock_rollback() -> TestResult {
    use super::super::prepare_automatic_dispatch;
    use ActiveResponseExecutorError::RejectedBeforeCommit;

    let (prepared, record) = dispatch_pair()?;
    let commits = Cell::new(0);
    let drives = Cell::new(0);
    let attempt = |last: Option<u64>| {
        let mut times = [Some(15), last].into_iter();
        dispatch(
            Ok(ResponseDispatchLoadOutcome::Missing),
            &ResponseDispatchApproval::Automatic,
            || {
                prepare_automatic_dispatch(
                    || {
                        times
                            .next()
                            .flatten()
                            .ok_or_else(|| RejectedBeforeCommit("clock".into()))
                    },
                    |now| {
                        assert_eq!(now, 15);
                        Ok(prepared.clone())
                    },
                )
            },
            |_| {
                commits.set(commits.get() + 1);
                Ok(ResponseDispatchCommitOutcome::Committed(record.clone()))
            },
            |_| {
                drives.set(drives.get() + 1);
                Ok(())
            },
        )
    };
    for now in [14, 20, 21] {
        assert!(matches!(
            attempt(Some(now)),
            Err(RejectedBeforeCommit(reason)) if reason.contains("automatic dispatch window")
        ));
    }
    assert!(matches!(
        attempt(None),
        Err(RejectedBeforeCommit(reason)) if reason == "clock"
    ));
    assert_eq!((commits.get(), drives.get()), (0, 0));
    attempt(Some(15))?;
    attempt(Some(19))?;
    assert_eq!((commits.get(), drives.get()), (2, 2));
    Ok(())
}
