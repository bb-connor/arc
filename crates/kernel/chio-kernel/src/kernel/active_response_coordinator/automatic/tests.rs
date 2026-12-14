//! Exercise the handoff boundaries without minting an admission or invoking an effect.
use super::*;
use chio_security_types::ports::{
    ActionId, TenantId, PREPARED_ACTIVE_RESPONSE_DISPATCH_BINDING_SCHEMA_VERSION,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn binding() -> TestResult<PreparedActiveResponseDispatchBinding> {
    Ok(PreparedActiveResponseDispatchBinding {
        schema_version: PREPARED_ACTIVE_RESPONSE_DISPATCH_BINDING_SCHEMA_VERSION,
        tenant_id: TenantId::new("tenant")?,
        action_id: ActionId::new("action")?,
        plan_hash: Digest32::new([1; 32]),
        dispatch_id: RecordId::new("dispatch")?,
        executor_authority_id: RecordId::new("executor")?,
        executor_authority_generation: 4,
        authorized_at_unix_ms: 10_000,
        authorization_capability_hash: Digest32::new([2; 32]),
        governed_intent_hash: Digest32::new([3; 32]),
        policy_decision_hash: Digest32::new([4; 32]),
        admission_artifact_fingerprint: Digest32::new([5; 32]),
        approval: ResponseDispatchApproval::Automatic,
    })
}

#[track_caller]
fn retryable<T>(result: Result<T, KernelError>, reason: &str) {
    assert!(matches!(
        result,
        Err(KernelError::Internal(message)) if message.contains(reason)
    ));
}

#[test]
fn only_a_new_exact_automatic_claim_can_mint_the_owner() -> TestResult {
    use AutomaticResponsePreparationClaimOutcome::{Created, Existing};
    let candidate = binding()?;
    require_created(&candidate, Created(Box::new(candidate.clone())))?;
    retryable(
        require_created(&candidate, Existing(Box::new(candidate.clone()))),
        "already claimed",
    );

    let mut changed = candidate.clone();
    changed.authorized_at_unix_ms -= 1;
    retryable(
        require_created(&candidate, Existing(Box::new(changed.clone()))),
        "already claimed",
    );
    for mutation in [
        changed,
        PreparedActiveResponseDispatchBinding {
            executor_authority_generation: 5,
            ..candidate.clone()
        },
        PreparedActiveResponseDispatchBinding {
            tenant_id: TenantId::new("other")?,
            ..candidate.clone()
        },
        PreparedActiveResponseDispatchBinding {
            dispatch_id: RecordId::new("other")?,
            ..candidate.clone()
        },
        PreparedActiveResponseDispatchBinding {
            authorization_capability_hash: Digest32::new([6; 32]),
            ..candidate.clone()
        },
        PreparedActiveResponseDispatchBinding {
            policy_decision_hash: Digest32::new([7; 32]),
            ..candidate.clone()
        },
        PreparedActiveResponseDispatchBinding {
            admission_artifact_fingerprint: Digest32::new([8; 32]),
            ..candidate.clone()
        },
    ] {
        retryable(
            require_created(&candidate, Created(Box::new(mutation))),
            "creation binding changed",
        );
    }
    Ok(())
}

#[test]
fn the_projection_cannot_replace_the_request_allocation() -> TestResult {
    let original = Arc::new(binding()?);
    let same = Arc::clone(&original);
    let replacement = Arc::new((*original).clone());
    require_allocation(&original, same.as_ref())?;
    assert!(matches!(
        require_allocation(&original, replacement.as_ref()),
        Err(KernelError::GovernedTransactionDenied(reason))
            if reason.ends_with("automatic response owner changed")
    ));
    Ok(())
}

#[test]
fn only_an_exact_fence_acknowledges_cancellation() -> TestResult {
    use AutomaticActiveResponseDispatchFenceOutcome::{DispatchCommitted, Fenced};
    require_fenced(Fenced)?;
    retryable(require_fenced(DispatchCommitted), "already committed");
    retryable::<()>(
        Err(unresolved(active_response_denied("authorization changed"))),
        "requires reconciliation",
    );
    Ok(())
}

#[test]
fn fresh_evidence_excludes_readback() -> TestResult {
    require_fresh_result(false)?;
    retryable(require_fresh_result(true), "recovered evidence");
    Ok(())
}

#[test]
fn verify_again_after_waits_at_the_shortest_deadline() -> TestResult {
    require_window(10_000, 10_100, 10_500, 10_100)?;
    require_window(10_000, 10_100, 10_500, 10_499)?;
    for (authorized, checked, final_sample) in [
        (10_000, 9_999, 10_100),
        (10_000, 10_100, 10_099),
        (10_000, 10_100, 10_500),
        (10_000, 10_100, 10_501),
    ] {
        assert!(matches!(
            require_window(authorized, checked, 10_500, final_sample),
            Err(KernelError::GovernedTransactionDenied(reason))
                if reason.ends_with("automatic authorization window changed")
        ));
    }
    Ok(())
}

#[test]
fn executor_enrollment_requires_the_same_key_and_generation() -> TestResult {
    use chio_core::Keypair;
    let subject = Keypair::generate().public_key();
    let original = ActiveResponseExecutorAuthorityIdentity::new(subject.clone(), 7)?;
    let new_generation = ActiveResponseExecutorAuthorityIdentity::new(subject, 8)?;
    let other = ActiveResponseExecutorAuthorityIdentity::new(Keypair::generate().public_key(), 7)?;
    assert!(same_executor(&original, &original.clone()));
    assert!(!same_executor(&original, &new_generation));
    assert!(!same_executor(&original, &other));
    Ok(())
}

#[test]
fn original_use_blocks_rotation_then_refuses_the_retired_snapshot() -> TestResult {
    use crate::kernel::settlement_test_config;

    let kernel =
        ChioKernel::new_with_clock(settlement_test_config(), chio_test_support::clock::clock())?;
    let original = kernel.authority_snapshot();
    let next = settlement_test_config();
    let reload = || {
        kernel.reload_authorities(
            &original,
            Arc::clone(&next.authorities),
            &next.verify_only_keys,
            &next.capability_issuers,
            &next.capability_trust_roots,
        )
    };
    let pinned = pin_original(&kernel, &original)?;
    assert!(matches!(
        reload(),
        Err(crate::kernel::KernelBuildError::Stale)
    ));
    drop(pinned);
    let current = reload()?;
    assert!(!Arc::ptr_eq(&current, &original));
    retryable(pin_original(&kernel, &original), "installation retired");
    let _current = pin_original(&kernel, &current)?;
    Ok(())
}

#[test]
fn every_authenticated_deadline_can_close_the_window() -> TestResult {
    use super::super::verification::automatic_deadline;
    assert_eq!(automatic_deadline(10, 11, 10_999, 10_550, 10_550)?, 10_000);
    assert_eq!(automatic_deadline(11, 10, 10_999, 10_550, 10_550)?, 10_000);
    assert_eq!(automatic_deadline(11, 11, 10_201, 10_550, 10_550)?, 10_201);
    assert_eq!(automatic_deadline(11, 11, 10_999, 10_202, 10_550)?, 10_202);
    assert_eq!(automatic_deadline(11, 11, 10_999, 10_550, 10_203)?, 10_203);
    assert!(matches!(
        automatic_deadline(u64::MAX, u64::MAX, 1, 1, 1),
        Err(KernelError::GovernedTransactionDenied(reason))
            if reason.ends_with("invalid automatic deadline")
    ));
    Ok(())
}
