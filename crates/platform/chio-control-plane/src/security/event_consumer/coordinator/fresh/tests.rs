use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Barrier;

struct TestPhase(usize);

#[test]
fn transfer_keeps_the_exact_owner_until_the_next_phase() -> PortResult<()> {
    let owner = Arc::new(TestPhase(17));
    let prepare = Transfer::new(Arc::clone(&owner));
    let projection = prepare.apply(|input| {
        assert!(Arc::ptr_eq(&input, &owner));
        Ok((input.0, input))
    })?;
    assert_eq!(projection, 17);
    assert!(matches!(
        prepare.take(),
        Err(error) if error.kind() == PortErrorKind::IntegrityFailure
    ));
    let commit = Transfer::new(prepare.into_output()?);
    commit.apply(|input| {
        assert!(Arc::ptr_eq(&input, &owner));
        Ok(((), input))
    })?;
    assert!(Arc::ptr_eq(&commit.into_output()?, &owner));
    Ok(())
}

#[test]
fn callback_runs_unlocked_and_reentry_cannot_reuse_input() -> PortResult<()> {
    let step = Transfer::new(TestPhase(1));
    step.apply(|phase| {
        assert!(step.input.try_lock().is_ok());
        assert!(matches!(
            step.take(),
            Err(error) if error.kind() == PortErrorKind::IntegrityFailure
        ));
        Ok(((), TestPhase(phase.0 + 1)))
    })?;
    assert!(matches!(
        step.apply(|phase| Ok(((), phase))),
        Err(error) if error.kind() == PortErrorKind::IntegrityFailure
    ));
    assert_eq!(step.into_output()?.0, 2);
    Ok(())
}

#[test]
fn failed_or_cancelled_step_cannot_yield_a_commit() -> PortResult<()> {
    let failed = Transfer::<_, TestPhase>::new(TestPhase(1));
    let result: PortResult<()> = failed.apply(|_| Err(PortError::unavailable()));
    assert_eq!(
        result.err().map(|error| error.kind()),
        Some(PortErrorKind::Unavailable)
    );
    assert!(matches!(
        failed.take(),
        Err(error) if error.kind() == PortErrorKind::IntegrityFailure
    ));
    assert!(matches!(
        failed.into_output(),
        Err(error) if error.kind() == PortErrorKind::IntegrityFailure
    ));

    let cancelled = Transfer::<_, TestPhase>::new(TestPhase(2));
    assert_eq!(cancelled.take()?.0, 2);
    assert!(matches!(
        cancelled.apply(|phase| Ok(((), phase))),
        Err(error) if error.kind() == PortErrorKind::IntegrityFailure
    ));
    assert!(matches!(
        cancelled.into_output(),
        Err(error) if error.kind() == PortErrorKind::IntegrityFailure
    ));
    Ok(())
}

#[test]
fn competing_consumers_call_the_backend_once() -> PortResult<()> {
    let start = Barrier::new(2);
    let calls = AtomicUsize::new(0);
    let step = Transfer::new(TestPhase(9));
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                start.wait();
                let result = step.apply(|phase| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(((), phase))
                });
                if let Err(error) = result {
                    assert_eq!(error.kind(), PortErrorKind::IntegrityFailure);
                }
            });
        }
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(step.into_output()?.0, 9);
    Ok(())
}

#[test]
fn consumed_kernel_refusal_is_not_a_request_to_reconstruct() {
    let error = after_consumption(KernelError::GovernedTransactionDenied(
        "private refusal".to_string(),
    ));
    assert_eq!(error.kind(), PortErrorKind::Unavailable);
    assert!(matches!(
        std::error::Error::source(&error).and_then(|source| source.downcast_ref::<KernelError>()),
        Some(KernelError::GovernedTransactionDenied(_))
    ));
    assert!(!format!("{error:?} {error}").contains("private refusal"));
}

#[test]
fn only_a_proven_prewrite_failure_is_terminal() -> PortResult<()> {
    let step = Transfer::<_, TestPhase>::new(TestPhase(1));
    assert_eq!(
        step.reservation_failure(PortError::invalid_data()).kind(),
        PortErrorKind::InvalidData
    );
    let result: PortResult<()> = step.apply(|_| Err(PortError::integrity_failure()));
    let failure = result.err().ok_or_else(PortError::integrity_failure)?;
    let retry = step.reservation_failure(failure);
    assert_eq!(retry.kind(), PortErrorKind::Unavailable);
    let cause =
        std::error::Error::source(&retry).and_then(|source| source.downcast_ref::<PortError>());
    assert_eq!(
        cause.map(PortError::kind),
        Some(PortErrorKind::IntegrityFailure)
    );
    assert_eq!(
        pending(PortError::invalid_data()).kind(),
        PortErrorKind::Unavailable
    );
    Ok(())
}

#[test]
fn a_returned_owner_is_held_again_for_exactly_one_next_phase() -> PortResult<()> {
    let step = Transfer::<_, TestPhase>::new(TestPhase(4));
    let result: PortResult<()> = step.apply(|phase| {
        step.restore(phase)?;
        Err(PortError::unavailable())
    });
    assert!(matches!(result, Err(error) if error.kind() == PortErrorKind::Unavailable));
    assert!(step.holds_input());
    assert_eq!(
        step.restore(TestPhase(5)).err().map(|error| error.kind()),
        Some(PortErrorKind::IntegrityFailure)
    );
    step.apply(|phase| Ok(((), phase)))?;
    assert!(!step.holds_input());
    assert_eq!(
        step.restore(TestPhase(6)).err().map(|error| error.kind()),
        Some(PortErrorKind::IntegrityFailure)
    );
    assert_eq!(step.into_output()?.0, 4);
    Ok(())
}

#[test]
fn a_compensated_denial_is_never_committed_and_keeps_its_cause() {
    let error = never_committed(KernelError::GovernedTransactionDenied(
        "private refusal".to_string(),
    ));
    assert!(is_definitively_never_committed(&error));
    assert!(matches!(
        std::error::Error::source(&error).and_then(|source| source.downcast_ref::<KernelError>()),
        Some(KernelError::GovernedTransactionDenied(_))
    ));
    assert!(!format!("{error:?} {error}").contains("private refusal"));
}
