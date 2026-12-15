use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Barrier;

// An opaque, non-Clone value. Equal projections cannot reconstruct this owner.
struct Owner(Arc<()>);

#[test]
fn equal_replacements_cannot_take_the_original_owner() -> PortResult<()> {
    let kernel = Arc::new("kernel");
    let request = Arc::new("request");
    let marker = Arc::new(());
    let claim = OneUse::new(&kernel, &request, Owner(Arc::clone(&marker)));
    assert!(matches!(
        claim.take(&Arc::new(*kernel), &request),
        Err(error) if error.kind() == PortErrorKind::IntegrityFailure
    ));
    assert!(matches!(
        claim.take(&kernel, &Arc::new(*request)),
        Err(error) if error.kind() == PortErrorKind::IntegrityFailure
    ));
    claim.require_pending()?;
    let original = claim.take(&Arc::clone(&kernel), &Arc::clone(&request))?;
    assert!(matches!(
        claim.require_pending(),
        Err(error) if error.kind() == PortErrorKind::Unavailable
    ));
    assert!(Arc::ptr_eq(&original.0, &marker));
    assert!(claim.owner.try_lock().is_ok());
    assert!(matches!(
        claim.take(&kernel, &request),
        Err(error) if error.kind() == PortErrorKind::Unavailable
    ));
    Ok(())
}

#[test]
fn cancellation_and_execution_can_take_the_automatic_owner_only_once() {
    let kernel = Arc::new(());
    let request = Arc::new(());
    let claim = OneUse::new(&kernel, &request, Owner(Arc::new(())));
    let calls = AtomicUsize::new(0);
    let start = Barrier::new(2);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                start.wait();
                match claim.take(&kernel, &request) {
                    Ok(_owner) => {
                        calls.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(error) => assert_eq!(error.kind(), PortErrorKind::Unavailable),
                }
            });
        }
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(matches!(
        claim.take(&kernel, &request),
        Err(error) if error.kind() == PortErrorKind::Unavailable
    ));
}

#[test]
fn only_definitive_pre_claim_refusals_are_terminal() {
    let denial = || KernelError::GovernedTransactionDenied("private denial".into());
    assert_eq!(
        preparation_error(denial()).kind(),
        PortErrorKind::InvalidData
    );
    let uncertain = preparation_error(KernelError::Internal("private claim outcome".into()));
    assert_eq!(uncertain.kind(), PortErrorKind::Unavailable);
    assert!(matches!(
        std::error::Error::source(&uncertain)
            .and_then(|source| source.downcast_ref::<KernelError>()),
        Some(KernelError::Internal(_))
    ));
    let consumed = after_claim(denial());
    assert_eq!(consumed.kind(), PortErrorKind::Unavailable);
    assert!(matches!(
        std::error::Error::source(&consumed)
            .and_then(|source| source.downcast_ref::<KernelError>()),
        Some(KernelError::GovernedTransactionDenied(_))
    ));
    assert!(!format!("{uncertain} {consumed:?}").contains("private"));
    assert_eq!(
        pending(PortError::invalid_data()).kind(),
        PortErrorKind::Unavailable
    );
    assert_eq!(
        pending(PortError::integrity_failure()).kind(),
        PortErrorKind::Unavailable
    );
}

#[test]
fn failed_consumption_does_not_restore_execution_authority() -> PortResult<()> {
    let kernel = Arc::new(());
    let request = Arc::new(());
    let owner = Arc::new(());
    let claim = OneUse::new(&kernel, &request, Owner(Arc::clone(&owner)));
    let refusal = claim
        .take(&kernel, &request)
        .and_then(|taken| -> PortResult<()> {
            assert!(Arc::ptr_eq(&taken.0, &owner));
            assert!(matches!(
                claim.take(&kernel, &request),
                Err(error) if error.kind() == PortErrorKind::Unavailable
            ));
            Err(after_claim(KernelError::Internal("outcome unknown".into())))
        });
    assert!(matches!(refusal, Err(error) if error.kind() == PortErrorKind::Unavailable));
    assert!(matches!(
        claim.take(&kernel, &request),
        Err(error) if error.kind() == PortErrorKind::Unavailable
    ));
    Ok(())
}
