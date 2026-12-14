use std::sync::{Arc, TryLockError};

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair};

use crate::receipt_store::{
    ReceiptStoreError, ReceiptTrustController, ReceiptTrustError, ReceiptTrustSource,
    TrustedKernelKeys,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn enrollment(seed: u8) -> TestResult<TrustedKernelKeys> {
    let pin = Keypair::from_seed(&[seed; 32]).public_key();
    let policy = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, pin.clone())])?;
    Ok(TrustedKernelKeys::new([pin], &policy)?)
}

#[test]
fn reader_clones_share_a_publication_but_an_independent_selection_cannot_substitute() -> TestResult
{
    fn shareable<T: Send + Sync>() {}
    shareable::<ReceiptTrustSource>();
    shareable::<ReceiptTrustController>();

    let keys = enrollment(43)?;
    let source = ReceiptTrustSource::fixed(keys.clone());
    let reader = source.clone();
    let selected = source.snapshot()?;
    assert!(Arc::ptr_eq(&selected, &reader.snapshot()?));
    reader.require_current(&selected)?;

    let other = ReceiptTrustSource::fixed(keys.clone());
    for foreign in [other.snapshot()?, Arc::new(keys)] {
        assert_eq!(selected, foreign);
        assert_eq!(
            reader.require_current(&foreign),
            Err(ReceiptTrustError::InvalidKernelEnrollment)
        );
        assert_eq!(
            reader.hold_current(&foreign).map(drop),
            Err(ReceiptTrustError::InvalidKernelEnrollment)
        );
    }
    Ok(())
}

#[test]
fn commit_hold_excludes_the_publisher_until_drop() -> TestResult {
    let (controller, source) = ReceiptTrustController::new(enrollment(44)?);
    let reader = source.clone();
    let selected = source.snapshot()?;
    reader.require_current(&selected)?;
    assert!(controller.source.current.try_write().is_ok());

    let hold = reader.hold_current(&selected)?;
    assert!(matches!(
        controller.source.current.try_write(),
        Err(TryLockError::WouldBlock)
    ));
    drop(hold);
    assert!(controller.source.current.try_write().is_ok());
    Ok(())
}

#[test]
fn replacement_rejects_prior_selections_even_for_equal_or_reinstated_keys() -> TestResult {
    let initial = enrollment(44)?;
    let rotated = enrollment(45)?;
    let (controller, source) = ReceiptTrustController::new(initial.clone());
    let reader = source.clone();
    let first = source.snapshot()?;
    controller.replace(initial.clone())?;
    let second = reader.snapshot()?;
    assert_eq!(first, second);
    assert!(!Arc::ptr_eq(&first, &second));
    assert_eq!(
        reader.require_current(&first),
        Err(ReceiptTrustError::InvalidKernelEnrollment)
    );
    assert_eq!(
        reader.hold_current(&first).map(drop),
        Err(ReceiptTrustError::InvalidKernelEnrollment)
    );
    assert!(controller.source.current.try_write().is_ok());
    source.require_current(&second)?;

    controller.replace(rotated.clone())?;
    let third = source.snapshot()?;
    assert_eq!(*third, rotated);
    assert_eq!(*second, initial);
    controller.replace(initial)?;
    let current = reader.snapshot()?;
    source.require_current(&current)?;
    for stale in [first, second, third] {
        assert_eq!(
            source.require_current(&stale),
            Err(ReceiptTrustError::InvalidKernelEnrollment)
        );
    }
    Ok(())
}

#[test]
fn dropping_the_controller_leaves_the_last_publication_in_effect() -> TestResult {
    let (controller, source) = ReceiptTrustController::new(enrollment(48)?);
    controller.replace(enrollment(49)?)?;
    let selected = source.snapshot()?;
    drop(controller);
    source.require_current(&selected)?;
    assert!(Arc::ptr_eq(&source.snapshot()?, &selected));
    Ok(())
}

#[test]
fn withdrawal_refuses_new_and_in_flight_reads_until_explicit_replacement() -> TestResult {
    let initial = enrollment(46)?;
    let (controller, source) = ReceiptTrustController::new(initial.clone());
    let reader = source.clone();
    let selected = reader.snapshot()?;
    controller.withdraw()?;
    controller.withdraw()?;
    assert_eq!(
        source.snapshot(),
        Err(ReceiptTrustError::TrustedKernelSetEmpty)
    );
    assert_eq!(
        reader.require_current(&selected),
        Err(ReceiptTrustError::TrustedKernelSetEmpty)
    );
    assert_eq!(
        reader.hold_current(&selected).map(drop),
        Err(ReceiptTrustError::TrustedKernelSetEmpty)
    );
    assert!(controller.source.current.try_write().is_ok());
    controller.replace(initial)?;
    assert_eq!(
        reader.require_current(&selected),
        Err(ReceiptTrustError::InvalidKernelEnrollment)
    );
    reader.require_current(&source.snapshot()?)?;
    Ok(())
}

#[cfg(panic = "unwind")]
#[test]
fn poisoned_publication_refuses_reads_and_writes() -> TestResult {
    let keys = enrollment(47)?;
    let (controller, source) = ReceiptTrustController::new(keys.clone());
    let selected = source.snapshot()?;
    let interrupted = std::panic::catch_unwind(|| {
        let _guard = source.current.write();
        std::panic::resume_unwind(Box::new(()));
    });
    assert!(interrupted.is_err());
    assert!(source.current.is_poisoned());
    assert_eq!(
        source.snapshot(),
        Err(ReceiptTrustError::InvalidKernelEnrollment)
    );
    for result in [
        source.require_current(&selected),
        source.hold_current(&selected).map(drop),
        controller.replace(keys),
        controller.withdraw(),
    ] {
        assert_eq!(result, Err(ReceiptTrustError::InvalidKernelEnrollment));
    }
    Ok(())
}

#[test]
fn store_preserves_the_typed_trust_refusal_and_its_message() {
    let refusal = ReceiptTrustError::TrustedKernelSetEmpty;
    let store_error: ReceiptStoreError = refusal.clone().into();
    assert_eq!(store_error.to_string(), refusal.to_string());
    assert!(matches!(store_error, ReceiptStoreError::ReceiptTrust(error) if error == refusal));
}
