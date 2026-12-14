use super::super::{enrollment::Selection, WriterHeadSnapshot};
use super::*;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair};
use chio_kernel::receipt_store::ReceiptTrustController;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn enrollment(seed: u8) -> TestResult<TrustedKernelKeys> {
    let pin = Keypair::from_seed(&[seed; 32]).public_key();
    let granted = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, pin.clone())])?;
    Ok(TrustedKernelKeys::new([pin], &granted)?)
}

#[test]
fn reusable_writer_tracks_operator_replacement_but_a_captured_job_cannot_follow() -> TestResult {
    let keys = enrollment(28)?;
    let (host, source) = ReceiptTrustController::new(keys.clone());
    let live = Selection::Live(source.clone());
    let first = live.snapshot()?;
    let pinned = Selection::Pinned(source.clone(), Arc::clone(&first));
    assert!(Arc::ptr_eq(&pinned.snapshot()?, &first));
    host.replace(keys)?;
    let current = live.snapshot()?;
    assert_eq!(current, first);
    assert!(!Arc::ptr_eq(&current, &first));
    assert!(matches!(
        pinned.snapshot(),
        Err(ReceiptStoreError::ReceiptTrust(
            ReceiptTrustError::InvalidKernelEnrollment
        ))
    ));
    assert!(Arc::ptr_eq(&current, &source.snapshot()?));
    Ok(())
}

#[test]
fn withdrawn_enrollment_rejects_queued_work_and_new_submissions() -> TestResult {
    let (host, source) = ReceiptTrustController::new(enrollment(11)?);
    let live = Selection::Live(source.clone());
    let first = live.snapshot()?;
    let pinned = Selection::Pinned(source.clone(), Arc::clone(&first));
    host.withdraw()?;
    for handle in [live, pinned] {
        assert!(matches!(
            handle.snapshot(),
            Err(ReceiptStoreError::ReceiptTrust(
                ReceiptTrustError::TrustedKernelSetEmpty
            ))
        ));
    }
    assert!(matches!(
        batch_selection(&source, [&first].into_iter()),
        Err(ReceiptStoreError::ReceiptTrust(
            ReceiptTrustError::TrustedKernelSetEmpty
        ))
    ));
    Ok(())
}

#[test]
fn batch_may_never_mix_or_rebind_publications() -> TestResult {
    let keys = enrollment(7)?;
    let (host, source) = ReceiptTrustController::new(keys.clone());
    let first = source.snapshot()?;
    let second = source.snapshot()?;
    let independent = ReceiptTrustSource::fixed(keys.clone()).snapshot()?;
    assert!(
        matches!(batch_selection(&source,[&first,&second].into_iter())?, Some(selected) if Arc::ptr_eq(selected,&first))
    );
    assert!(batch_selection(&source, std::iter::empty())?.is_none());
    host.replace(keys)?;
    let current = source.snapshot()?;
    for values in [
        [&first, &second],
        [&current, &first],
        [&first, &current],
        [&current, &independent],
        [&independent, &current],
    ] {
        assert!(matches!(
            batch_selection(&source, values.into_iter()),
            Err(ReceiptStoreError::ReceiptTrust(
                ReceiptTrustError::InvalidKernelEnrollment
            ))
        ));
    }
    assert!(batch_selection(&source, [&current].into_iter())?.is_some());
    Ok(())
}

#[test]
fn cached_progress_never_survives_rotation_or_reinstatement() -> TestResult {
    let keys = enrollment(97)?;
    let (host, source) = ReceiptTrustController::new(keys.clone());
    let first = source.snapshot()?;
    let head = WriterHeadSnapshot {
        verified_under: Arc::downgrade(&first),
        checkpoint_seq: 11,
        checkpointed_entry_seq: 42,
    };
    let current = head.clone().under(&source.snapshot()?);
    assert_eq!(
        (current.checkpoint_seq, current.checkpointed_entry_seq),
        (11, 42)
    );
    host.replace(enrollment(98)?)?;
    assert_eq!(head.clone().under(&source.snapshot()?).checkpoint_seq, 0);
    host.replace(keys)?;
    let reloaded = head.under(&source.snapshot()?);
    assert_eq!(
        (reloaded.checkpoint_seq, reloaded.checkpointed_entry_seq),
        (0, 0)
    );
    Ok(())
}
