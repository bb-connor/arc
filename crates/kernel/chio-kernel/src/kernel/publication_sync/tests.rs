use super::PublicationSync;
use crate::kernel::KernelError;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

type TestResult = Result<(), String>;
const WAIT: Duration = Duration::from_secs(2);

// A rank regression must fail a test rather than block the suite on an
// attempt to reacquire its own lock. The worker sends after dropping guards.
fn bounded(check: impl FnOnce() -> Result<(), KernelError> + Send + 'static) -> TestResult {
    let (complete, result) = mpsc::channel();
    let worker = thread::spawn(move || {
        let outcome = check().map_err(|error| format!("{error:?}"));
        let _ = complete.send(outcome);
    });
    let outcome = result
        .recv_timeout(WAIT)
        .map_err(|error| format!("publication check did not complete: {error}"))?;
    worker.join().map_err(|_| "publication check panicked")?;
    outcome
}

fn order_violation<T>(result: Result<T, KernelError>) {
    assert!(matches!(result, Err(KernelError::Internal(message))
        if message == "receipt publication lock order violation"));
}

fn foreign_refusal<T>(result: Result<T, KernelError>) {
    assert!(matches!(result, Err(KernelError::Internal(message))
        if message == "nested cross-kernel receipt publication refused"));
}

#[test]
fn callback_can_check_an_independent_kernel_without_reentering_its_owner() -> TestResult {
    bounded(|| {
        let owner = PublicationSync::default();
        let independent = PublicationSync::default();
        let barrier = owner.receipts(false)?;
        order_violation(owner.fence(false, true));
        let admission = independent.fence(false, true)?;
        assert!(independent.fence.try_write().is_err());
        drop(admission);
        assert!(independent.fence.try_write().is_ok());
        drop(barrier);

        let publication = owner.publication(true, false)?;
        order_violation(owner.fence(false, true));
        drop(independent.fence(false, true)?);
        drop(owner.projection()?);
        drop(publication);
        drop(owner.fence(false, true)?);
        Ok(())
    })
}

#[test]
fn even_uncontended_foreign_writes_and_recovery_are_refused() -> TestResult {
    bounded(|| {
        let owner = PublicationSync::default();
        let foreign = PublicationSync::default();
        let held = owner.publication(true, true)?;
        for durable in [true, false] {
            for replay in [true, false] {
                foreign_refusal(foreign.publication(durable, replay));
            }
        }
        foreign_refusal(foreign.fence(true, true));
        foreign_refusal(foreign.fence(true, false));
        foreign_refusal(foreign.fence(false, false));
        foreign_refusal(foreign.receipts(true));
        foreign_refusal(foreign.receipts(false));
        foreign_refusal(foreign.projection());
        assert!(foreign.fence.try_write().is_ok());
        assert!(foreign.receipts.try_write().is_ok());
        drop(foreign.fence(false, true)?);
        drop(held);
        drop(foreign.publication(false, true)?);
        Ok(())
    })
}

#[test]
fn borrowed_read_allows_no_third_domain_return_or_promotion() -> TestResult {
    bounded(|| {
        let first = PublicationSync::default();
        let second = PublicationSync::default();
        let third = PublicationSync::default();
        let owner = first.receipts(false)?;
        let borrowed = second.fence(false, true)?;
        foreign_refusal(third.fence(false, true));
        foreign_refusal(first.projection());
        order_violation(first.fence(false, true));
        foreign_refusal(second.receipts(false));
        foreign_refusal(second.projection());
        order_violation(second.fence(true, true));

        // Releasing the owner out of order cannot turn the independent
        // admission into a local publication or open a second callback.
        drop(owner);
        foreign_refusal(second.receipts(true));
        foreign_refusal(first.fence(false, true));
        foreign_refusal(third.fence(false, true));
        drop(borrowed);
        drop(second.publication(true, true)?);
        drop(third.fence(true, true)?);
        Ok(())
    })
}

#[test]
fn opposing_callbacks_both_refuse_before_either_publication_releases() -> TestResult {
    let first = Arc::new(PublicationSync::default());
    let second = Arc::new(PublicationSync::default());
    let first_publication = first
        .publication(false, true)
        .map_err(|e| format!("{e:?}"))?;
    let (ready, observed) = mpsc::channel();
    let (release, hold) = mpsc::channel();
    let (complete, done) = mpsc::channel();
    let worker = {
        let first = Arc::clone(&first);
        let second = Arc::clone(&second);
        thread::spawn(move || -> TestResult {
            let second_publication = second
                .publication(false, true)
                .map_err(|e| format!("{e:?}"))?;
            let refused = matches!(first.fence(false, true), Err(KernelError::Internal(message))
                if message == "foreign receipt admission fence unavailable");
            // Failing the foreign try-read must release only that rank.
            drop(second.projection().map_err(|e| format!("{e:?}"))?);
            ready.send(refused).map_err(|_| "missing first owner")?;
            // Bound this wait independently. A broken reverse request can
            // always resume after the worker releases its own publication.
            let released = hold.recv_timeout(WAIT).is_ok();
            drop(second_publication);
            let _ = complete.send(released);
            Ok(())
        })
    };
    let forward = observed.recv_timeout(WAIT);
    let reverse = forward.is_ok()
        && matches!(second.fence(false, true),
        Err(KernelError::Internal(message)) if message == "foreign receipt admission fence unavailable");
    // Release even on timeout, so an implementation using a blocking read
    // fails deterministically without leaving either owner waiting.
    drop(first_publication);
    let _ = release.send(());
    let normal_release = done
        .recv_timeout(WAIT)
        .map_err(|e| format!("owner stuck: {e}"))?;
    worker.join().map_err(|_| "second owner panicked")??;
    assert_eq!(forward, Ok(true));
    assert!(reverse && normal_release);
    drop(
        first
            .publication(false, true)
            .map_err(|e| format!("{e:?}"))?,
    );
    drop(
        second
            .publication(false, true)
            .map_err(|e| format!("{e:?}"))?,
    );
    Ok(())
}

#[test]
fn independent_threads_can_still_publish_concurrently() -> TestResult {
    let shared = Arc::new(PublicationSync::default());
    let owner = shared
        .publication(true, false)
        .map_err(|e| format!("{e:?}"))?;
    let same = Arc::clone(&shared);
    bounded(move || {
        let _writer = same.publication(true, false)?;
        let _projection = same.projection()?;
        Ok(())
    })?;
    bounded(|| {
        let independent = PublicationSync::default();
        let _writer = independent.publication(false, true)?;
        let _projection = independent.projection()?;
        Ok(())
    })?;
    drop(owner);
    Ok(())
}

#[test]
fn compatible_foreign_admission_does_not_wait_for_an_unrelated_receipt_barrier() -> TestResult {
    let target = Arc::new(PublicationSync::default());
    // A durable replay has an exclusive receipt barrier and a shared fence.
    let replay = target
        .publication(true, true)
        .map_err(|e| format!("{e:?}"))?;
    let independent = Arc::clone(&target);
    bounded(move || {
        let caller = PublicationSync::default();
        let _callback = caller.publication(false, true)?;
        let _admission = independent.fence(false, true)?;
        Ok(())
    })?;
    drop(replay);
    Ok(())
}

#[test]
fn local_rank_order_and_lock_modes_are_unchanged() -> TestResult {
    bounded(|| {
        let local = PublicationSync::default();
        for durable in [true, false] {
            for replay in [true, false] {
                let writer = local.publication(durable, replay)?;
                assert_eq!(local.fence.try_read().is_ok(), durable);
                assert_eq!(local.receipts.try_read().is_ok(), !replay);
                order_violation(local.publication(durable, replay));
                order_violation(local.receipts(false));
                let projection = local.projection()?;
                order_violation(local.projection());
                order_violation(local.receipts(true));
                drop(projection);
                drop(writer);
                assert!(local.fence.try_write().is_ok());
                assert!(local.receipts.try_write().is_ok());
            }
        }
        Ok(())
    })
}

fn poison<T>(acquire: impl FnOnce() -> Result<T, KernelError>) {
    let failure = catch_unwind(AssertUnwindSafe(|| -> Result<(), KernelError> {
        let _guard = acquire()?;
        panic!("exercise lock poison");
    }));
    assert!(failure.is_err());
}

#[test]
fn foreign_poison_cannot_be_recovered_by_the_callback() -> TestResult {
    bounded(|| {
        let owner = PublicationSync::default();
        let other = PublicationSync::default();
        poison(|| other.fence(true, true));
        let held = owner.publication(true, false)?;
        foreign_refusal(other.publication(true, false));
        foreign_refusal(other.publication(false, true));
        assert!(
            matches!(other.fence(false, true), Err(KernelError::Internal(message))
            if message == "receipt revocation fence poisoned")
        );
        assert!(other.fence.is_poisoned());
        drop(owner.projection()?);
        drop(held);
        assert!(other.fence(false, false).is_err());
        assert!(other.fence(true, false).is_err());
        assert!(other.fence.is_poisoned());
        drop(other.fence(false, true)?);
        assert!(!other.fence.is_poisoned());
        poison(|| other.fence(true, true));
        drop(other.publication(false, false)?);
        assert!(!other.fence.is_poisoned());
        poison(|| other.fence(true, true));
        drop(other.fence(true, true)?);
        assert!(!other.fence.is_poisoned());
        Ok(())
    })
}

#[test]
fn receipt_and_projection_poison_remain_closed_without_leaking_ranks() -> TestResult {
    bounded(|| {
        let local = PublicationSync::default();
        poison(|| local.receipts(true));
        for exclusive in [false, true] {
            assert!(
                matches!(local.receipts(exclusive), Err(KernelError::Internal(message))
                if message == "receipt store barrier poisoned")
            );
        }
        assert!(local.publication(true, false).is_err());
        assert!(local.receipts.is_poisoned());
        drop(local.fence(true, true)?);
        poison(|| local.projection());
        assert!(
            matches!(local.projection(), Err(KernelError::Internal(message))
            if message == "receipt projection lock poisoned")
        );
        assert!(local.projection.is_poisoned());
        let independent = PublicationSync::default();
        drop(independent.publication(true, true)?);
        Ok(())
    })
}

#[test]
fn callback_unwind_releases_only_the_foreign_read() -> TestResult {
    bounded(|| {
        let owner = PublicationSync::default();
        let other = PublicationSync::default();
        let held = owner.publication(true, false)?;
        poison(|| other.fence(false, true));
        assert!(!other.fence.is_poisoned());
        order_violation(owner.fence(false, true));
        drop(other.fence(false, true)?);
        drop(owner.projection()?);
        drop(held);
        drop(other.publication(false, true)?);
        Ok(())
    })
}
