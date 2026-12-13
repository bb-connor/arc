//! Fresh use and irreversible retirement compete on one word per snapshot.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const RETIRED: usize = usize::MAX;

#[derive(Default)]
pub(crate) struct OriginalUseFence {
    readers: AtomicUsize,
}

/// Each permit owns one reader count. Sharing it preserves that count until
/// the final owner drops it. A snapshot Arc alone never blocks publication.
#[must_use]
pub(crate) struct OriginalUsePermit {
    fence: Arc<OriginalUseFence>,
}

impl OriginalUseFence {
    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<OriginalUsePermit> {
        // Reserve the sentinel. Neither a full count nor a retired selection
        // can wrap into an apparently idle snapshot.
        self.readers
            .fetch_update(Ordering::Acquire, Ordering::Relaxed, |count| {
                count.checked_add(1).filter(|next| *next != RETIRED)
            })
            .ok()?;
        Some(OriginalUsePermit {
            fence: Arc::clone(self),
        })
    }

    pub(super) fn try_retire(&self) -> bool {
        // Acquire the final release before publishing the replacement.
        self.readers
            .compare_exchange(0, RETIRED, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    }
}

impl Drop for OriginalUsePermit {
    fn drop(&mut self) {
        // Only a successful increment creates a permit. Retirement is
        // impossible until every permit has released its own count.
        self.fence.readers.fetch_sub(1, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::{OriginalUseFence, OriginalUsePermit, RETIRED};
    use crate::kernel::authorities::publication::{
        acquire_original_use, publish_next, publish_roots, select_request,
        AuthorityPublicationError,
    };
    use crate::kernel::authorities::{KernelAuthorities, KernelAuthoritySnapshot, LocalRootSeed};
    use arc_swap::ArcSwap;
    use chio_core_types::crypto::AuthorityRole;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn fresh_uses_hold_both_slots_and_roots_until_last_drop() -> TestResult {
        let slots = Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
            [61; 32],
        ))?);
        let next = Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
            [62; 32],
        ))?);
        let issuer = slots
            .key_id(AuthorityRole::Capability)
            .ok_or("missing issuer")?;
        let roots = BTreeMap::from([(issuer, chio_core_types::sha256_hex(b"original"))]);
        let live = ArcSwap::from_pointee(KernelAuthoritySnapshot::new(
            slots,
            &BTreeMap::new(),
            &Default::default(),
        )?);
        let held = select_request(&live);
        let rotate = |original: &Arc<KernelAuthoritySnapshot>| {
            publish_next(
                &live,
                original,
                Arc::clone(&next),
                &BTreeMap::new(),
                &Default::default(),
                &BTreeMap::new(),
            )
        };
        let first = acquire_original_use(&held).ok_or("missing first permit")?;
        let second = acquire_original_use(&held).ok_or("missing second permit")?;
        assert!(matches!(
            rotate(&held),
            Err(AuthorityPublicationError::Stale)
        ));
        drop(first);
        assert!(matches!(
            publish_roots(&live, &held, &roots),
            Err(AuthorityPublicationError::Stale)
        ));
        assert!(Arc::ptr_eq(&select_request(&live), &held));
        drop(second);
        let rooted = publish_roots(&live, &held, &roots)?;
        assert!(acquire_original_use(&held).is_none());
        assert_eq!(rooted.capability_trust_roots(), &roots);
        let permit = acquire_original_use(&rooted).ok_or("root update reused old fence")?;
        assert!(matches!(
            rotate(&rooted),
            Err(AuthorityPublicationError::Stale)
        ));
        drop(permit);
        let rotated = rotate(&rooted)?;
        assert_ne!(rotated.dispatch_id(), held.dispatch_id());
        assert!(acquire_original_use(&rooted).is_none());
        assert!(acquire_original_use(&rotated).is_some());
        Ok(())
    }

    #[test]
    fn invalid_or_foreign_publication_retires_neither_selection() -> TestResult {
        let slots = Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
            [63; 32],
        ))?);
        let snapshot = || {
            KernelAuthoritySnapshot::new(Arc::clone(&slots), &BTreeMap::new(), &Default::default())
        };
        let live = ArcSwap::from_pointee(snapshot()?);
        let held = select_request(&live);
        let foreign = Arc::new(snapshot()?);
        let invalid = BTreeMap::from([(
            held.dispatch_id(),
            chio_core_types::sha256_hex(b"wrong role"),
        )]);
        assert!(matches!(
            publish_roots(&live, &held, &invalid),
            Err(AuthorityPublicationError::Build(_))
        ));
        assert!(matches!(
            publish_roots(&live, &foreign, &BTreeMap::new()),
            Err(AuthorityPublicationError::Stale)
        ));
        assert!(Arc::ptr_eq(&select_request(&live), &held));
        assert!(acquire_original_use(&held).is_some());
        assert!(acquire_original_use(&foreign).is_some());
        Ok(())
    }

    #[test]
    fn racing_reader_and_retirement_have_exactly_one_winner() -> TestResult {
        fn assert_owned<T: Send + Sync + 'static>() {}
        assert_owned::<OriginalUsePermit>();
        let fence = Arc::new(OriginalUseFence::default());
        let start = Barrier::new(2);
        let (reader, retired) = std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                start.wait();
                fence.try_acquire()
            });
            start.wait();
            // The reader returns its permit so it stays live through this CAS.
            let retired = fence.try_retire();
            (worker.join(), retired)
        });
        let permit = reader.map_err(|_| std::io::Error::other("reader panicked"))?;
        assert_ne!(permit.is_some(), retired);
        drop(permit);
        assert_eq!(fence.try_retire(), !retired);
        assert!(fence.try_acquire().is_none());
        Ok(())
    }

    #[test]
    fn reader_count_cannot_overflow_or_enter_the_retired_state() {
        let fence = Arc::new(OriginalUseFence {
            readers: AtomicUsize::new(RETIRED - 1),
        });
        assert!(fence.try_acquire().is_none());
        assert_eq!(fence.readers.load(Ordering::Relaxed), RETIRED - 1);
        assert!(!fence.try_retire());
    }
}
