//! Exclusive ownership of a replay destination across co-linked native kernels.
//!
//! Nonce histories live in each kernel. Only one such history may be active per
//! destination. Hosts provision separate authorities across library images and
//! on reconstruction because a lease does not persist nonce history.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

static DESTINATIONS: Mutex<BTreeSet<Arc<str>>> = Mutex::new(BTreeSet::new());

/// Why a binding could not reserve its validated destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayStoreError {
    InUse,
    Unavailable,
}

/// Only a successful insertion owns a removal. The lease cannot be cloned.
#[must_use = "dropping the lease releases the replay destination"]
pub struct ReplayStoreLease(Arc<str>);

impl ReplayStoreLease {
    /// Claim a validated policy's destination until the kernel drops.
    /// Other policy fields never partition ownership of the same store.
    pub fn acquire(destination: &str) -> Result<Self, ReplayStoreError> {
        let id: Arc<str> = Arc::from(destination);
        let mut destinations = DESTINATIONS
            .lock()
            .map_err(|_| ReplayStoreError::Unavailable)?;
        if !destinations.insert(Arc::clone(&id)) {
            return Err(ReplayStoreError::InUse);
        }
        Ok(Self(id))
    }
}

impl Drop for ReplayStoreLease {
    fn drop(&mut self) {
        // A poisoned registry stays closed to subsequent acquisitions.
        if let Ok(mut destinations) = DESTINATIONS.lock() {
            destinations.remove(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn simultaneous_claims_have_one_owner_until_drop() {
        const COUNT: usize = 8;
        const DESTINATION: &str = "native-concurrent-lease";
        let barrier = Barrier::new(COUNT);
        let outcomes = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..COUNT)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        ReplayStoreLease::acquire(DESTINATION)
                    })
                })
                .collect();
            // Retain successful handles through all joins.
            threads
                .into_iter()
                .map(|thread| thread.join())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            outcomes
                .iter()
                .filter(|res| matches!(res, Ok(Ok(_))))
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|res| matches!(res, Ok(Err(ReplayStoreError::InUse))))
                .count(),
            COUNT - 1
        );
        assert!(matches!(
            ReplayStoreLease::acquire(DESTINATION),
            Err(ReplayStoreError::InUse)
        ));
        drop(outcomes);
        assert!(ReplayStoreLease::acquire(DESTINATION).is_ok());
    }
}
