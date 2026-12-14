use std::cell::RefCell;
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError};

use super::KernelError;

#[cfg(test)]
mod tests;

thread_local! {
    static HELD: RefCell<Vec<HeldRank>> = const { RefCell::new(Vec::new()) };
}

/// Within a kernel acquire the revocation fence, receipt barrier, then
/// projection lock. A synchronous callback may only try one other kernel's
/// shared admission fence. It cannot wait there or acquire a further rank.
/// Receipt and projection poison refuse because publication effects may be incomplete.
#[derive(Default)]
pub(super) struct PublicationSync {
    pub(super) fence: RwLock<()>,
    pub(super) receipts: RwLock<()>,
    projection: Mutex<()>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LockRequest {
    Admission,
    Fence,
    Receipts,
    Projection,
}

impl LockRequest {
    fn rank(self) -> u8 {
        match self {
            Self::Admission | Self::Fence => 1,
            Self::Receipts => 2,
            Self::Projection => 3,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct HeldRank {
    domain: usize,
    rank: u8,
    foreign_read: bool,
}

struct RankToken(HeldRank);

impl Drop for RankToken {
    fn drop(&mut self) {
        HELD.with(|held| {
            held.borrow_mut().retain(|entry| *entry != self.0);
        });
    }
}

pub(super) enum LockGuard<'a> {
    Read { _guard: RwLockReadGuard<'a, ()> },
    Write { _guard: RwLockWriteGuard<'a, ()> },
    Projection { _guard: MutexGuard<'a, ()> },
}

pub(super) struct RankedGuard<'a> {
    _guard: LockGuard<'a>,
    _rank: RankToken,
}

pub(super) struct PublicationGuard<'a> {
    _receipts: RankedGuard<'a>,
    _fence: RankedGuard<'a>,
}

impl PublicationSync {
    fn enter(&self, request: LockRequest) -> Result<RankToken, KernelError> {
        let domain = std::ptr::from_ref(self).addr();
        let rank = request.rank();
        HELD.with(|held| {
            let mut held = held.try_borrow_mut().map_err(|_| {
                KernelError::Internal("receipt publication lock tracking reentered".into())
            })?;
            if held
                .iter()
                .any(|entry| entry.domain == domain && entry.rank >= rank)
            {
                return Err(KernelError::Internal(
                    "receipt publication lock order violation".into(),
                ));
            }
            let foreign_read = held.iter().any(|entry| entry.domain != domain);
            // The borrowed read is a leaf even if the caller drops its outer
            // guard first. Do not allow a third kernel, a return to a higher
            // rank on the first kernel, or publication under the borrowed read.
            if held.iter().any(|entry| entry.foreign_read)
                || (foreign_read && request != LockRequest::Admission)
            {
                return Err(KernelError::Internal(
                    "nested cross-kernel receipt publication refused".into(),
                ));
            }
            let entry = HeldRank {
                domain,
                rank,
                foreign_read,
            };
            held.push(entry);
            Ok(RankToken(entry))
        })
    }

    pub(super) fn fence(
        &self,
        exclusive: bool,
        recover_poison: bool,
    ) -> Result<RankedGuard<'_>, KernelError> {
        // This call shape is the admission read. Recovery requests no poison
        // repair and publication takes a local-only fence directly below.
        let request = if !exclusive && recover_poison {
            LockRequest::Admission
        } else {
            LockRequest::Fence
        };
        let rank = self.enter(request)?;
        if rank.0.foreign_read {
            // Never queue behind the target kernel's writer. Poison recovery
            // belongs to the target outside this callback.
            let guard = self.fence.try_read().map_err(|error| match error {
                TryLockError::WouldBlock => {
                    KernelError::Internal("foreign receipt admission fence unavailable".into())
                }
                TryLockError::Poisoned(_) => {
                    KernelError::Internal("receipt revocation fence poisoned".into())
                }
            })?;
            return Ok(RankedGuard {
                _guard: LockGuard::Read { _guard: guard },
                _rank: rank,
            });
        }
        self.local_fence(rank, exclusive, recover_poison)
    }

    fn local_fence(
        &self,
        rank: RankToken,
        exclusive: bool,
        recover_poison: bool,
    ) -> Result<RankedGuard<'_>, KernelError> {
        let guard = if exclusive {
            let guard = match self.fence.write() {
                Ok(guard) => guard,
                Err(poisoned) if recover_poison => {
                    tracing::warn!(
                        "receipt revocation fence poisoned; recovering publication ordering"
                    );
                    self.fence.clear_poison();
                    poisoned.into_inner()
                }
                Err(_) => {
                    return Err(KernelError::Internal(
                        "receipt revocation fence poisoned".into(),
                    ))
                }
            };
            LockGuard::Write { _guard: guard }
        } else {
            let guard = match self.fence.read() {
                Ok(guard) => guard,
                Err(poisoned) if recover_poison => {
                    tracing::warn!(
                        "receipt revocation fence poisoned; recovering publication ordering"
                    );
                    self.fence.clear_poison();
                    poisoned.into_inner()
                }
                Err(_) => {
                    return Err(KernelError::Internal(
                        "receipt revocation fence poisoned".into(),
                    ))
                }
            };
            LockGuard::Read { _guard: guard }
        };
        Ok(RankedGuard {
            _guard: guard,
            _rank: rank,
        })
    }

    pub(super) fn receipts(&self, exclusive: bool) -> Result<RankedGuard<'_>, KernelError> {
        let rank = self.enter(LockRequest::Receipts)?;
        let error = || KernelError::Internal("receipt store barrier poisoned".into());
        let guard = if exclusive {
            LockGuard::Write {
                _guard: self.receipts.write().map_err(|_| error())?,
            }
        } else {
            LockGuard::Read {
                _guard: self.receipts.read().map_err(|_| error())?,
            }
        };
        Ok(RankedGuard {
            _guard: guard,
            _rank: rank,
        })
    }

    pub(super) fn projection(&self) -> Result<RankedGuard<'_>, KernelError> {
        let rank = self.enter(LockRequest::Projection)?;
        let guard = self
            .projection
            .lock()
            .map_err(|_| KernelError::Internal("receipt projection lock poisoned".into()))?;
        Ok(RankedGuard {
            _guard: LockGuard::Projection { _guard: guard },
            _rank: rank,
        })
    }

    pub(super) fn publication(
        &self,
        durable: bool,
        replay: bool,
    ) -> Result<PublicationGuard<'_>, KernelError> {
        let rank = self.enter(LockRequest::Fence)?;
        let fence = self.local_fence(rank, !durable, true)?;
        let receipts = self.receipts(replay)?;
        Ok(PublicationGuard {
            _receipts: receipts,
            _fence: fence,
        })
    }
}
