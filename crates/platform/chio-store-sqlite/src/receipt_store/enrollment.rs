//! Enrollment for SQLite reads and queued writes.
//!
//! An ordinary reusable handle selects on each submission. A handle whose
//! closure captures verified data must submit that exact selection. The
//! writer checks the same publication after dequeuing, including after a
//! replacement with identical key material.
use super::{
    Arc, ReceiptStoreError, ReceiptTrustSource, SqliteReceiptStore, TrustedKernelKeys, WriterHandle,
};

#[derive(Clone)]
pub(super) enum Selection {
    Live(ReceiptTrustSource),
    Pinned(ReceiptTrustSource, Arc<TrustedKernelKeys>),
}

impl Selection {
    pub(super) fn snapshot(&self) -> Result<Arc<TrustedKernelKeys>, ReceiptStoreError> {
        match self {
            Self::Live(source) => Ok(source.snapshot()?),
            Self::Pinned(source, selected) => {
                source.require_current(selected)?;
                Ok(Arc::clone(selected))
            }
        }
    }
}

impl SqliteReceiptStore {
    pub(crate) fn trusted_kernel_keys(&self) -> Result<Arc<TrustedKernelKeys>, ReceiptStoreError> {
        Ok(self.receipt_trust.snapshot()?)
    }

    /// Require this store to use the caller's exact enrollment snapshot.
    /// A different reader with equal keys, a replacement, or withdrawal
    /// invalidates the selection. Check before the read and again before using
    /// its result. A successful check does not prevent a subsequent rotation.
    pub fn require_current_receipt_trust(
        &self,
        selected: &Arc<TrustedKernelKeys>,
    ) -> Result<(), ReceiptStoreError> {
        Ok(self.receipt_trust.require_current(selected)?)
    }

    pub(crate) fn writer_handle_with_trust(
        &self,
        selected: &Arc<TrustedKernelKeys>,
    ) -> WriterHandle {
        self.writer_with(Selection::Pinned(
            self.receipt_trust.clone(),
            Arc::clone(selected),
        ))
    }
}
