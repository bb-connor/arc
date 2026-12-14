//! Operator publication of validated Receipt keys for store operations.

use std::sync::{Arc, RwLock};

use super::{ReceiptTrustError, TrustedKernelKeys};

/// Read-only access to the host's current Receipt enrollment.
#[derive(Clone)]
pub struct ReceiptTrustSource {
    current: Arc<RwLock<Option<Arc<TrustedKernelKeys>>>>,
}

/// The host retains this handle and supplies the reader to the store.
/// Dropping it leaves the last publication intact. Call [`Self::withdraw`]
/// to revoke it.
pub struct ReceiptTrustController {
    source: ReceiptTrustSource,
}

impl ReceiptTrustController {
    /// Publish an explicit initial enrollment and separate reader.
    #[must_use]
    pub fn new(initial: TrustedKernelKeys) -> (Self, ReceiptTrustSource) {
        let source = ReceiptTrustSource::fixed(initial);
        let reader = source.clone();
        (Self { source }, reader)
    }

    /// Every replacement invalidates previous selections, even for the same keys.
    pub fn replace(&self, next: TrustedKernelKeys) -> Result<(), ReceiptTrustError> {
        self.publish(Some(Arc::new(next)))
    }

    /// Refuse new selections and freshness checks until an explicit replacement.
    pub fn withdraw(&self) -> Result<(), ReceiptTrustError> {
        self.publish(None)
    }

    fn publish(&self, next: Option<Arc<TrustedKernelKeys>>) -> Result<(), ReceiptTrustError> {
        let mut current = self
            .source
            .current
            .write()
            .map_err(|_| ReceiptTrustError::InvalidKernelEnrollment)?;
        *current = next;
        Ok(())
    }
}

impl ReceiptTrustSource {
    /// Supply one explicitly pinned enrollment for a command's lifetime.
    #[must_use]
    pub fn fixed(initial: TrustedKernelKeys) -> Self {
        Self {
            current: Arc::new(RwLock::new(Some(Arc::new(initial)))),
        }
    }

    /// Select once before reading. Use this same snapshot to filter and verify.
    pub fn snapshot(&self) -> Result<Arc<TrustedKernelKeys>, ReceiptTrustError> {
        self.inspect(Arc::clone)
    }

    /// Check the exact selection at this instant. This does not prevent a
    /// subsequent rotation or extend the selection's lifetime as current.
    pub fn require_current(
        &self,
        selected: &Arc<TrustedKernelKeys>,
    ) -> Result<(), ReceiptTrustError> {
        if self.inspect(|current| Arc::ptr_eq(current, selected))? {
            Ok(())
        } else {
            Err(ReceiptTrustError::InvalidKernelEnrollment)
        }
    }

    fn inspect<T>(
        &self,
        read: impl FnOnce(&Arc<TrustedKernelKeys>) -> T,
    ) -> Result<T, ReceiptTrustError> {
        let current = self
            .current
            .read()
            .map_err(|_| ReceiptTrustError::InvalidKernelEnrollment)?;
        current
            .as_ref()
            .map(read)
            .ok_or(ReceiptTrustError::TrustedKernelSetEmpty)
    }
}

#[cfg(test)]
mod tests;
