//! Operator publication of validated Receipt keys for store operations.

use std::sync::{Arc, RwLock, RwLockReadGuard};

use super::{ReceiptTrustError, TrustedKernelKeys};

type Publication = Option<Arc<TrustedKernelKeys>>;

/// Read-only access to the host's current Receipt enrollment.
#[derive(Clone)]
pub struct ReceiptTrustSource {
    current: Arc<RwLock<Publication>>,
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

    fn publish(&self, next: Publication) -> Result<(), ReceiptTrustError> {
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
        self.read()?
            .as_ref()
            .cloned()
            .ok_or(ReceiptTrustError::TrustedKernelSetEmpty)
    }

    /// Check the exact selection at this instant. This does not prevent a
    /// subsequent rotation or extend the selection's lifetime as current.
    pub fn require_current(
        &self,
        selected: &Arc<TrustedKernelKeys>,
    ) -> Result<(), ReceiptTrustError> {
        self.hold_current(selected).map(drop)
    }

    /// Hold the exact selected publication through a synchronous commit.
    ///
    /// Acquire only after all validation, immediately before committing. Bind
    /// the guard to a local and drop it as soon as the commit finishes. While
    /// held, do not await, invoke callbacks or reenter this source through any
    /// reader or controller. Reentry can deadlock a waiting publisher.
    ///
    /// # Errors
    /// Withdrawal leaves the trusted set empty. A poisoned lock or a different
    /// publication, even one with identical keys, invalidates the selection.
    pub fn hold_current(
        &self,
        selected: &Arc<TrustedKernelKeys>,
    ) -> Result<impl Drop + '_, ReceiptTrustError> {
        let publication = self.read()?;
        let current = publication
            .as_ref()
            .ok_or(ReceiptTrustError::TrustedKernelSetEmpty)?;
        if !Arc::ptr_eq(current, selected) {
            return Err(ReceiptTrustError::InvalidKernelEnrollment);
        }
        Ok(publication)
    }

    fn read(&self) -> Result<RwLockReadGuard<'_, Publication>, ReceiptTrustError> {
        self.current
            .read()
            .map_err(|_| ReceiptTrustError::InvalidKernelEnrollment)
    }
}

#[cfg(test)]
mod tests;
