//! A batch uses one operator publication from verification through commit.
use super::{Arc, ReceiptStoreError, ReceiptTrustSource, TrustedKernelKeys};
use chio_kernel::receipt_store::ReceiptTrustError;

pub(super) fn batch_selection<'a>(
    source: &ReceiptTrustSource,
    mut selections: impl Iterator<Item = &'a Arc<TrustedKernelKeys>>,
) -> Result<Option<&'a Arc<TrustedKernelKeys>>, ReceiptStoreError> {
    let Some(first) = selections.next() else {
        return Ok(None);
    };
    source.require_current(first)?;
    if selections.any(|selected| !Arc::ptr_eq(first, selected)) {
        return Err(ReceiptTrustError::InvalidKernelEnrollment.into());
    }
    Ok(Some(first))
}

impl super::WriterHeadSnapshot {
    /// Only authenticated progress under the operation's publication is a usable floor.
    pub(super) fn under(self, trusted: &Arc<TrustedKernelKeys>) -> Self {
        if self.verified_under.ptr_eq(&Arc::downgrade(trusted)) {
            self
        } else {
            Self::default()
        }
    }
}

#[cfg(test)]
mod tests;
