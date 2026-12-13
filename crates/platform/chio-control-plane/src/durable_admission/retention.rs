//! Connect both kernel providers to one independent host selection. Only the
//! host retains originals. Losing that custody makes the operation unavailable.

use std::cell::RefCell;
use std::sync::Arc;

use chio_kernel::admission_operation::{
    AdmissionAuthorityUse, AdmissionOperationBindingV1, AdmissionOperationStoreError,
    OriginalAdmissionAuthorities, OriginalAdmissionAuthority, OriginalToolEnrollment,
    OriginalToolRotationGuard,
};
use chio_kernel::{OriginalToolRecoveries, OriginalToolRecovery};

/// Independent, insert-only host custody for verified tool admissions.
///
/// The complete binding selects one immutable allocation for the lifetime of
/// the operation. A conflicting operation or replay identity must be fenced.
/// Withdrawal or loss must never permit replacement, including after restart.
/// Neither a journal row nor a new kernel installation supplies an original.
///
/// These callbacks may run under the admission writer. They and their guards
/// must stay independent of that store, never re-enter it or these providers,
/// and refuse if a required lock or proof is unavailable. Multiple simultaneous
/// leases of the same selection must be safe for the paired kernel lookups.
pub trait IndependentToolCustody: Send + Sync {
    /// Atomically reserve the binding once and return the exact installed Arc.
    ///
    /// # Errors
    /// Reject every duplicate, including an identical retry. Uncertain retention
    /// must leave the original fenced against replacement.
    fn insert_once(
        &self,
        enrollment: Arc<OriginalToolEnrollment>,
    ) -> Result<Arc<OriginalToolEnrollment>, AdmissionOperationStoreError>;

    /// Return the exact original allocation for the complete binding. This
    /// read must remain available without taking a writer lock while leased.
    ///
    /// # Errors
    /// Refuse absent, withdrawn, ambiguous or substituted custody.
    fn lookup(
        &self,
        binding: &AdmissionOperationBindingV1,
    ) -> Result<Arc<OriginalToolEnrollment>, AdmissionOperationStoreError>;

    /// Atomically compare the original allocation and its active selection,
    /// acquire the host rotation fence, and return the allocation it protects.
    /// The host must exclude rotation, replacement and withdrawal through the
    /// caller's commit, even if both credentials are dropped before it returns.
    ///
    /// # Errors
    /// Refuse if the original is retired or exclusion cannot be guaranteed.
    fn acquire_rotation_lease(
        &self,
        expected: &Arc<OriginalToolEnrollment>,
    ) -> Result<
        (
            Arc<OriginalToolEnrollment>,
            Arc<dyn OriginalToolRotationGuard>,
        ),
        AdmissionOperationStoreError,
    >;
}

/// Install the same instance in the authority and recovery provider slots.
pub struct RetainedToolOrigins {
    custody: Arc<dyn IndependentToolCustody>,
}

type StoreResult<T> = Result<T, AdmissionOperationStoreError>;

// A synchronous host callback must never recursively enter either provider.
// Keep this local to the calling thread so unrelated writers can proceed.
fn in_custody<T>(call: impl FnOnce() -> StoreResult<T>) -> StoreResult<T> {
    thread_local! {
        static ACTIVE: RefCell<()> = const { RefCell::new(()) };
    }
    ACTIVE
        .try_with(|active| {
            let _entered = active
                .try_borrow_mut()
                .map_err(|_| AdmissionOperationStoreError::Fenced)?;
            call()
        })
        .map_err(|_| AdmissionOperationStoreError::Fenced)?
}

fn same_allocation<T>(expected: &Arc<T>, observed: &Arc<T>) -> StoreResult<()> {
    if !Arc::ptr_eq(expected, observed) {
        return Err(AdmissionOperationStoreError::Fenced);
    }
    Ok(())
}

fn checked_readback<T>(
    original: &Arc<T>,
    operation: impl FnOnce() -> StoreResult<()>,
    readback: impl FnOnce() -> StoreResult<Arc<T>>,
) -> StoreResult<()> {
    in_custody(|| {
        operation()?;
        same_allocation(original, &readback()?)
    })
}

struct BoundLease {
    original: Arc<OriginalToolEnrollment>,
    lease: Arc<dyn OriginalToolRotationGuard>,
    custody: Arc<dyn IndependentToolCustody>,
}

impl OriginalToolRotationGuard for BoundLease {
    fn require_current(&self, binding: &AdmissionOperationBindingV1) -> StoreResult<()> {
        if self.original.binding() != binding {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        checked_readback(
            &self.original,
            || self.lease.require_current(binding),
            || self.custody.lookup(binding),
        )
    }
}

impl RetainedToolOrigins {
    /// Use an externally provisioned host. No keys or records are created here.
    #[must_use]
    pub fn new(custody: Arc<dyn IndependentToolCustody>) -> Self {
        Self { custody }
    }

    fn pair(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> StoreResult<(OriginalAdmissionAuthority, OriginalToolRecovery)> {
        binding.validate()?;
        let original = in_custody(|| self.custody.lookup(binding))?;
        if original.binding() != binding {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        match usage {
            AdmissionAuthorityUse::Historical => original.historical(binding),
            AdmissionAuthorityUse::Fresh => {
                let (leased, lease) =
                    in_custody(|| self.custody.acquire_rotation_lease(&original))?;
                same_allocation(&original, &leased)?;
                let guard = BoundLease {
                    original: leased,
                    lease,
                    custody: Arc::clone(&self.custody),
                };
                original.fresh(binding, Arc::new(guard))
            }
        }
    }
}

impl OriginalAdmissionAuthorities for RetainedToolOrigins {
    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> StoreResult<OriginalAdmissionAuthority> {
        self.pair(binding, usage).map(|(authority, _)| authority)
    }
}

impl OriginalToolRecoveries for RetainedToolOrigins {
    fn retain_original(&self, enrollment: OriginalToolEnrollment) -> StoreResult<()> {
        let submitted = Arc::new(enrollment);
        submitted.binding().validate()?;
        checked_readback(
            &submitted,
            || {
                let installed = self.custody.insert_once(Arc::clone(&submitted))?;
                same_allocation(&submitted, &installed)
            },
            || self.custody.lookup(submitted.binding()),
        )
    }

    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> StoreResult<OriginalToolRecovery> {
        self.pair(binding, usage).map(|(_, recovery)| recovery)
    }
}

#[cfg(test)]
#[path = "retention/tests.rs"]
mod tests;
