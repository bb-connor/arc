//! Host custody for tests that run the real durable admission path.
//!
//! The kernel enrolls each original through `retain_original` during
//! admission. This is the production [`RetainedToolOrigins`] over
//! [`InProcessToolCustody`], with an in-memory fence in place of a durable
//! one. It has no constructor for an authority, recovery or enrollment.

pub mod active_response;
pub mod edge;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use crate::admission_operation::{
    AdmissionAuthorityUse, AdmissionOperationBindingV1, AdmissionOperationStoreError, FenceStore,
    InProcessToolCustody, OriginalAdmissionAuthorities, OriginalAdmissionAuthority,
    OriginalToolEnrollment, RetainedToolOrigins,
};
use crate::{OriginalToolRecoveries, OriginalToolRecovery};

type StoreResult<T> = Result<T, AdmissionOperationStoreError>;

/// An in-memory fence: reservations last as long as the value.
#[derive(Default)]
pub struct MemoryFenceStore {
    reserved: Mutex<BTreeSet<String>>,
}

impl FenceStore for MemoryFenceStore {
    fn reserve(&self, binding: &AdmissionOperationBindingV1) -> StoreResult<()> {
        let mut reserved = self.reserved.lock().map_err(|_| {
            AdmissionOperationStoreError::Unavailable("test fence lock poisoned".into())
        })?;
        if !reserved.insert(binding.operation_id().as_str().to_owned()) {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        Ok(())
    }
}

/// Insert-only, in-process custody of retained tool originals for tests.
///
/// Install the same instance in both provider slots of
/// `set_durable_admission_store`, and keep it across a kernel restart in the
/// same test. Each binding is enrolled once. A duplicate, a changed binding
/// or a missing original is fenced.
pub struct RetainedTestOrigins(RetainedToolOrigins);

impl RetainedTestOrigins {
    /// Empty custody. Only kernel admission can add an original.
    #[must_use]
    pub fn new() -> Arc<Self> {
        let fence: Arc<dyn FenceStore> = Arc::new(MemoryFenceStore::default());
        Arc::new(Self(RetainedToolOrigins::new(Arc::new(
            InProcessToolCustody::new(fence),
        ))))
    }
}

impl OriginalAdmissionAuthorities for RetainedTestOrigins {
    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> StoreResult<OriginalAdmissionAuthority> {
        OriginalAdmissionAuthorities::resolve(&self.0, binding, usage)
    }
}

impl OriginalToolRecoveries for RetainedTestOrigins {
    fn retain_original(&self, enrollment: OriginalToolEnrollment) -> StoreResult<()> {
        self.0.retain_original(enrollment)
    }

    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> StoreResult<OriginalToolRecovery> {
        OriginalToolRecoveries::resolve(&self.0, binding, usage)
    }
}
