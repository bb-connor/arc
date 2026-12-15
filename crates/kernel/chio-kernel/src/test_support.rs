//! Host custody for tests that run the real durable admission path.
//!
//! The kernel enrolls each original through `retain_original` during
//! admission. This custody only keeps what the kernel retained and resolves
//! it again; it has no constructor for an authority, recovery or enrollment.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::admission_operation::{
    AdmissionAuthorityUse, AdmissionOperationBindingV1, AdmissionOperationStoreError,
    OriginalAdmissionAuthorities, OriginalAdmissionAuthority, OriginalToolEnrollment,
    OriginalToolRotationGuard,
};
use crate::{OriginalToolRecoveries, OriginalToolRecovery};

type StoreResult<T> = Result<T, AdmissionOperationStoreError>;
type Originals = Mutex<BTreeMap<String, Arc<OriginalToolEnrollment>>>;

/// Insert-only, in-process custody of retained tool originals.
///
/// Install the same instance in both provider slots of
/// `set_durable_admission_store`, and keep it across a kernel restart in the
/// same test. Each binding is enrolled once. A duplicate, a changed binding
/// or a missing original is fenced.
#[derive(Default)]
pub struct RetainedTestOrigins {
    originals: Arc<Originals>,
}

impl RetainedTestOrigins {
    /// Empty custody. Only kernel admission can add an original.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lookup(
        &self,
        binding: &AdmissionOperationBindingV1,
    ) -> StoreResult<Arc<OriginalToolEnrollment>> {
        binding.validate()?;
        let originals = self
            .originals
            .lock()
            .map_err(|_| AdmissionOperationStoreError::Unavailable("test custody lock poisoned".into()))?;
        let original = originals
            .get(binding.operation_id().as_str())
            .cloned()
            .ok_or_else(|| {
                eprintln!(
                    "FENCEDX custody-missing custody={:p} want={} held={:?}",
                    self,
                    binding.operation_id().as_str(),
                    originals.keys().collect::<Vec<_>>()
                );
                AdmissionOperationStoreError::Fenced
            })?;
        if original.binding() != binding {
            eprintln!(
                "FENCEDX custody-binding custody={:p} want={:?} held={:?}",
                self,
                binding,
                original.binding()
            );
            return Err(AdmissionOperationStoreError::Fenced);
        }
        Ok(original)
    }

    fn pair(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> StoreResult<(OriginalAdmissionAuthority, OriginalToolRecovery)> {
        let original = self.lookup(binding)?;
        match usage {
            AdmissionAuthorityUse::Historical => original.historical(binding),
            AdmissionAuthorityUse::Fresh => original.fresh(
                binding,
                Arc::new(RetainedLease {
                    originals: Arc::clone(&self.originals),
                    original: Arc::clone(&original),
                }),
            ),
        }
    }
}

// The lease stays valid while custody still holds this exact allocation.
// The kernel's own fresh-use fence excludes local authority publication.
struct RetainedLease {
    originals: Arc<Originals>,
    original: Arc<OriginalToolEnrollment>,
}

impl OriginalToolRotationGuard for RetainedLease {
    fn require_current(&self, binding: &AdmissionOperationBindingV1) -> StoreResult<()> {
        let originals = self
            .originals
            .lock()
            .map_err(|_| AdmissionOperationStoreError::Unavailable("test custody lock poisoned".into()))?;
        match originals.get(binding.operation_id().as_str()) {
            Some(current)
                if Arc::ptr_eq(current, &self.original) && current.binding() == binding =>
            {
                Ok(())
            }
            _ => Err(AdmissionOperationStoreError::Fenced),
        }
    }
}

impl OriginalAdmissionAuthorities for RetainedTestOrigins {
    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> StoreResult<OriginalAdmissionAuthority> {
        self.pair(binding, usage).map(|(authority, _)| authority)
    }
}

impl OriginalToolRecoveries for RetainedTestOrigins {
    fn retain_original(&self, enrollment: OriginalToolEnrollment) -> StoreResult<()> {
        let binding = enrollment.binding();
        binding.validate()?;
        let key = binding.operation_id().as_str().to_owned();
        let mut originals = self
            .originals
            .lock()
            .map_err(|_| AdmissionOperationStoreError::Unavailable("test custody lock poisoned".into()))?;
        if originals.contains_key(&key) {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        originals.insert(key, Arc::new(enrollment));
        Ok(())
    }

    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> StoreResult<OriginalToolRecovery> {
        self.pair(binding, usage).map(|(_, recovery)| recovery)
    }
}
