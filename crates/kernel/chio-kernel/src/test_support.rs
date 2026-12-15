//! Host custody for tests that run the real durable admission path.
//!
//! The kernel enrolls each original through `retain_original` during
//! admission. This is the production [`RetainedToolOrigins`] over
//! [`InProcessToolCustody`], with an in-memory fence in place of a durable
//! one. It has no constructor for an authority, recovery or enrollment.

pub mod active_response;
pub mod edge;

use std::collections::{BTreeMap, BTreeSet};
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
///
/// The kernel retains plain admissions itself. A test admits any other shape
/// (DPoP, approval, security binding, payment, runtime participant) by first
/// calling [`Self::pre_enroll`] with exactly the request it then evaluates,
/// modelling a host that enrolled the original in its own custody.
pub struct RetainedTestOrigins {
    retained: RetainedToolOrigins,
    pre_enrolled: Mutex<BTreeMap<String, Arc<crate::kernel::PreEnrolledOriginal>>>,
}

impl RetainedTestOrigins {
    /// Empty custody. Only kernel admission and [`Self::pre_enroll`] add an
    /// original.
    #[must_use]
    pub fn new() -> Arc<Self> {
        let fence: Arc<dyn FenceStore> = Arc::new(MemoryFenceStore::default());
        Arc::new(Self {
            retained: RetainedToolOrigins::new(Arc::new(InProcessToolCustody::new(fence))),
            pre_enrolled: Mutex::new(BTreeMap::new()),
        })
    }

    /// Enroll the original of the first admission of `request`, as the host
    /// would before evaluation. The binding is derived exactly as admission
    /// derives it, so any later change to the request, its security context,
    /// admitted metadata or tenant no longer matches and is fenced.
    ///
    /// # Errors
    /// Refuse a request the kernel cannot verify or bind, and a second
    /// enrollment of the same operation.
    pub fn pre_enroll(
        &self,
        kernel: &crate::ChioKernel,
        request: &crate::ToolCallRequest,
        security_context: Option<&chio_security_types::SecurityInvocationContext>,
        admitted_receipt_metadata: Option<&serde_json::Value>,
        tenant: Option<&str>,
    ) -> Result<(), crate::KernelError> {
        let original = kernel.pre_enrolled_tool_original(
            request,
            security_context,
            admitted_receipt_metadata,
            tenant,
        )?;
        let key = original.binding.operation_id().as_str().to_owned();
        let mut entries = self.pre_enrolled.lock().map_err(|_| {
            crate::KernelError::Internal("test pre-enrollment lock poisoned".into())
        })?;
        if entries.contains_key(&key) {
            return Err(crate::KernelError::DurableAdmission(
                "test original already pre-enrolled for this operation".into(),
            ));
        }
        entries.insert(key, Arc::new(original));
        Ok(())
    }

    fn pre_enrolled(
        &self,
        binding: &AdmissionOperationBindingV1,
    ) -> StoreResult<Option<Arc<crate::kernel::PreEnrolledOriginal>>> {
        let entries = self.pre_enrolled.lock().map_err(|_| {
            AdmissionOperationStoreError::Unavailable("test pre-enrollment lock poisoned".into())
        })?;
        match entries.get(binding.operation_id().as_str()) {
            Some(original) if &original.binding == binding => Ok(Some(Arc::clone(original))),
            Some(_) => Err(AdmissionOperationStoreError::Fenced),
            None => Ok(None),
        }
    }
}

impl OriginalAdmissionAuthorities for RetainedTestOrigins {
    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> StoreResult<OriginalAdmissionAuthority> {
        match self.pre_enrolled(binding)? {
            Some(original) => {
                OriginalAdmissionAuthority::for_test(binding, Arc::clone(&original.snapshot), usage)
            }
            None => OriginalAdmissionAuthorities::resolve(&self.retained, binding, usage),
        }
    }
}

impl OriginalToolRecoveries for RetainedTestOrigins {
    fn retain_original(&self, enrollment: OriginalToolEnrollment) -> StoreResult<()> {
        // A pre-enrolled original is already in custody.
        if self.pre_enrolled(enrollment.binding())?.is_some() {
            return Ok(());
        }
        self.retained.retain_original(enrollment)
    }

    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> StoreResult<OriginalToolRecovery> {
        match self.pre_enrolled(binding)? {
            Some(original) => OriginalToolRecovery::for_test(
                binding,
                Arc::clone(&original.snapshot),
                original.verified.clone(),
                original.issuer.clone(),
                &original.retained,
                usage,
            ),
            None => OriginalToolRecoveries::resolve(&self.retained, binding, usage),
        }
    }
}
