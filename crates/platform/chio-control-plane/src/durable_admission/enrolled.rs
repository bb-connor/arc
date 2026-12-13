//! Load-only host enrollment for local and remote admission.
//!
//! A database and a key file cannot identify the host's current installation.
//! Both the complete role set and the independent original records are required.

use super::*;
use chio_kernel::admission_operation::{
    AdmissionOperationStoreError, OriginalAdmissionAuthorities,
};
use chio_kernel::{KernelAuthorities, OriginalToolRecoveries};

/// Operator-owned, read-only binding between a durable identity and installed
/// authority slots. The implementation verifies the enrolled identity, signed
/// head, atomic generation and active role IDs before returning the already
/// installed allocation. It must not generate keys, repair state or reuse a
/// generation after replacement. A generation alone conveys no authority.
pub trait DurableAuthorityBindings: Send + Sync {
    /// # Errors
    /// Refuse missing, stale, ambiguous, swapped or unverified installations.
    fn load_bound_authorities(
        &self,
        identity_path: &Path,
    ) -> Result<(u64, Arc<KernelAuthorities>), AdmissionOperationStoreError>;
}

/// The externally verified boot binding and the single host that retains
/// originals. Supplying both ports from one allocation prevents accidentally
/// wiring the operation and attempt lookups to different stores.
pub struct DurableAdmissionCustody<T> {
    bindings: Arc<dyn DurableAuthorityBindings>,
    originals: Arc<T>,
}

impl<T: OriginalAdmissionAuthorities + OriginalToolRecoveries + 'static>
    DurableAdmissionCustody<T>
{
    #[must_use]
    pub fn new(bindings: Arc<dyn DurableAuthorityBindings>, originals: Arc<T>) -> Self {
        Self {
            bindings,
            originals,
        }
    }
}

/// One validated slot allocation and two views of the same original owner.
pub(crate) struct EnrolledAdmission {
    location: PathBuf,
    bindings: Arc<dyn DurableAuthorityBindings>,
    installation: Installation,
    pub(crate) authorities: Arc<dyn OriginalAdmissionAuthorities>,
    pub(super) recoveries: Arc<dyn OriginalToolRecoveries>,
}

struct Installation {
    generation: u64,
    slots: Arc<KernelAuthorities>,
}

fn unavailable(_: AdmissionOperationStoreError) -> CliError {
    CliError::cli_other_error("durable admission requires the current enrolled installation")
}

impl EnrolledAdmission {
    fn load<T>(
        location: &Path,
        kernel: &ChioKernel,
        bindings: Arc<dyn DurableAuthorityBindings>,
        originals: Arc<T>,
    ) -> Result<Arc<Self>, CliError>
    where
        T: OriginalAdmissionAuthorities + OriginalToolRecoveries + 'static,
    {
        if location
            .to_str()
            .is_some_and(chio_store_sqlite::is_in_memory_sqlite_path)
        {
            return Err(CliError::cli_other_error(
                "an in-memory path cannot identify durable custody",
            ));
        }
        let (generation, slots) = bindings
            .load_bound_authorities(location)
            .map_err(unavailable)?;
        let enrolled = Arc::new(Self {
            location: location.to_owned(),
            bindings,
            installation: Installation { generation, slots },
            authorities: originals.clone(),
            recoveries: originals,
        });
        enrolled.require_kernel(kernel)?;
        Ok(enrolled)
    }

    pub(crate) fn current(&self) -> Result<Arc<KernelAuthorities>, AdmissionOperationStoreError> {
        let (generation, active) = self.bindings.load_bound_authorities(&self.location)?;
        self.installation.require_current(generation, &active)?;
        Ok(active)
    }

    pub(super) fn require_kernel(&self, kernel: &ChioKernel) -> Result<(), CliError> {
        let active = self.current().map_err(unavailable)?;
        if !kernel.has_installed_authorities(&active) {
            return Err(CliError::cli_other_error(
                "kernel does not own the enrolled durable authority slots",
            ));
        }
        Ok(())
    }
}

impl Installation {
    fn require_current(
        &self,
        generation: u64,
        active: &Arc<KernelAuthorities>,
    ) -> Result<(), AdmissionOperationStoreError> {
        if generation != self.generation || !Arc::ptr_eq(active, &self.slots) {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        Ok(())
    }
}

impl DurableAdmissionRuntime {
    /// Open with the same independently retained originals at provision,
    /// serving, attachment and recovery. No private seed is returned.
    ///
    /// # Errors
    /// Refuse unbound identities, failed custody checks or store errors.
    pub fn open_enrolled<T>(
        path: &Path,
        clock: Arc<dyn chio_security_types::clock::Clock>,
        kernel: &ChioKernel,
        custody: DurableAdmissionCustody<T>,
    ) -> Result<DurableAdmissionRuntime<()>, CliError>
    where
        T: OriginalAdmissionAuthorities + OriginalToolRecoveries + 'static,
    {
        clock.read().map_err(std::io::Error::other)?;
        let enrolled = EnrolledAdmission::load(path, kernel, custody.bindings, custody.originals)?;
        SqliteAuthorityStore::ensure_serving_supported()?;
        let lock_root = durable_admission_lock_root(path)?;
        create_private_directory(&lock_root)?;
        SqliteAuthorityStore::provision_with_original_authorities(
            path,
            &lock_root,
            enrolled.authorities.as_ref(),
        )?;
        enrolled.require_kernel(kernel)?;
        let authority = Arc::new(
            SqliteAuthorityStore::open_serving_with_original_authorities(
                path,
                &lock_root,
                clock,
                enrolled.authorities.clone(),
            )?,
        );
        enrolled.require_kernel(kernel)?;
        Ok(DurableAdmissionRuntime::from_local(
            authority,
            (),
            Some(enrolled),
        ))
    }

    /// Open with a verified remote identity and a paired custody provider.
    /// Callers without the independent history port cannot read caller returns.
    ///
    /// # Errors
    /// Refuse a stale installation, an unbound identity or a remote error.
    pub fn open_remote_enrolled<T>(
        identity_path: &Path,
        control_url: &str,
        control_internal_url: &str,
        control_token: &str,
        kernel: &ChioKernel,
        custody: DurableAdmissionCustody<T>,
        history: Option<&SqliteAuthorityStore>,
    ) -> Result<DurableAdmissionRuntime<()>, CliError>
    where
        T: OriginalAdmissionAuthorities + OriginalToolRecoveries + 'static,
    {
        let enrolled =
            EnrolledAdmission::load(identity_path, kernel, custody.bindings, custody.originals)?;
        let runtime = DurableAdmissionRuntime::from_remote(
            control_url,
            control_internal_url,
            control_token,
            (),
            Some(enrolled.clone()),
            history.map(SqliteAuthorityStore::tool_outcome_store),
        )?;
        enrolled.require_kernel(kernel)?;
        Ok(runtime)
    }
}

#[cfg(test)]
#[path = "enrolled/tests.rs"]
mod tests;
