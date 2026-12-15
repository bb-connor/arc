use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use chio_core::crypto::PublicKey;
use chio_kernel::admission_operation::{
    DurableAdmissionMode, OriginalAdmissionAuthorities, StoreMutationFence,
};
use chio_kernel::stop::StopControl;
use chio_kernel::tool_outcome::QualifiedToolOutcomeStore;
use chio_kernel::{
    BudgetStore, ChioKernel, OriginalToolRecoveries, QualifiedAdmissionProjectionStore,
    RevocationStore,
};
use chio_store_sqlite::{
    RelocationImport, RelocationImportPhase, RelocationSeal, SqliteAuthorityStore,
    SqliteBudgetStore, SqliteRevocationStore,
};

use crate::CliError;

#[cfg(windows)]
#[path = "durable_admission/windows.rs"]
mod windows;

// One implementation of host custody, in the kernel.
pub use chio_kernel::admission_operation::{IndependentToolCustody, RetainedToolOrigins};

#[path = "durable_admission/enrolled.rs"]
mod enrolled;
pub(crate) use enrolled::EnrolledAdmission;
pub use enrolled::{DurableAdmissionCustody, DurableAuthorityBindings};

#[path = "durable_admission/originals.rs"]
mod originals;

#[path = "durable_admission/payload_maintenance.rs"]
mod payload_maintenance;
pub use payload_maintenance::{
    LocalTerminalPayloadMaintenance, TerminalPayloadMaintenanceConfig,
    TerminalPayloadMaintenanceError, TerminalPayloadMaintenanceHealth,
    TerminalPayloadMaintenanceLifecycle,
};

#[cfg(test)]
#[path = "durable_admission/payload_maintenance_tests.rs"]
pub(crate) mod payload_maintenance_tests;

#[cfg(test)]
#[path = "durable_admission/dpop_authority_tests.rs"]
mod dpop_authority_tests;

#[derive(Clone)]
pub struct DurableAdmissionRuntime<Bootstrap = PublicKey> {
    // Drop this shared owner before releasing any authority ports. Its worker
    // independently retains this same authority until stop and join complete.
    payload_maintenance: Arc<payload_maintenance::PayloadMaintenanceOwner>,
    operations: Arc<dyn QualifiedAdmissionProjectionStore>,
    outcomes: Arc<dyn QualifiedToolOutcomeStore>,
    budget: Arc<dyn BudgetStore>,
    revocations: Arc<dyn RevocationStore>,
    local_authority: Option<Arc<SqliteAuthorityStore>>,
    local_operations: Option<chio_store_sqlite::SqliteAdmissionOperationStore>,
    local_budget: Option<SqliteBudgetStore>,
    local_revocations: Option<SqliteRevocationStore>,
    fence: StoreMutationFence,
    bootstrap: Bootstrap,
    enrolled: Option<Arc<EnrolledAdmission>>,
    stop: StopControl,
    /// Keeps the stop chain store open while this runtime serves; stop
    /// controls handed to kernels do not.
    _stop_store: Option<Arc<chio_store_sqlite::SqliteAdmissionOperationStore>>,
}

impl DurableAdmissionRuntime {
    /// Open the local durable store for the kernel whose enrolled Receipt key
    /// is `receipt`. The store is bound to that key on first open and refuses
    /// any other key later. It never creates or reads a signing seed: the
    /// kernel's role signers come from the operator's role seed files.
    pub fn open(path: &Path, receipt: &PublicKey) -> Result<Self, CliError> {
        Self::open_with_clock(
            path,
            receipt,
            Arc::new(chio_security_types::clock::SystemClock),
        )
    }

    /// Use the service's authority clock for the complete joint durable store.
    pub fn open_with_clock(
        path: &Path,
        receipt: &PublicKey,
        clock: Arc<dyn chio_security_types::clock::Clock>,
    ) -> Result<Self, CliError> {
        clock.read().map_err(std::io::Error::other)?;
        if path
            .to_str()
            .is_some_and(chio_store_sqlite::is_in_memory_sqlite_path)
        {
            return Err(CliError::cli_other_error(
                "refusing to attach an in-memory database as durable admission state".to_string(),
            ));
        }

        SqliteAuthorityStore::ensure_serving_supported()?;
        let lock_root = durable_admission_lock_root(path)?;
        create_private_directory(&lock_root)?;
        SqliteAuthorityStore::provision(path, &lock_root)?;
        let authority = Arc::new(SqliteAuthorityStore::open_serving_with_clock(
            path, &lock_root, clock,
        )?);
        bind_durable_admission_kernel_identity(path, receipt)?;
        Ok(Self::from_local(authority, receipt.clone(), None))
    }

    /// Retire the authority at `path` and seal it for import at another
    /// location. Requires a stopped store; see `SqliteAuthorityStore::export_for_relocation`.
    pub fn export_relocation<T>(
        path: &Path,
        kernel: &ChioKernel,
        custody: DurableAdmissionCustody<T>,
    ) -> Result<RelocationSeal, CliError>
    where
        T: OriginalAdmissionAuthorities + OriginalToolRecoveries + 'static,
    {
        if path
            .to_str()
            .is_some_and(chio_store_sqlite::is_in_memory_sqlite_path)
        {
            return Err(CliError::cli_other_error(
                "an in-memory database cannot be relocated".to_string(),
            ));
        }
        SqliteAuthorityStore::ensure_serving_supported()?;
        let enrolled = EnrolledAdmission::load_for_relocation(path, kernel, custody)?;
        let lock_root = durable_admission_lock_root(path)?;
        let seal = SqliteAuthorityStore::export_for_relocation_with_clock(
            path,
            &lock_root,
            kernel.authority_clock(),
            enrolled.authorities.as_ref(),
        )?;
        enrolled.require_relocation_result(kernel)?;
        Ok(seal)
    }

    /// Import a manifest-verified export, or finish a committed import at the
    /// same location. Application files must be checked on every retry; the
    /// callback checks the original exported authority files before mutation.
    pub fn import_relocation_checked<T>(
        path: &Path,
        expected: &RelocationSeal,
        verify_exported: impl FnOnce() -> Result<(), CliError>,
        kernel: &ChioKernel,
        custody: DurableAdmissionCustody<T>,
    ) -> Result<RelocationImport, CliError>
    where
        T: OriginalAdmissionAuthorities + OriginalToolRecoveries + 'static,
    {
        Self::import_relocation_checked_with_phase(
            path,
            expected,
            |phase| {
                if phase == RelocationImportPhase::Exported {
                    verify_exported()?;
                }
                Ok(())
            },
            kernel,
            custody,
        )
    }

    /// Check relocated files against the owning store's verified import phase.
    /// A committed retry may retain its authority commit in WAL; only the store
    /// qualifies that state, before the callback or any recovery mutation.
    pub fn import_relocation_checked_with_phase<T>(
        path: &Path,
        expected: &RelocationSeal,
        verify_files: impl FnOnce(RelocationImportPhase) -> Result<(), CliError>,
        kernel: &ChioKernel,
        custody: DurableAdmissionCustody<T>,
    ) -> Result<RelocationImport, CliError>
    where
        T: OriginalAdmissionAuthorities + OriginalToolRecoveries + 'static,
    {
        SqliteAuthorityStore::ensure_serving_supported()?;
        let enrolled = EnrolledAdmission::load_for_relocation(path, kernel, custody)?;
        let lock_root = durable_admission_lock_root(path)?;
        create_private_directory(&lock_root)?;
        enrolled.require_kernel(kernel)?;
        let imported = SqliteAuthorityStore::import_relocated_checked_with_phase_and_clock(
            path,
            &lock_root,
            expected,
            |phase| {
                enrolled
                    .require_kernel(kernel)
                    .and_then(|()| verify_files(phase))
                    .and_then(|()| enrolled.require_kernel(kernel))
                    .map_err(|failure| {
                        chio_store_sqlite::SqliteServingOwnerError::Invalid(failure.to_string())
                    })
            },
            kernel.authority_clock(),
            enrolled.authorities.as_ref(),
        )?;
        enrolled.require_relocation_result(kernel)?;
        Ok(imported)
    }

    /// Re-anchor an exported copy at `path` after validating local seed custody.
    /// This unchecked API does not authenticate an external relocation seal;
    /// callers requiring that guarantee must use `import_relocation_checked`.
    pub fn import_relocation<T>(
        path: &Path,
        kernel: &ChioKernel,
        custody: DurableAdmissionCustody<T>,
    ) -> Result<RelocationImport, CliError>
    where
        T: OriginalAdmissionAuthorities + OriginalToolRecoveries + 'static,
    {
        if path
            .to_str()
            .is_some_and(chio_store_sqlite::is_in_memory_sqlite_path)
        {
            return Err(CliError::cli_other_error(
                "an in-memory database cannot be relocated".to_string(),
            ));
        }
        SqliteAuthorityStore::ensure_serving_supported()?;
        let enrolled = EnrolledAdmission::load_for_relocation(path, kernel, custody)?;
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file() {
            return Err(CliError::cli_other_error(
                "relocated authority must be a regular file",
            ));
        }
        let lock_root = durable_admission_lock_root(path)?;
        create_private_directory(&lock_root)?;
        enrolled.require_kernel(kernel)?;
        let imported = SqliteAuthorityStore::import_relocated_with_clock(
            path,
            &lock_root,
            kernel.authority_clock(),
            enrolled.authorities.as_ref(),
        )?;
        enrolled.require_relocation_result(kernel)?;
        Ok(imported)
    }

    /// The enrolled kernel Receipt key this store is bound to.
    #[must_use]
    pub fn kernel_receipt_key(&self) -> PublicKey {
        self.bootstrap.clone()
    }
}

impl<Bootstrap> DurableAdmissionRuntime<Bootstrap> {
    fn from_local(
        authority: Arc<SqliteAuthorityStore>,
        bootstrap: Bootstrap,
        enrolled: Option<Arc<EnrolledAdmission>>,
    ) -> Self {
        let budget = authority.budget_store();
        let revocations = authority.revocation_store();
        let stop_store = Arc::new(authority.admission_operation_store());
        let stop = StopControl::durable(&stop_store, authority.mutation_fence());

        Self {
            payload_maintenance: Arc::new(payload_maintenance::PayloadMaintenanceOwner::default()),
            operations: Arc::new(authority.admission_operation_store()),
            outcomes: Arc::new(authority.tool_outcome_store()),
            budget: Arc::new(budget.clone()),
            revocations: Arc::new(revocations.clone()),
            local_authority: Some(authority.clone()),
            local_operations: Some(authority.admission_operation_store()),
            local_budget: Some(budget),
            local_revocations: Some(revocations),
            fence: authority.mutation_fence(),
            bootstrap,
            enrolled,
            stop,
            _stop_store: Some(stop_store),
        }
    }

    /// Stop control shared by every kernel this runtime attaches. A local
    /// authority loads its durable stop chain at open; a remote profile
    /// holds a process-local stop.
    #[must_use]
    pub fn stop_control(&self) -> StopControl {
        self.stop.clone()
    }

    /// The existing local serving owner for native flow and broker composition.
    /// This shares the authority attached to the kernel without opening another
    /// store or creating another mutation fence. Remote profiles have no local port.
    #[must_use]
    pub fn local_authority_store(&self) -> Option<Arc<SqliteAuthorityStore>> {
        self.local_authority.clone()
    }

    #[must_use]
    pub fn local_budget_store(&self) -> Option<SqliteBudgetStore> {
        self.local_budget.clone()
    }

    #[must_use]
    pub fn local_revocation_store(&self) -> Option<SqliteRevocationStore> {
        self.local_revocations.clone()
    }

    /// The local participant and its existing fence, for sealing a runtime
    /// source before attaching a hook. Remote authorities have no local port.
    #[must_use]
    pub fn local_runtime_participant(
        &self,
    ) -> Option<(
        chio_store_sqlite::SqliteAdmissionOperationStore,
        StoreMutationFence,
    )> {
        self.local_operations
            .clone()
            .map(|store| (store, self.fence.clone()))
    }

    pub fn attach(
        &self,
        kernel: &mut ChioKernel,
        dpop_authority: Option<&chio_kernel::dpop::authority::DpopReplayAuthority>,
    ) -> Result<(), CliError> {
        let enrolled = self.enrolled.as_ref().ok_or_else(|| {
            CliError::cli_other_error("durable kernel attachment requires enrolled authorities")
        })?;
        enrolled.require_kernel(kernel)?;
        kernel.set_durable_admission_store(
            self.operations.clone(),
            self.outcomes.clone(),
            self.fence.clone(),
            enrolled.authorities.clone(),
            enrolled.recoveries.clone(),
        )?;
        kernel.set_stop_control(self.stop.clone());
        kernel.set_budget_store_handle(self.budget.clone());
        kernel.set_revocation_store_handle(self.revocations.clone());
        if let Some(authority) = dpop_authority {
            kernel.set_operation_owned_dpop_authority(authority.clone())?;
        }
        kernel.reconcile_durable_admission_startup()?;
        Ok(())
    }
}

pub fn validate_durable_admission_participant_paths(
    mode: DurableAdmissionMode,
    control_url: Option<&str>,
    revocation_database: Option<&Path>,
    budget_database: Option<&Path>,
) -> Result<(), CliError> {
    if mode == DurableAdmissionMode::Off
        || revocation_database.is_none() && budget_database.is_none()
    {
        return Ok(());
    }
    if control_url.is_some() {
        return Err(CliError::cli_other_error(
            "--control-url cannot be combined with --revocation-db or --budget-db when durable admission is enabled"
                .to_owned(),
        ));
    }
    Err(CliError::cli_other_error(
        "the durable admission authority owns revocation and budget state; remove --revocation-db and --budget-db so all admission participants share one fenced transaction coordinator"
            .to_owned(),
    ))
}

/// Open the durable runtime for the kernel whose enrolled Receipt key is
/// `receipt`.
pub fn open_durable_admission_runtime(
    mode: DurableAdmissionMode,
    database_path: Option<&Path>,
    receipt: &PublicKey,
) -> Result<Option<DurableAdmissionRuntime>, CliError> {
    if mode == DurableAdmissionMode::Off {
        return Ok(None);
    }
    let path = database_path.ok_or_else(|| {
        CliError::cli_other_error(
            "durable admission mode requires a database so operations and tool outcomes survive restart"
                .to_string(),
        )
    })?;
    DurableAdmissionRuntime::open(path, receipt).map(Some)
}

pub fn durable_admission_sidecar_path(session_database: &Path) -> Result<PathBuf, CliError> {
    sibling_path(session_database, ".admission", "session database")
}

pub fn validate_distinct_database_paths(paths: &[(&str, &Path)]) -> Result<(), CliError> {
    for (index, (left_label, left_path)) in paths.iter().enumerate() {
        for (right_label, right_path) in paths.iter().skip(index + 1) {
            if database_paths_alias(left_path, right_path)? {
                return Err(CliError::cli_other_error(format!(
                    "{left_label} must not alias {right_label}"
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn durable_admission_lock_root(path: &Path) -> Result<PathBuf, CliError> {
    sibling_path(path, ".locks", "durable admission database")
}

pub(crate) fn create_private_directory(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        let absolute = absolute_private_directory_path_unix(path)?;
        prepare_private_directory_unix(&absolute, ExistingPrivateDirectory::Harden)?;
    }
    #[cfg(windows)]
    {
        let absolute = normalize_private_directory_path(path)?;
        windows::prepare_private_directory(&absolute)?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "secure private-directory creation is unavailable on this platform",
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn private_tempdir() -> Result<tempfile::TempDir, CliError> {
    let directory = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
    }
    Ok(directory)
}

/// A private directory pinned by a platform directory handle.
///
/// Relative operations remain anchored to the validated directory even if its
/// pathname is renamed or replaced after preparation.
pub struct PreparedPrivateDirectory {
    path: PathBuf,
    #[cfg(unix)]
    directory: File,
    #[cfg(windows)]
    directory: windows::PreparedPrivateDirectory,
}

impl PreparedPrivateDirectory {
    /// Returns the resolved absolute path used to prepare this directory.
    /// Security-sensitive operations use the retained handle, not this
    /// pathname.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Verifies that the prepared pathname still identifies the pinned
    /// directory.
    ///
    /// Relative operations remain safe when the pathname is replaced, but a
    /// caller must use this check before reporting that the pathname contains
    /// those operations' results.
    pub fn validate_path_identity(&self) -> Result<(), std::io::Error> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;

            let pinned = self.directory.metadata()?;
            let current = fs::symlink_metadata(&self.path)?;
            if !current.is_dir() || pinned.dev() != current.dev() || pinned.ino() != current.ino() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "prepared private directory path `{}` no longer identifies the pinned directory",
                        self.path.display()
                    ),
                ));
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            self.directory.validate_path_identity(&self.path)
        }
        #[cfg(not(any(unix, windows)))]
        {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "secure private-directory identity validation is unavailable on this platform",
            ))
        }
    }

    /// Reports whether the pinned directory contains no entries.
    pub fn is_empty(&self) -> Result<bool, std::io::Error> {
        #[cfg(unix)]
        {
            private_directory_is_empty_unix(&self.directory)
        }
        #[cfg(windows)]
        {
            self.directory.is_empty()
        }
        #[cfg(not(any(unix, windows)))]
        {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "secure private-directory inspection is unavailable on this platform",
            ))
        }
    }

    /// Creates every missing directory in a relative path without following
    /// symlinks or Windows reparse points.
    pub fn create_dir_all(&self, relative: &Path) -> Result<(), std::io::Error> {
        #[cfg(unix)]
        {
            create_private_directories_unix(&self.directory, relative)
        }
        #[cfg(windows)]
        {
            self.directory.create_dir_all(relative)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = relative;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "secure relative-directory creation is unavailable on this platform",
            ))
        }
    }

    /// Creates and durably writes a new relative file without overwriting an
    /// existing entry.
    pub fn write_new(&self, relative: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
        #[cfg(unix)]
        {
            write_new_private_file_unix(&self.directory, relative, contents, 0o666)
        }
        #[cfg(windows)]
        {
            self.directory.write_new(relative, contents)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (relative, contents);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "secure relative-file creation is unavailable on this platform",
            ))
        }
    }

    /// Creates a new owner-only secret file relative to the pinned directory.
    /// Unix creation uses mode 0600 from the first write and never follows
    /// symlinks or replaces an existing entry.
    #[cfg(unix)]
    pub fn write_new_secret(&self, relative: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
        write_new_private_file_unix(&self.directory, relative, contents, 0o600)
    }
}

/// Creates a missing private directory or validates an existing one without
/// changing its permissions.
///
/// On Unix, the path is traversed relative to open directory descriptors so
/// symlinks cannot redirect validation or creation. A missing target is created
/// with mode `0700`. An existing target must be owned by the effective user and
/// must not be group or world writable.
pub fn ensure_private_directory(path: &Path) -> Result<(), std::io::Error> {
    prepare_private_directory(path).map(drop)
}

/// Creates or validates a private directory and retains a secure handle for
/// subsequent relative operations.
pub fn prepare_private_directory(path: &Path) -> Result<PreparedPrivateDirectory, std::io::Error> {
    #[cfg(unix)]
    {
        let absolute = absolute_private_directory_path_unix(path)?;
        let (directory, resolved) =
            prepare_private_directory_unix(&absolute, ExistingPrivateDirectory::Preserve)?;
        Ok(PreparedPrivateDirectory {
            path: resolved,
            directory,
        })
    }
    #[cfg(windows)]
    {
        let absolute = normalize_private_directory_path(path)?;
        let directory = windows::prepare_private_directory(&absolute)?;
        Ok(PreparedPrivateDirectory {
            path: absolute,
            directory,
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "secure private-directory creation is unavailable on this platform",
        ))
    }
}

#[cfg(unix)]
fn absolute_private_directory_path_unix(path: &Path) -> Result<PathBuf, std::io::Error> {
    use std::os::unix::fs::MetadataExt;

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let mut components = absolute.components();
    if !matches!(components.next(), Some(Component::RootDir)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Unix private directory path must be absolute",
        ));
    }
    let Some(Component::Normal(first)) = components.next() else {
        return Ok(absolute);
    };
    let root_child = Path::new("/").join(first);
    let metadata = match fs::symlink_metadata(&root_child) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(absolute),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_symlink() {
        return Ok(absolute);
    }

    let root_metadata = fs::metadata(Path::new("/"))?;
    if root_metadata.uid() != 0 || root_metadata.mode() & 0o022 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to resolve a root alias from untrusted root ancestry",
        ));
    }
    let mut resolved = fs::canonicalize(root_child)?;
    for component in components {
        resolved.push(component.as_os_str());
    }
    Ok(resolved)
}

#[cfg(windows)]
fn normalize_private_directory_path(path: &Path) -> Result<PathBuf, std::io::Error> {
    if path.is_absolute() {
        if path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "private directory path must not contain parent components after a named component",
            ));
        }
        return Ok(path
            .components()
            .filter(|component| !matches!(component, Component::CurDir))
            .collect());
    }

    let mut normalized = std::env::current_dir()?;
    let mut reached_named_component = false;
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir if !reached_named_component => {
                normalized.pop();
            }
            Component::ParentDir => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "private directory path must not contain parent components after a named component",
                ));
            }
            Component::Normal(name) => {
                normalized.push(name);
                reached_named_component = true;
            }
            Component::Prefix(_) | Component::RootDir => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "relative private directory path must not contain a platform prefix or root",
                ));
            }
        }
    }
    if !reached_named_component {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "private directory path must name a directory below the filesystem root",
        ));
    }
    Ok(normalized)
}

#[cfg(unix)]
#[derive(Clone, Copy)]
enum ExistingPrivateDirectory {
    Harden,
    Preserve,
}

/// Access mode for the ancestors of a private directory.
///
/// Walking a directory needs execute permission, not read: an ancestor with
/// mode `0711` is traversable by ordinary path resolution, so the
/// descriptor-relative walk must traverse it too. Platforms with neither a
/// traversal-only mode nor a search-only mode fall back to read access, which
/// refuses such an ancestor rather than admitting an unchecked one.
#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
const ANCESTOR_ACCESS_MODE: nix::fcntl::OFlag = nix::fcntl::OFlag::O_PATH;

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "illumos",
        target_os = "solaris",
    )
))]
const ANCESTOR_ACCESS_MODE: nix::fcntl::OFlag = nix::fcntl::OFlag::O_SEARCH;

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "illumos",
        target_os = "solaris",
    ))
))]
const ANCESTOR_ACCESS_MODE: nix::fcntl::OFlag = nix::fcntl::OFlag::O_RDONLY;

#[cfg(unix)]
fn prepare_private_directory_unix(
    path: &Path,
    existing_target: ExistingPrivateDirectory,
) -> Result<(File, PathBuf), std::io::Error> {
    use nix::errno::Errno;
    use nix::fcntl::{open, openat};
    use nix::sys::stat::{mkdirat, Mode};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let components = path.components().collect::<Vec<_>>();
    let mut resolved_positions = Vec::new();
    for (index, component) in components.iter().enumerate() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(_) => resolved_positions.push(index),
            Component::ParentDir => {
                if resolved_positions.pop().is_none() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "private directory path must name a directory below the filesystem root",
                    ));
                }
            }
            Component::Prefix(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Unix private directory path must not contain a platform prefix",
                ));
            }
        }
    }
    let final_position = resolved_positions.last().copied().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "private directory path must name a directory below the filesystem root",
        )
    })?;

    let root = File::from(open(
        Path::new("/"),
        private_directory_traversal_flags_unix(),
        Mode::empty(),
    )?);
    let mut directories = vec![(root, false)];
    let mut resolved = PathBuf::from("/");
    let effective_uid = nix::unistd::geteuid().as_raw();

    for (index, component) in components.into_iter().enumerate() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Prefix(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Unix private directory path must not contain a platform prefix",
                ));
            }
            Component::ParentDir => {
                if directories.len() == 1 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "private directory path must name a directory below the filesystem root",
                    ));
                }
                directories.pop();
                resolved.pop();
            }
            Component::Normal(name) => {
                let (parent, _) = directories.last().ok_or_else(|| {
                    std::io::Error::other("private directory descriptor stack is empty")
                })?;
                let parent_metadata = parent.metadata()?;
                let flags = if index == final_position {
                    private_directory_read_flags_unix()
                } else {
                    private_directory_traversal_flags_unix()
                };
                let (child, created) = match openat(parent, name, flags, Mode::empty()) {
                    Ok(file) => (File::from(file), false),
                    Err(Errno::ENOENT) => {
                        validate_private_directory_parent(&parent_metadata, None, effective_uid)?;
                        let created = match mkdirat(parent, name, Mode::from_bits_truncate(0o700)) {
                            Ok(()) => true,
                            Err(Errno::EEXIST) => false,
                            Err(error) => return Err(error.into()),
                        };
                        let child = File::from(
                            openat(parent, name, flags, Mode::empty()).map_err(|error| {
                                let io_error: std::io::Error = error.into();
                                std::io::Error::new(
                                    io_error.kind(),
                                    format!(
                                        "failed to reopen private directory component {}: {io_error}",
                                        resolved.join(name).display(),
                                    ),
                                )
                            })?,
                        );
                        if created {
                            set_private_directory_permissions_unix(parent, name).map_err(
                                |error| {
                                    std::io::Error::new(
                                        error.kind(),
                                        format!(
                                        "failed to secure private directory component {}: {error}",
                                        resolved.join(name).display()
                                    ),
                                    )
                                },
                            )?;
                        }
                        (child, created)
                    }
                    Err(error) => {
                        let io_error: std::io::Error = error.into();
                        return Err(std::io::Error::new(
                            io_error.kind(),
                            format!(
                                "failed to open private directory component {}: {io_error}",
                                resolved.join(name).display(),
                            ),
                        ));
                    }
                };
                let child_metadata = child.metadata()?;
                validate_private_directory_parent(
                    &parent_metadata,
                    Some(child_metadata.uid()),
                    effective_uid,
                )?;
                directories.push((child, created));
                resolved.push(name);
            }
        }
    }

    if directories.len() == 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "private directory path must name a directory below the filesystem root",
        ));
    }
    let (target, created) = directories
        .pop()
        .ok_or_else(|| std::io::Error::other("private directory descriptor stack is empty"))?;
    let target_metadata = target.metadata()?;
    validate_private_directory_owner(target_metadata.uid(), effective_uid)?;
    match existing_target {
        ExistingPrivateDirectory::Harden => {
            target.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
        ExistingPrivateDirectory::Preserve if created => {}
        ExistingPrivateDirectory::Preserve => {
            validate_private_directory_mode(target_metadata.mode())?;
        }
    }
    Ok((target, resolved))
}

#[cfg(unix)]
fn private_directory_traversal_flags_unix() -> nix::fcntl::OFlag {
    use nix::fcntl::OFlag;

    OFlag::O_CLOEXEC | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | ANCESTOR_ACCESS_MODE
}

#[cfg(unix)]
fn private_directory_read_flags_unix() -> nix::fcntl::OFlag {
    use nix::fcntl::OFlag;

    OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW
}

#[cfg(unix)]
fn set_private_directory_permissions_unix(
    parent: &File,
    component: &std::ffi::OsStr,
) -> Result<(), std::io::Error> {
    use nix::fcntl::openat;
    use nix::sys::stat::Mode;
    use std::os::unix::fs::PermissionsExt;

    let child = File::from(openat(
        parent,
        component,
        private_directory_read_flags_unix(),
        Mode::empty(),
    )?);
    child.set_permissions(fs::Permissions::from_mode(0o700))
}

#[cfg(unix)]
fn private_directory_is_empty_unix(directory: &File) -> Result<bool, std::io::Error> {
    use nix::dir::Dir;
    use nix::sys::stat::Mode;

    let mut entries = Dir::openat(
        directory,
        Path::new("."),
        private_directory_read_flags_unix(),
        Mode::empty(),
    )?;
    for entry in entries.iter() {
        let entry = entry?;
        if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(unix)]
fn private_relative_components(path: &Path) -> Result<Vec<&std::ffi::OsStr>, std::io::Error> {
    let components = path
        .components()
        .map(|component| match component {
            Component::Normal(name) => Ok(name),
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "private relative path must contain only normal components",
            )),
        })
        .collect::<Result<Vec<_>, _>>()?;
    if components.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "private relative path must not be empty",
        ));
    }
    Ok(components)
}

#[cfg(unix)]
fn open_private_child_directory_unix(
    parent: &File,
    component: &std::ffi::OsStr,
) -> Result<File, std::io::Error> {
    use nix::fcntl::openat;
    use nix::sys::stat::Mode;
    use std::os::unix::fs::MetadataExt;

    let child = File::from(openat(
        parent,
        component,
        private_directory_traversal_flags_unix(),
        Mode::empty(),
    )?);
    let metadata = child.metadata()?;
    let effective_uid = nix::unistd::geteuid().as_raw();
    validate_private_directory_owner(metadata.uid(), effective_uid)?;
    validate_private_directory_mode(metadata.mode())?;
    Ok(child)
}

#[cfg(unix)]
fn create_private_directories_unix(root: &File, relative: &Path) -> Result<(), std::io::Error> {
    use nix::errno::Errno;
    use nix::sys::stat::{mkdirat, Mode};

    let components = private_relative_components(relative)?;
    let mut directory = root.try_clone()?;
    for component in components {
        let child = match open_private_child_directory_unix(&directory, component) {
            Ok(child) => child,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let created = match mkdirat(&directory, component, Mode::from_bits_truncate(0o755))
                {
                    Ok(()) => true,
                    Err(Errno::EEXIST) => false,
                    Err(error) => return Err(error.into()),
                };
                let child = open_private_child_directory_unix(&directory, component)?;
                if created {
                    sync_private_directory_unix(&directory)?;
                }
                child
            }
            Err(error) => return Err(error),
        };
        directory = child;
    }
    sync_private_directory_unix(&directory)
}

#[cfg(unix)]
fn sync_private_directory_unix(directory: &File) -> Result<(), std::io::Error> {
    File::from(nix::fcntl::openat(
        directory,
        Path::new("."),
        private_directory_read_flags_unix(),
        nix::sys::stat::Mode::empty(),
    )?)
    .sync_all()
}

#[cfg(unix)]
#[allow(
    clippy::useless_conversion,
    reason = "mode_t is u16 on macOS and u32 on Linux; checked conversion covers both."
)]
fn write_new_private_file_unix(
    root: &File,
    relative: &Path,
    contents: &[u8],
    mode: u32,
) -> Result<(), std::io::Error> {
    use nix::fcntl::{openat, OFlag};
    use nix::sys::stat::Mode;
    use nix::unistd::{unlinkat, UnlinkatFlags};

    let components = private_relative_components(relative)?;
    let (file_name, parents) = components
        .split_last()
        .ok_or_else(|| std::io::Error::other("private relative path must name a file"))?;
    let mut directory = root.try_clone()?;
    for component in parents {
        directory = open_private_child_directory_unix(&directory, component)?;
    }
    let descriptor = openat(
        &directory,
        *file_name,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
        // Permission bits fit both macOS's u16 and Linux's u32 mode_t.
        Mode::from_bits_truncate((mode & 0o7777).try_into().map_err(std::io::Error::other)?),
    )?;
    let mut file = File::from(descriptor);
    let operation = file
        .write_all(contents)
        .and_then(|()| file.sync_all())
        .and_then(|()| sync_private_directory_unix(&directory));
    if let Err(error) = operation {
        drop(file);
        let _ = unlinkat(&directory, *file_name, UnlinkatFlags::NoRemoveDir);
        return Err(error);
    }
    Ok(())
}

#[cfg(unix)]
fn validate_private_directory_owner(uid: u32, effective_uid: u32) -> Result<(), std::io::Error> {
    if uid != effective_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "private directory must be owned by the effective user",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn validate_private_directory_mode(mode: u32) -> Result<(), std::io::Error> {
    if mode & 0o022 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "private directory must not be group or world writable",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn validate_private_directory_parent(
    parent: &fs::Metadata,
    child_uid: Option<u32>,
    effective_uid: u32,
) -> Result<(), std::io::Error> {
    use std::os::unix::fs::MetadataExt;

    let parent_uid = parent.uid();
    let parent_mode = parent.mode();
    if parent_uid != effective_uid && parent_uid != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "private directory ancestry must be owned by the effective user or root",
        ));
    }
    if parent_mode & 0o022 != 0 {
        if parent_mode & 0o1000 == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "private directory ancestry must not be group or world writable unless sticky",
            ));
        }
        if child_uid.is_some_and(|uid| uid != effective_uid && uid != 0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "private directory entry in sticky ancestry must be owned by the effective user or root",
            ));
        }
    }
    Ok(())
}

pub(super) fn write_private_file_atomically(path: &Path, contents: &[u8]) -> Result<(), CliError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .ok_or_else(|| CliError::cli_other_error("private file path must name a file"))?;
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        file_name.to_string_lossy(),
        uuid::Uuid::now_v7()
    ));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o600);
    }
    let mut staged = options.open(&temporary)?;
    if let Err(error) = staged.write_all(contents).and_then(|()| staged.sync_all()) {
        drop(staged);
        let _ = fs::remove_file(&temporary);
        return Err(CliError::Io(error));
    }
    drop(staged);
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(CliError::Io(error));
    }
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn durable_admission_kernel_identity_path(path: &Path) -> Result<PathBuf, CliError> {
    sibling_path(path, ".kernel.pub", "durable admission database")
}

fn sibling_path(path: &Path, suffix: &str, label: &str) -> Result<PathBuf, CliError> {
    let file_name = path
        .file_name()
        .ok_or_else(|| CliError::cli_other_error(format!("{label} path must name a file")))?;
    let mut sibling_name = file_name.to_os_string();
    sibling_name.push(suffix);
    Ok(path.with_file_name(sibling_name))
}

fn database_paths_alias(left: &Path, right: &Path) -> Result<bool, CliError> {
    if left == right {
        return Ok(true);
    }
    let left_metadata = optional_metadata(left)?;
    let right_metadata = optional_metadata(right)?;
    #[cfg(unix)]
    if let (Some(left), Some(right)) = (&left_metadata, &right_metadata) {
        use std::os::unix::fs::MetadataExt;

        if left.dev() == right.dev() && left.ino() == right.ino() {
            return Ok(true);
        }
    }
    #[cfg(not(unix))]
    let _ = (&left_metadata, &right_metadata);
    Ok(resolve_database_path(left)? == resolve_database_path(right)?)
}

fn optional_metadata(path: &Path) -> Result<Option<fs::Metadata>, CliError> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(CliError::Io(error)),
    }
}

fn resolve_database_path(path: &Path) -> Result<PathBuf, CliError> {
    resolve_database_path_inner(path, 0)
}

fn resolve_database_path_inner(path: &Path, symlink_depth: usize) -> Result<PathBuf, CliError> {
    const MAX_SYMLINK_DEPTH: usize = 40;

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let normalized = normalize_path(&absolute);
    let components = normalized.components().collect::<Vec<_>>();
    let mut resolved = PathBuf::new();

    for (index, component) in components.iter().enumerate() {
        match component {
            Component::Prefix(_) | Component::RootDir => resolved.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(_) => {
                let candidate = resolved.join(component.as_os_str());
                match fs::symlink_metadata(&candidate) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        if symlink_depth >= MAX_SYMLINK_DEPTH {
                            return Err(CliError::cli_other_error(
                                "database path exceeds the supported symlink depth",
                            ));
                        }
                        let target = fs::read_link(&candidate)?;
                        let mut redirected = if target.is_absolute() {
                            target
                        } else {
                            resolved.join(target)
                        };
                        for remaining in components.iter().skip(index + 1) {
                            redirected.push(remaining.as_os_str());
                        }
                        return resolve_database_path_inner(&redirected, symlink_depth + 1);
                    }
                    Ok(_) => resolved.push(component.as_os_str()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        resolved.push(component.as_os_str());
                        for remaining in components.iter().skip(index + 1) {
                            resolved.push(remaining.as_os_str());
                        }
                        return Ok(normalize_path(&resolved));
                    }
                    Err(error) => return Err(CliError::Io(error)),
                }
            }
        }
    }

    match fs::canonicalize(&resolved) {
        Ok(canonical) => Ok(canonical),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(resolved),
        Err(error) => Err(CliError::Io(error)),
    }
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn bind_durable_admission_kernel_identity(
    database_path: &Path,
    public_key: &PublicKey,
) -> Result<(), CliError> {
    let identity_path = durable_admission_kernel_identity_path(database_path)?;
    let expected = public_key.to_text();
    match std::fs::read_to_string(&identity_path) {
        Ok(stored) if stored == expected => Ok(()),
        Ok(_) => Err(CliError::cli_other_error(
            "durable admission database is bound to a different kernel Receipt key".to_string(),
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write_durable_admission_kernel_identity(&identity_path, &expected)
        }
        Err(error) => Err(CliError::Io(error)),
    }
}

/// The binding holds the Receipt key's exact pk1. text, no newline.
fn write_durable_admission_kernel_identity(path: &Path, key_text: &str) -> Result<(), CliError> {
    write_private_file_atomically(path, key_text.as_bytes())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// Returns one fixed installation for every identity path.
    struct FixedBindings(Arc<chio_kernel::KernelAuthorities>);

    impl DurableAuthorityBindings for FixedBindings {
        fn load_bound_authorities(
            &self,
            _identity_path: &Path,
        ) -> Result<
            (u64, Arc<chio_kernel::KernelAuthorities>),
            chio_kernel::admission_operation::AdmissionOperationStoreError,
        > {
            Ok((1, self.0.clone()))
        }
    }

    #[cfg(unix)]
    #[test]
    fn unchecked_relocation_validates_identity_before_any_import_mutation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let temp = private_tempdir()?;
        let original = temp.path().join("original");
        fs::create_dir(&original)?;
        fs::set_permissions(&original, fs::Permissions::from_mode(0o700))?;
        let database = original.join("authority.db");
        let receipt = crate::test_keys::durable_kernel_keypair();
        let receipt_key = receipt.public_key();
        drop(DurableAdmissionRuntime::open(&database, &receipt_key)?);
        let inputs = crate::kernel_builder::tests::inputs(receipt)?;
        let bindings: Arc<dyn DurableAuthorityBindings> =
            Arc::new(FixedBindings(inputs.authorities.clone()));
        let originals = chio_kernel::test_support::RetainedTestOrigins::new();
        let custody = || DurableAdmissionCustody::file_backed(bindings.clone(), originals.clone());
        let kernel = dpop_authority_tests::kernel_from_inputs(
            inputs,
            Arc::new(chio_security_types::clock::SystemClock),
        )?;
        DurableAdmissionRuntime::export_relocation(&database, &kernel, custody())?;
        let copy_identity = |copied: &Path| -> Result<(), CliError> {
            fs::copy(
                durable_admission_kernel_identity_path(&database)?,
                durable_admission_kernel_identity_path(copied)?,
            )?;
            Ok(())
        };
        for variant in ["missing", "directory", "symlink", "broad", "malformed"] {
            let destination = temp.path().join(variant);
            fs::create_dir(&destination)?;
            fs::set_permissions(&destination, fs::Permissions::from_mode(0o700))?;
            let copied = destination.join("authority.db");
            fs::copy(&database, &copied)?;
            // The Receipt identity binding travels with the database; a
            // missing, replaced or unsafe binding refuses the import.
            let binding = durable_admission_kernel_identity_path(&copied)?;
            match variant {
                "missing" => {}
                "directory" => fs::create_dir(&binding)?,
                "symlink" => symlink(durable_admission_kernel_identity_path(&database)?, &binding)?,
                "broad" | "malformed" => {
                    copy_identity(&copied)?;
                    if variant == "broad" {
                        fs::set_permissions(&binding, fs::Permissions::from_mode(0o644))?;
                    } else {
                        fs::write(&binding, b"bad binding")?;
                    }
                }
                _ => unreachable!(),
            }
            let before = fs::read(&copied)?;
            let refused =
                match DurableAdmissionRuntime::import_relocation(&copied, &kernel, custody()) {
                    Ok(_) => return Err(format!("{variant} relocation was accepted").into()),
                    Err(error) => error,
                };
            let expected = match variant {
                "missing" => None,
                "directory" | "symlink" => Some("authority seed must be a regular file"),
                "broad" => Some("authority seed must be singly linked with mode 0600 or stricter"),
                _ => Some("durable admission requires the enrolled Receipt identity"),
            };
            match expected {
                None => assert!(
                    matches!(&refused, CliError::Io(error) if error.kind() == std::io::ErrorKind::NotFound),
                    "{variant}: {refused}"
                ),
                Some(message) => assert!(
                    refused.to_string().contains(message),
                    "{variant}: {refused}"
                ),
            }
            assert!(fs::read(&copied)? == before, "{variant} mutated authority");
            assert!(
                !durable_admission_lock_root(&copied)?.exists(),
                "{variant} created locks"
            );
        }
        for variant in ["missing-database", "directory-database", "symlink-database"] {
            let destination = temp.path().join(variant);
            fs::create_dir(&destination)?;
            fs::set_permissions(&destination, fs::Permissions::from_mode(0o700))?;
            let copied = destination.join("authority.db");
            copy_identity(&copied)?;
            match variant {
                "missing-database" => {}
                "directory-database" => fs::create_dir(&copied)?,
                "symlink-database" => symlink(&database, &copied)?,
                _ => unreachable!(),
            }
            let original_bytes = fs::read(&database)?;
            match DurableAdmissionRuntime::import_relocation(&copied, &kernel, custody()) {
                Ok(_) => return Err(format!("{variant} relocation was accepted").into()),
                Err(CliError::Io(error)) if variant == "missing-database" => {
                    assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{variant}")
                }
                Err(error) => assert!(
                    variant != "missing-database"
                        && error
                            .to_string()
                            .contains("relocated authority must be a regular file"),
                    "{variant}: {error}"
                ),
            }
            assert!(fs::read(&database)? == original_bytes);
            assert!(!durable_admission_lock_root(&copied)?.exists());
        }
        let destination = temp.path().join("valid");
        fs::create_dir(&destination)?;
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o700))?;
        let copied = destination.join("authority.db");
        fs::copy(&database, &copied)?;
        copy_identity(&copied)?;
        let imported = DurableAdmissionRuntime::import_relocation(&copied, &kernel, custody())?;
        assert_eq!(
            DurableAdmissionRuntime::import_relocation(&copied, &kernel, custody())?,
            imported
        );
        drop(DurableAdmissionRuntime::open(&copied, &receipt_key)?);
        Ok(())
    }

    #[test]
    fn durable_admission_rejects_split_local_participant_databases() -> Result<(), CliError> {
        let revocations = Path::new("revocations.sqlite3");
        let budget = Path::new("budget.sqlite3");

        for (revocation_database, budget_database) in [
            (Some(revocations), None),
            (None, Some(budget)),
            (Some(revocations), Some(budget)),
        ] {
            let Err(error) = validate_durable_admission_participant_paths(
                DurableAdmissionMode::SideEffecting,
                None,
                revocation_database,
                budget_database,
            ) else {
                return Err(CliError::cli_other_error(
                    "split local participant databases were accepted",
                ));
            };
            assert!(error
                .to_string()
                .contains("durable admission authority owns revocation and budget state"));
        }
        Ok(())
    }

    #[test]
    fn durable_admission_rejects_local_participants_with_remote_authority() -> Result<(), CliError>
    {
        let Err(error) = validate_durable_admission_participant_paths(
            DurableAdmissionMode::Monetary,
            Some("http://127.0.0.1:8080"),
            Some(Path::new("revocations.sqlite3")),
            None,
        ) else {
            return Err(CliError::cli_other_error(
                "remote authority accepted a local participant database",
            ));
        };
        assert!(error
            .to_string()
            .contains("--control-url cannot be combined with --revocation-db or --budget-db"));
        Ok(())
    }

    #[test]
    fn participant_path_validation_is_inactive_when_durable_admission_is_off(
    ) -> Result<(), CliError> {
        validate_durable_admission_participant_paths(
            DurableAdmissionMode::Off,
            None,
            Some(Path::new("revocations.sqlite3")),
            Some(Path::new("budget.sqlite3")),
        )
    }

    #[test]
    fn database_path_validation_rejects_hard_link_aliases() -> Result<(), CliError> {
        let directory = private_tempdir()?;
        let first = directory.path().join("first.sqlite3");
        let second = directory.path().join("second.sqlite3");
        fs::write(&first, [])?;
        fs::hard_link(&first, &second)?;

        let Err(error) = validate_distinct_database_paths(&[
            ("first database", first.as_path()),
            ("second database", second.as_path()),
        ]) else {
            return Err(CliError::cli_other_error(
                "hard-linked databases were treated as distinct",
            ));
        };
        assert!(error
            .to_string()
            .contains("first database must not alias second database"));
        Ok(())
    }

    #[test]
    fn database_path_validation_rejects_dangling_symlink_aliases() -> Result<(), CliError> {
        use std::os::unix::fs::symlink;

        let directory = private_tempdir()?;
        let target = directory.path().join("target.sqlite3");
        let alias = directory.path().join("alias.sqlite3");
        symlink(&target, &alias)?;

        let Err(error) = validate_distinct_database_paths(&[
            ("target database", target.as_path()),
            ("alias database", alias.as_path()),
        ]) else {
            return Err(CliError::cli_other_error(
                "dangling database symlink was treated as distinct",
            ));
        };
        assert!(error
            .to_string()
            .contains("target database must not alias alias database"));
        Ok(())
    }

    #[test]
    fn database_path_validation_rejects_dangling_parent_symlink_aliases() -> Result<(), CliError> {
        use std::os::unix::fs::symlink;

        let directory = private_tempdir()?;
        let target_directory = directory.path().join("target");
        let alias_directory = directory.path().join("alias");
        symlink(&target_directory, &alias_directory)?;
        let target = target_directory.join("state.sqlite3");
        let alias = alias_directory.join("state.sqlite3");

        let Err(error) = validate_distinct_database_paths(&[
            ("target database", target.as_path()),
            ("alias database", alias.as_path()),
        ]) else {
            return Err(CliError::cli_other_error(
                "databases below a dangling symlink were treated as distinct",
            ));
        };
        assert!(error
            .to_string()
            .contains("target database must not alias alias database"));
        Ok(())
    }

    #[test]
    fn private_directory_rejects_symlink_without_chmod_target() -> Result<(), CliError> {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let directory = tempfile::tempdir()?;
        let target = directory.path().join("attacker-selected");
        let alias = directory.path().join("authority.locks");
        fs::create_dir(&target)?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
        symlink(&target, &alias)?;

        let Err(error) = create_private_directory(&alias) else {
            return Err(CliError::cli_other_error(
                "a symlinked private-directory path was accepted",
            ));
        };
        assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o777, 0o755);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn private_directory_rejects_a_parent_writable_by_other_users() -> Result<(), CliError> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let insecure_parent = directory.path().join("shared");
        fs::create_dir(&insecure_parent)?;
        fs::set_permissions(&insecure_parent, fs::Permissions::from_mode(0o777))?;

        let Err(error) = create_private_directory(&insecure_parent.join("authority.locks")) else {
            return Err(CliError::cli_other_error(
                "an attacker-writable parent was accepted",
            ));
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error
            .to_string()
            .contains("must not be group or world writable unless sticky"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn private_directory_rejects_an_attacker_writable_ancestor() -> Result<(), CliError> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let insecure_ancestor = directory.path().join("shared");
        let secure_parent = insecure_ancestor.join("victim");
        fs::create_dir(&insecure_ancestor)?;
        fs::set_permissions(&insecure_ancestor, fs::Permissions::from_mode(0o777))?;
        fs::create_dir(&secure_parent)?;
        fs::set_permissions(&secure_parent, fs::Permissions::from_mode(0o700))?;

        let Err(error) = create_private_directory(&secure_parent.join("authority.locks")) else {
            return Err(CliError::cli_other_error(
                "an attacker-writable ancestor was accepted",
            ));
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error
            .to_string()
            .contains("must not be group or world writable unless sticky"));
        Ok(())
    }

    fn private_directory_test_root() -> Result<tempfile::TempDir, CliError> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        Ok(directory)
    }

    #[test]
    fn ensured_private_directory_is_created_with_private_permissions() -> Result<(), CliError> {
        use std::os::unix::fs::PermissionsExt;

        let directory = private_directory_test_root()?;
        let target = directory.path().join("project");

        ensure_private_directory(&target)?;

        assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o777, 0o700);
        Ok(())
    }

    #[test]
    fn ensured_private_directory_preserves_safe_existing_permissions() -> Result<(), CliError> {
        use std::os::unix::fs::PermissionsExt;

        let directory = private_directory_test_root()?;
        let target = directory.path().join("project");
        fs::create_dir(&target)?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;

        ensure_private_directory(&target)?;

        assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o777, 0o755);
        Ok(())
    }

    #[test]
    fn ensured_private_directory_rejects_and_preserves_writable_target() -> Result<(), CliError> {
        use std::os::unix::fs::PermissionsExt;

        let directory = private_directory_test_root()?;
        let target = directory.path().join("project");
        fs::create_dir(&target)?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o775))?;

        let Err(error) = ensure_private_directory(&target) else {
            return Err(CliError::cli_other_error(
                "a group-writable private directory was accepted",
            ));
        };

        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error
            .to_string()
            .contains("must not be group or world writable"));
        assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o777, 0o775);
        Ok(())
    }

    #[test]
    fn ensured_private_directory_rejects_final_symlink_with_trailing_slash() -> Result<(), CliError>
    {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let directory = private_directory_test_root()?;
        let target = directory.path().join("attacker-selected");
        let alias = directory.path().join("project");
        fs::create_dir(&target)?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
        symlink(&target, &alias)?;
        let trailing_slash = PathBuf::from(format!("{}/", alias.display()));

        let Err(error) = ensure_private_directory(&trailing_slash) else {
            return Err(CliError::cli_other_error(
                "a trailing slash made a final symlink safe",
            ));
        };

        assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o777, 0o755);
        Ok(())
    }

    #[test]
    fn ensured_private_directory_resolves_parent_components() -> Result<(), CliError> {
        use std::os::unix::fs::PermissionsExt;

        // The lock root derived from a relative database path such as
        // `../state/session.sqlite3` keeps its parent component once joined
        // with the working directory.
        let directory = private_directory_test_root()?;
        let state = directory.path().join("state");
        let bin = directory.path().join("bin");
        fs::create_dir(&bin)?;
        fs::create_dir(&state)?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700))?;
        let traversed = durable_admission_lock_root(
            &directory
                .path()
                .join("bin")
                .join("..")
                .join("state")
                .join("session.sqlite3"),
        )?;

        ensure_private_directory(&traversed)?;

        let created = state.join("session.sqlite3.locks");
        assert!(created.is_dir(), "{} is not a directory", created.display());
        assert_eq!(fs::metadata(&created)?.permissions().mode() & 0o777, 0o700);
        Ok(())
    }

    /// Requires a platform with a traversal-only or search-only open mode; see
    /// `ANCESTOR_ACCESS_MODE`.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "illumos",
        target_os = "solaris",
    ))]
    #[test]
    fn ensured_private_directory_traverses_execute_only_ancestors() -> Result<(), CliError> {
        use std::os::unix::fs::PermissionsExt;

        let directory = private_directory_test_root()?;
        let ancestor = directory.path().join("execute-only");
        let target = ancestor.join("project");
        fs::create_dir(&ancestor)?;
        fs::create_dir(&target)?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;
        // Traversable but not readable: ordinary path resolution walks it.
        fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o311))?;

        let walked = ensure_private_directory(&target);
        fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o700))?;
        walked?;

        assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o777, 0o700);
        Ok(())
    }

    #[test]
    fn ensured_private_directory_rejects_intermediate_symlink() -> Result<(), CliError> {
        use std::os::unix::fs::symlink;

        let directory = private_directory_test_root()?;
        let target_parent = directory.path().join("attacker-selected");
        let alias_parent = directory.path().join("alias");
        fs::create_dir(&target_parent)?;
        fs::create_dir(target_parent.join("project"))?;
        symlink(&target_parent, &alias_parent)?;

        if ensure_private_directory(&alias_parent.join("project")).is_ok() {
            return Err(CliError::cli_other_error(
                "an intermediate symlink was accepted",
            ));
        }
        Ok(())
    }

    #[test]
    fn ensured_private_directory_rejects_unsafe_ancestor() -> Result<(), CliError> {
        use std::os::unix::fs::PermissionsExt;

        let directory = private_directory_test_root()?;
        let insecure_ancestor = directory.path().join("shared");
        let target = insecure_ancestor.join("project");
        fs::create_dir(&insecure_ancestor)?;
        fs::set_permissions(&insecure_ancestor, fs::Permissions::from_mode(0o777))?;
        fs::create_dir(&target)?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;

        let Err(error) = ensure_private_directory(&target) else {
            return Err(CliError::cli_other_error(
                "a nonsticky writable ancestor was accepted",
            ));
        };

        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error
            .to_string()
            .contains("must not be group or world writable unless sticky"));
        assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o777, 0o755);
        Ok(())
    }

    #[test]
    fn prepared_directory_rejects_symlink_before_parent_component() -> Result<(), CliError> {
        use std::os::unix::fs::symlink;

        let directory = private_directory_test_root()?;
        let working = directory.path().join("working");
        let outside = directory.path().join("outside");
        fs::create_dir(&working)?;
        fs::create_dir(&outside)?;
        symlink(&outside, working.join("link"))?;
        let lexical_target = working.join("project");
        let redirected_target = directory.path().join("project");

        let error = prepare_private_directory(&working.join("link").join("..").join("project"))
            .err()
            .ok_or_else(|| {
                CliError::cli_other_error("private directory walk followed a symlink before ..")
            })?;

        assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(!lexical_target.exists());
        assert!(!redirected_target.exists());
        assert!(!outside.join("proof.txt").exists());
        Ok(())
    }

    #[test]
    fn prepared_directory_resolves_nested_parent_components() -> Result<(), CliError> {
        use std::os::unix::fs::PermissionsExt;

        let directory = private_directory_test_root()?;
        let first = directory.path().join("first");
        let second = first.join("second");
        let target = fs::canonicalize(directory.path())?.join("state");
        fs::create_dir(&first)?;
        fs::create_dir(&second)?;
        fs::set_permissions(&first, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&second, fs::Permissions::from_mode(0o700))?;

        let prepared = prepare_private_directory(&second.join("..").join("..").join("state"))?;

        assert_eq!(prepared.path(), target);
        assert!(target.is_dir());
        assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o777, 0o700);
        Ok(())
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
    ))]
    #[test]
    fn prepared_directory_traverses_search_only_ancestor() -> Result<(), CliError> {
        use nix::fcntl::OFlag;
        use std::os::unix::fs::PermissionsExt;

        let flags = private_directory_traversal_flags_unix();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(flags.contains(OFlag::O_PATH));
        #[cfg(any(target_vendor = "apple", target_os = "freebsd", target_os = "netbsd",))]
        assert!(flags.contains(OFlag::O_SEARCH));
        let directory = private_directory_test_root()?;
        let search_only = directory.path().join("search-only");
        let target = search_only.join("project");
        fs::create_dir(&search_only)?;
        fs::create_dir(&target)?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
        fs::set_permissions(&search_only, fs::Permissions::from_mode(0o100))?;

        let prepared = prepare_private_directory(&target);
        fs::set_permissions(&search_only, fs::Permissions::from_mode(0o700))?;
        let prepared = prepared?;

        assert!(prepared.is_empty()?);
        Ok(())
    }

    #[test]
    fn prepared_directory_operations_remain_bound_after_path_replacement() -> Result<(), CliError> {
        use std::os::unix::fs::DirBuilderExt;
        use std::os::unix::fs::PermissionsExt;

        let directory = private_directory_test_root()?;
        let target = directory.path().join("project");
        let pinned = directory.path().join("pinned-project");
        let prepared = prepare_private_directory(&target)?;
        prepared.validate_path_identity()?;
        fs::rename(&target, &pinned)?;
        fs::create_dir(&target)?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;

        let Err(identity_error) = prepared.validate_path_identity() else {
            return Err(CliError::cli_other_error(
                "replacement path retained the pinned directory identity",
            ));
        };
        assert_eq!(identity_error.kind(), std::io::ErrorKind::InvalidData);

        assert!(prepared.is_empty()?);
        prepared.create_dir_all(Path::new("src/bin"))?;
        prepared.write_new(Path::new("src/bin/demo.rs"), b"fn main() {}\n")?;
        prepared.write_new_secret(Path::new("worker.json"), b"private connection")?;
        assert_eq!(fs::read(pinned.join("worker.json"))?, b"private connection");
        assert_eq!(
            fs::metadata(pinned.join("worker.json"))?
                .permissions()
                .mode()
                & 0o077,
            0
        );
        let mut reference_builder = fs::DirBuilder::new();
        reference_builder.mode(0o755);
        reference_builder.create(pinned.join("reference"))?;

        assert_eq!(fs::read(pinned.join("src/bin/demo.rs"))?, b"fn main() {}\n");
        assert_eq!(
            fs::metadata(pinned.join("src"))?.permissions().mode() & 0o777,
            fs::metadata(pinned.join("reference"))?.permissions().mode() & 0o777,
            "guard-created scaffold directories must preserve ordinary 0755 creation modes"
        );
        assert!(fs::read_dir(&target)?.next().is_none());
        Ok(())
    }

    #[test]
    fn prepared_directory_write_new_never_overwrites_entries() -> Result<(), CliError> {
        use std::os::unix::fs::symlink;
        use std::os::unix::fs::PermissionsExt;

        let directory = private_directory_test_root()?;
        let target = directory.path().join("project");
        let outside = directory.path().join("outside.txt");
        let prepared = prepare_private_directory(&target)?;
        prepared.write_new(Path::new("Cargo.toml"), b"first")?;
        fs::write(target.join("reference.txt"), b"reference")?;

        assert_eq!(
            fs::metadata(target.join("Cargo.toml"))?
                .permissions()
                .mode()
                & 0o777,
            fs::metadata(target.join("reference.txt"))?
                .permissions()
                .mode()
                & 0o777,
            "guard writes must preserve normal fs::write creation permissions"
        );

        let overwrite = prepared.write_new(Path::new("Cargo.toml"), b"second");
        assert!(overwrite.is_err());
        assert_eq!(fs::read(target.join("Cargo.toml"))?, b"first");

        fs::write(&outside, b"outside")?;
        symlink(&outside, target.join("README.md"))?;
        let redirected = prepared.write_new(Path::new("README.md"), b"redirected");
        assert!(redirected.is_err());
        assert!(prepared
            .write_new_secret(Path::new("README.md"), b"secret")
            .is_err());
        assert_eq!(fs::read(&outside)?, b"outside");
        Ok(())
    }

    #[test]
    fn private_directory_owner_must_match_effective_user() -> Result<(), CliError> {
        let effective_uid = nix::unistd::geteuid().as_raw();
        let foreign_uid = if effective_uid == 0 { 1 } else { 0 };

        let Err(error) = validate_private_directory_owner(foreign_uid, effective_uid) else {
            return Err(CliError::cli_other_error(
                "foreign private-directory ownership was accepted",
            ));
        };

        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error
            .to_string()
            .contains("must be owned by the effective user"));
        Ok(())
    }
}

#[cfg(all(test, windows))]
mod windows_authority_tests {
    use super::*;

    #[test]
    fn durable_admission_rejects_windows_without_creating_state() -> Result<(), CliError> {
        let directory = tempfile::tempdir()?;
        let state_parent = directory.path().join("state");
        let database = state_parent.join("admission.sqlite3");
        let lock_root = durable_admission_lock_root(&database)?;
        let kernel_identity = durable_admission_kernel_identity_path(&database)?;

        let receipt = crate::test_keys::public_key(61);
        let Err(error) = DurableAdmissionRuntime::open(&database, &receipt) else {
            return Err(CliError::cli_other_error(
                "Windows durable admission unexpectedly opened",
            ));
        };

        assert!(error
            .to_string()
            .contains("sqlite authority serving requires Unix file identity and positioned I/O"));
        assert!(!state_parent.exists());
        assert!(!database.exists());
        assert!(!lock_root.exists());
        assert!(!kernel_identity.exists());
        Ok(())
    }
}
