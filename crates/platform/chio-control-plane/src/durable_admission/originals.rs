//! A remote store cannot supply its own original caller authority.
use super::*;
use chio_core_types::crypto::{AuthorityRole, KeyId, PUBLIC_KEY_TEXT_LEN};
use chio_store_sqlite::tool_outcome_store::SqliteToolOutcomeStore;

#[cfg(test)]
#[path = "identity_tests.rs"]
mod identity_tests;

fn invalid_identity() -> CliError {
    CliError::cli_other_error("durable admission requires the enrolled Receipt identity")
}

fn verify_file_receipt_identity(
    installed: &PublicKey,
    installed_id: Option<KeyId>,
    binding: &[u8],
) -> Result<(), CliError> {
    if installed_id != Some(installed.id()) || binding != installed.to_text().as_bytes() {
        return Err(invalid_identity());
    }
    Ok(())
}

/// The binding file corroborates a separately authenticated slot. It never
/// selects a signer, provisions the installation or authorizes a replacement.
pub(super) fn require_file_receipt_identity(
    path: &Path,
    slots: &chio_kernel::KernelAuthorities,
) -> Result<(), CliError> {
    let binding = crate::read_private_signing_custody(
        &durable_admission_kernel_identity_path(path)?,
        PUBLIC_KEY_TEXT_LEN,
    )?;
    let installed = slots
        .receipt()
        .map_err(|_| invalid_identity())?
        .public_key()
        .map_err(|_| invalid_identity())?;
    verify_file_receipt_identity(
        &installed,
        slots.key_id(AuthorityRole::Receipt),
        binding.as_slice(),
    )
}

// A historical reader must never bootstrap an identity from a remote row
// or provision one on a missing path. The binding must already name `receipt`.
fn require_bound_identity(identity_path: &Path, receipt: &PublicKey) -> Result<(), CliError> {
    let binding = durable_admission_kernel_identity_path(identity_path)?;
    let expected = receipt.to_text();
    let actual = crate::read_private_signing_custody(&binding, expected.len())?;
    if actual.as_slice() != expected.as_bytes() {
        return Err(unbound_identity());
    }
    Ok(())
}

fn unbound_identity() -> CliError {
    CliError::cli_other_error("original caller history requires the bound durable identity")
}

impl DurableAdmissionRuntime {
    /// Open a remote profile without a source of original caller returns.
    /// Detached caller reports will be refused.
    ///
    /// # Errors
    /// Returns an error if the identity or authority cannot be opened.
    pub fn open_remote(
        identity_path: &Path,
        receipt: &PublicKey,
        control_url: &str,
        control_internal_url: &str,
        control_token: &str,
    ) -> Result<Self, CliError> {
        Self::open_remote_configured(
            identity_path,
            receipt,
            control_url,
            control_internal_url,
            control_token,
            None,
        )
    }

    /// Consult an independently enrolled, already open serving owner for
    /// signed caller returns. Its retained history is used only for reads.
    /// The remote authority still owns all mutations and its original fence.
    ///
    /// # Errors
    /// Returns an error if the identity or authority cannot be opened.
    pub fn open_remote_with_caller_history(
        identity_path: &Path,
        receipt: &PublicKey,
        control_url: &str,
        control_internal_url: &str,
        control_token: &str,
        history: &SqliteAuthorityStore,
    ) -> Result<Self, CliError> {
        Self::open_remote_configured(
            identity_path,
            receipt,
            control_url,
            control_internal_url,
            control_token,
            Some(history.tool_outcome_store()),
        )
    }

    fn open_remote_configured(
        identity_path: &Path,
        receipt: &PublicKey,
        control_url: &str,
        control_internal_url: &str,
        control_token: &str,
        original_returns: Option<SqliteToolOutcomeStore>,
    ) -> Result<Self, CliError> {
        if identity_path
            .to_str()
            .is_some_and(chio_store_sqlite::is_in_memory_sqlite_path)
        {
            return Err(CliError::cli_other_error(
                "refusing to persist durable admission identity beside an in-memory database"
                    .to_owned(),
            ));
        }
        if original_returns.is_some() {
            require_bound_identity(identity_path, receipt)?;
        } else {
            bind_durable_admission_kernel_identity(identity_path, receipt)?;
        }
        Self::from_remote(
            control_url,
            control_internal_url,
            control_token,
            receipt.clone(),
            None,
            original_returns,
        )
    }
}

impl<Bootstrap> DurableAdmissionRuntime<Bootstrap> {
    pub(super) fn from_remote(
        control_url: &str,
        control_internal_url: &str,
        control_token: &str,
        bootstrap: Bootstrap,
        enrolled: Option<Arc<EnrolledAdmission>>,
        original_returns: Option<SqliteToolOutcomeStore>,
    ) -> Result<Self, CliError> {
        let stores =
            crate::trust_control::service_runtime::remote_admission::build_remote_admission_stores(
                control_url,
                control_internal_url,
                control_token,
                enrolled.clone(),
                original_returns,
            )?;
        let revocations = Arc::from(
            crate::trust_control::service_runtime::remote_stores::build_remote_revocation_store(
                control_url,
                control_token,
            )?,
        );
        Ok(Self {
            payload_maintenance: Arc::new(payload_maintenance::PayloadMaintenanceOwner::default()),
            operations: stores.operations,
            outcomes: stores.outcomes,
            budget: stores.budget,
            revocations,
            local_authority: None,
            local_operations: None,
            local_budget: None,
            local_revocations: None,
            fence: stores.fence,
            bootstrap,
            enrolled,
            stop: StopControl::process_local(),
            _stop_store: None,
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn historical_reader_never_creates_or_repairs_an_identity(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let temp = private_tempdir()?;
        let path = temp.path().join("remote.db");
        let binding = durable_admission_kernel_identity_path(&path)?;
        let original = crate::test_keys::public_key(61);
        let missing = |result: Result<(), CliError>| matches!(result, Err(CliError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound);
        let unbound = |result: Result<(), CliError>| matches!(result, Err(error) if error.to_string() == unbound_identity().to_string());
        assert!(missing(require_bound_identity(&path, &original)));
        assert!(!binding.try_exists()?);

        let other = crate::test_keys::public_key(62).to_text();
        write_durable_admission_kernel_identity(&binding, &other)?;
        assert!(unbound(require_bound_identity(&path, &original)));
        assert_eq!(fs::read_to_string(&binding)?, other);

        write_durable_admission_kernel_identity(&binding, &original.to_text())?;
        require_bound_identity(&path, &original)?;
        fs::remove_file(&binding)?;
        assert!(missing(require_bound_identity(&path, &original)));
        assert!(!binding.try_exists()?);
        Ok(())
    }
}
