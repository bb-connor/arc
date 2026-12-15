//! A remote store cannot supply its own original caller authority.
use super::*;
use chio_core_types::crypto::{AuthorityRole, KeyId, PUBLIC_KEY_TEXT_LEN};
use chio_keyring::seed_file::SeedBinding;
use chio_store_sqlite::tool_outcome_store::SqliteToolOutcomeStore;

#[cfg(test)]
#[path = "identity_tests.rs"]
mod identity_tests;

fn invalid_identity() -> CliError {
    CliError::cli_other_error("durable admission requires the enrolled Receipt identity")
}

fn verify_file_receipt_identity(
    receipt: &PublicKey,
    installed: &PublicKey,
    installed_id: Option<KeyId>,
    binding: &[u8],
) -> Result<(), CliError> {
    if installed_id != Some(receipt.id())
        || installed.id() != receipt.id()
        || installed.as_bytes() != receipt.as_bytes()
        || binding != receipt.to_text().as_bytes()
    {
        return Err(invalid_identity());
    }
    Ok(())
}

/// The two files corroborate a separately authenticated slot. Neither file
/// selects a signer, provisions the installation or authorizes a replacement.
pub(super) fn require_file_receipt_identity(
    path: &Path,
    slots: &chio_kernel::KernelAuthorities,
) -> Result<(), CliError> {
    let receipt = crate::signing_custody::load_role_seed(
        &durable_admission_kernel_seed_path(path)?,
        SeedBinding::Role(AuthorityRole::Receipt),
    )?
    .public_key();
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
        &receipt,
        &installed,
        slots.key_id(AuthorityRole::Receipt),
        binding.as_slice(),
    )
}

// A historical reader must never bootstrap an identity from a remote row
// or provision one on a missing path. Both files must already be bound.
fn load_bound_identity(identity_path: &Path) -> Result<Keypair, CliError> {
    let seed = durable_admission_kernel_seed_path(identity_path)?;
    let key = crate::load_existing_authority_keypair(&seed)?;
    let binding = durable_admission_kernel_identity_path(identity_path)?;
    let expected = format!("{}\n", key.public_key().id().to_hex());
    let actual = crate::read_private_signing_custody(&binding, expected.len())?;
    if actual.as_slice() != expected.as_bytes() {
        return Err(CliError::cli_other_error(
            "original caller history requires the bound durable identity",
        ));
    }
    Ok(key)
}

impl DurableAdmissionRuntime {
    /// Open a remote profile without a source of original caller returns.
    /// Detached caller reports will be refused.
    ///
    /// # Errors
    /// Returns an error if the identity or authority cannot be opened.
    pub fn open_remote(
        identity_path: &Path,
        control_url: &str,
        control_internal_url: &str,
        control_token: &str,
    ) -> Result<Self, CliError> {
        Self::open_remote_configured(
            identity_path,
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
        control_url: &str,
        control_internal_url: &str,
        control_token: &str,
        history: &SqliteAuthorityStore,
    ) -> Result<Self, CliError> {
        Self::open_remote_configured(
            identity_path,
            control_url,
            control_internal_url,
            control_token,
            Some(history.tool_outcome_store()),
        )
    }

    fn open_remote_configured(
        identity_path: &Path,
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
        let kernel_keypair = if original_returns.is_some() {
            load_bound_identity(identity_path)?
        } else {
            let key = load_or_create_authority_keypair(&durable_admission_kernel_seed_path(
                identity_path,
            )?)?;
            bind_durable_admission_kernel_identity(identity_path, &key.public_key())?;
            key
        };
        Self::from_remote(
            control_url,
            control_internal_url,
            control_token,
            kernel_keypair,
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
        let seed = durable_admission_kernel_seed_path(&path)?;
        let binding = durable_admission_kernel_identity_path(&path)?;
        assert!(load_bound_identity(&path).is_err());
        assert!(!seed.try_exists()? && !binding.try_exists()?);

        let original = Keypair::generate();
        crate::write_authority_seed_file(&seed, &original)?;
        assert!(load_bound_identity(&path).is_err());
        assert!(!binding.try_exists()?);
        let other = Keypair::generate().public_key().id().to_hex();
        write_durable_admission_kernel_identity(&binding, &other)?;
        assert!(load_bound_identity(&path).is_err());
        assert_eq!(fs::read_to_string(&binding)?, format!("{other}\n"));

        write_durable_admission_kernel_identity(&binding, &original.public_key().id().to_hex())?;
        let loaded = load_bound_identity(&path)?;
        assert_eq!(
            loaded.public_key().as_bytes(),
            original.public_key().as_bytes()
        );
        fs::remove_file(&seed)?;
        assert!(load_bound_identity(&path).is_err());
        assert!(!seed.try_exists()?);
        Ok(())
    }
}
