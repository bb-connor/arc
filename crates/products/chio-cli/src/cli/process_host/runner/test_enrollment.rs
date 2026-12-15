//! One independent test enrollment for initialization, restarts and journal
//! verification, shared by the runner's container and journal tests.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use chio_control_plane::SeedBinding;
use chio_core::crypto::{AuthorityRole, PublicKey};
use chio_kernel::receipt_store::ReceiptTrustSource;
use chio_process::{ContainerLaunchRecord, SignedContainerLaunchRecord};

use super::super::state::Host;

/// The kernel's fresh role seed files, the Receipt trust that pins its
/// Receipt key, and the operator-provisioned process identities.
pub(super) struct Enrollment {
    pub(super) trust: ReceiptTrustSource,
    pub(super) kernel_roles: crate::KernelRoleSeedFiles,
    pin: PublicKey,
    keys: tempfile::TempDir,
}

impl Enrollment {
    pub(super) fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let keys = tempfile::tempdir()?;
        let kernel_roles = crate::KernelRoleSeedFiles::fresh_for_tests(keys.path());
        let pin = kernel_roles.receipt_key.clone().ok_or("receipt key")?;
        let trust = chio_control_plane::test_keys::receipt_trust(std::slice::from_ref(&pin))
            .map_err(|error| -> Box<dyn std::error::Error> { error })?;
        Ok(Self {
            trust,
            kernel_roles,
            pin,
            keys,
        })
    }

    /// A private state directory for `init`.
    pub(super) fn provision(&self, state: &Path) -> Result<(), Box<dyn std::error::Error>> {
        DirBuilder::new().mode(0o700).create(state)?;
        assert_eq!(fs::metadata(state)?.permissions().mode() & 0o777, 0o700);
        Ok(())
    }

    /// A fresh role seed file named `name` for a process identity or the
    /// host's Manifest signer.
    pub(super) fn seed_file(
        &self,
        name: &str,
        role: AuthorityRole,
    ) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let path = self.keys.path().join(format!("{name}.seed"));
        chio_keyring::write_new_seed_file(&path, SeedBinding::Role(role))?;
        Ok(path)
    }

    pub(super) fn launch_records(
        &self,
        state: &Path,
    ) -> Result<Vec<ContainerLaunchRecord>, Box<dyn std::error::Error>> {
        // Keep the host lease for the read. Only the preselected Receipt
        // key may verify the journal, even after the host is reopened.
        let _host = Host::open(state, true, &self.trust, &self.kernel_roles)?;
        let db = rusqlite::Connection::open(state.join("runner.db"))?;
        let mut statement = db.prepare(
            "SELECT attempt,record FROM run_container_launches WHERE process='root' ORDER BY attempt",
        )?;
        let mut records = Vec::new();
        for row in statement.query_map([], |row| {
            Ok((row.get::<_, u32>(0)?, row.get::<_, String>(1)?))
        })? {
            let (attempt, encoded) = row?;
            let signed: SignedContainerLaunchRecord = serde_json::from_str(&encoded)?;
            assert_eq!(signed.signer, self.pin.id());
            let record = signed.verify(&self.pin)?;
            assert_eq!(record.process_id, "root");
            assert_eq!(record.attempt, attempt);
            records.push(record.clone());
        }
        Ok(records)
    }
}
