use std::sync::Arc;

use chio_control_plane::{load_role_seed, SeedBinding};
use chio_core::crypto::{AuthorityRole, PublicKey, RoleSigner, Signer};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use chio_kernel::ChioKernel;
use chio_process::{ContainerLaunchRecord, SignedContainerLaunchRecord};
use chio_store_sqlite::SqliteReceiptStore;

use super::super::super::state::{error, Host};
use crate::CliError;

/// One launch uses the original host and the exact Receipt trust publication
/// selected before opening the seed. A replacement with identical keys expires it.
pub(super) struct LaunchReceiptAuthority {
    signer: RoleSigner,
    pin: PublicKey,
    selected: Arc<TrustedKernelKeys>,
    trust: ReceiptTrustSource,
    kernel: Arc<ChioKernel>,
    receipts: Arc<SqliteReceiptStore>,
}

fn unavailable() -> CliError {
    error("container launch requires the current enrolled Receipt signer")
}

impl LaunchReceiptAuthority {
    pub(super) fn load(host: &Host, trust: &ReceiptTrustSource) -> Result<Self, CliError> {
        let selected = trust.snapshot().map_err(error)?;
        let id = host
            .kernel
            .key_id(AuthorityRole::Receipt)
            .ok_or_else(unavailable)?;
        let pin = selected
            .keys()
            .find(|key| key.id() == id)
            .cloned()
            .ok_or_else(unavailable)?;

        host.receipts.require_current_receipt_trust(&selected)?;
        trust.require_current(&selected).map_err(error)?;
        let directory = &host.lease.directory;
        directory.validate_path_identity()?;
        let path = directory.path().join("authority.db.kernel.seed");
        let seed = load_role_seed(&path, SeedBinding::Role(AuthorityRole::Receipt))?;
        directory.validate_path_identity()?;
        let signer = seed.role_signer(AuthorityRole::Receipt)?;
        let authority = Self {
            signer,
            pin,
            selected,
            trust: trust.clone(),
            kernel: Arc::clone(&host.kernel),
            receipts: Arc::clone(&host.receipts),
        };
        authority.require_current()?;
        Ok(authority)
    }

    pub(super) fn require_current(&self) -> Result<(), CliError> {
        if self.signer.role() != AuthorityRole::Receipt {
            return Err(unavailable());
        }
        let key = self.signer.public_key().map_err(|_| unavailable())?;
        if key.id() != self.pin.id()
            || key.as_bytes() != self.pin.as_bytes()
            || self.kernel.key_id(AuthorityRole::Receipt) != Some(self.pin.id())
        {
            return Err(unavailable());
        }
        self.receipts
            .require_current_receipt_trust(&self.selected)?;
        self.trust.require_current(&self.selected).map_err(error)
    }

    /// Hold the exact Receipt publication only for the synchronous
    /// `ContainerWriter::launch_recorded` call. Drop the guard before callbacks,
    /// trust rechecks, worker release or any await. Reentry can deadlock a
    /// waiting publisher.
    pub(super) fn hold_current(&self) -> Result<impl Drop + '_, CliError> {
        self.require_current()?;
        self.trust.hold_current(&self.selected).map_err(error)
    }

    /// Verification material only. Callers check freshness around use.
    pub(super) fn pin(&self) -> &PublicKey {
        &self.pin
    }

    pub(super) fn sign(
        &self,
        record: ContainerLaunchRecord,
    ) -> Result<SignedContainerLaunchRecord, CliError> {
        self.require_current()?;
        let signed =
            SignedContainerLaunchRecord::sign(record, &self.signer, &self.pin).map_err(error)?;
        signed.verify(&self.pin).map_err(error)?;
        self.require_current()?;
        Ok(signed)
    }
}
