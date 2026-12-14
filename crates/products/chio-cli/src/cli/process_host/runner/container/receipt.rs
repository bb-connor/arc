use chio_core::crypto::PublicKey;
use chio_kernel::receipt_store::ReceiptTrustSource;
use chio_process::{ContainerLaunchRecord, SignedContainerLaunchRecord};

use super::super::super::state::{Host, HostReceiptSigner};
use crate::CliError;

/// Keep the launch path restricted to the host's typed launch operation.
pub(super) struct LaunchReceiptAuthority(HostReceiptSigner);

impl LaunchReceiptAuthority {
    pub(super) fn load(host: &Host, trust: &ReceiptTrustSource) -> Result<Self, CliError> {
        host.require_receipt_source(trust)?;
        let signer = host.receipt_signer()?;
        host.require_receipt_source(trust)?;
        Ok(Self(signer))
    }

    pub(super) fn require_current(&self) -> Result<(), CliError> {
        self.0.require_current()
    }

    /// Hold only across the synchronous journal write.
    pub(super) fn hold_current(&self) -> Result<impl Drop + '_, CliError> {
        self.0.hold_current()
    }

    pub(super) fn pin(&self) -> &PublicKey {
        self.0.pin()
    }

    pub(super) fn sign(
        &self,
        record: ContainerLaunchRecord,
    ) -> Result<SignedContainerLaunchRecord, CliError> {
        self.0.sign_launch(record)
    }
}
