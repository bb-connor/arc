use std::ffi::OsString;
use std::sync::Arc;

use super::{error, CliError};
use chio_core_types::crypto::{AuthorityRole, KeyId, PublicKey, PUBLIC_KEY_TEXT_LEN};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};

pub(super) const SEED: &str = "authority.db.kernel.seed";
const BINDING: &str = "authority.db.kernel.pub";
pub(super) const LOCK: &str = "host.lock";

fn check_initial(entries: impl Iterator<Item = std::io::Result<OsString>>) -> Result<(), CliError> {
    let mut seed = false;
    let mut binding = false;
    let mut lock = false;
    for name in entries {
        match name?.to_str() {
            Some(SEED) if !seed => seed = true,
            Some(BINDING) if !binding => binding = true,
            Some(LOCK) if !lock => lock = true,
            _ => return Err(error("unexpected entry in host initialization directory")),
        }
    }
    if !seed || !binding {
        return Err(error(
            "initialization requires preprovisioned Receipt custody",
        ));
    }
    Ok(())
}

fn check_pair(
    selected: &TrustedKernelKeys,
    pin: &PublicKey,
    binding: &[u8],
) -> Result<(), CliError> {
    if binding.len() != PUBLIC_KEY_TEXT_LEN
        || binding != pin.to_text().as_bytes()
        || !selected
            .keys()
            .any(|key| key.id() == pin.id() && key.as_bytes() == pin.as_bytes())
    {
        return Err(error(
            "host Receipt files do not match the independent enrollment",
        ));
    }
    Ok(())
}

// Retain only public identity and the exact publication, never the seed.
// Reopening the two corroborating files cannot enroll a replacement key.
pub(crate) struct ReceiptEnrollment {
    pub(super) trust: ReceiptTrustSource,
    selected: Arc<TrustedKernelKeys>,
    pin: PublicKey,
}

type Identity = (PublicKey, zeroize::Zeroizing<Vec<u8>>);

impl ReceiptEnrollment {
    fn select(
        trust: &ReceiptTrustSource,
        read: impl FnOnce() -> Result<Identity, CliError>,
    ) -> Result<Self, CliError> {
        let selected = trust.snapshot().map_err(error)?;
        let (pin, binding) = read()?;
        check_pair(&selected, &pin, &binding)?;
        trust.require_current(&selected).map_err(error)?;
        Ok(Self {
            trust: trust.clone(),
            selected,
            pin,
        })
    }

    fn recheck(&self, read: impl FnOnce() -> Result<Identity, CliError>) -> Result<(), CliError> {
        self.trust.require_current(&self.selected).map_err(error)?;
        let (pin, binding) = read()?;
        check_pair(&self.selected, &pin, &binding)?;
        self.require_key(Some(pin.id()))?;
        if self.pin.as_bytes() != pin.as_bytes() {
            return Err(error("host Receipt key changed during startup"));
        }
        self.trust.require_current(&self.selected).map_err(error)
    }

    pub(super) fn require_key(&self, installed: Option<KeyId>) -> Result<(), CliError> {
        if installed != Some(self.pin.id()) {
            return Err(error(
                "installed Receipt signer differs from the selected host",
            ));
        }
        self.trust.require_current(&self.selected).map_err(error)
    }

    pub(in super::super) fn hold_publication(&self) -> Result<impl Drop + '_, CliError> {
        self.trust.hold_current(&self.selected).map_err(error)
    }
}

use chio_control_plane::{
    load_role_seed, read_private_signing_custody, PreparedPrivateDirectory, SeedBinding,
};

fn read_identity(
    directory: &PreparedPrivateDirectory,
    initializing: bool,
) -> Result<Identity, CliError> {
    directory.validate_path_identity()?;
    let path = directory.path();
    let pin =
        load_role_seed(&path.join(SEED), SeedBinding::Role(AuthorityRole::Receipt))?.public_key();
    let binding = read_private_signing_custody(&path.join(BINDING), PUBLIC_KEY_TEXT_LEN)?;
    if initializing {
        check_initial(std::fs::read_dir(path)?.map(|entry| entry.map(|entry| entry.file_name())))?;
    }
    directory.validate_path_identity()?;
    Ok((pin, binding))
}

impl ReceiptEnrollment {
    pub(super) fn open(
        directory: &PreparedPrivateDirectory,
        initializing: bool,
        trust: &ReceiptTrustSource,
    ) -> Result<Self, CliError> {
        Self::select(trust, || read_identity(directory, initializing))
    }

    pub(in super::super) fn require_files(
        &self,
        directory: &PreparedPrivateDirectory,
        initializing: bool,
    ) -> Result<(), CliError> {
        self.recheck(|| read_identity(directory, initializing))
    }

    /// The selection made before acquiring the host lock. An owned signer
    /// must never take a fresh snapshot, even when it contains the same keys.
    #[cfg(target_os = "linux")]
    pub(super) fn selected(&self) -> &Arc<TrustedKernelKeys> {
        &self.selected
    }

    pub(in super::super) fn key_id(&self) -> KeyId {
        self.pin.id()
    }
}

#[cfg(test)]
#[path = "enrollment/tests.rs"]
mod tests;
