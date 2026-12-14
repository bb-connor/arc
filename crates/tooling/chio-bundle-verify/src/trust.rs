//! Loading the verifier-owned trust file.

use std::io::Read;
use std::path::Path;

use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver};
use chio_core_types::root_authority::{PinnedKernel, VerifierTrust, MAX_VERIFIER_TRUST_BYTES};

use crate::error::BundleVerifyError;

/// Read and load a `chio.verifier-trust.v1` file. An unreadable file is
/// unclassified; a file that fails [`VerifierTrust::load`] is invalid trust.
pub fn read_trust_file(path: &Path) -> Result<VerifierTrust, BundleVerifyError> {
    let file = std::fs::File::open(path).map_err(|error| {
        BundleVerifyError::io(format!(
            "cannot open trust file {}: {error}",
            path.display()
        ))
    })?;
    let bound = u64::try_from(MAX_VERIFIER_TRUST_BYTES)
        .ok()
        .and_then(|bound| bound.checked_add(1))
        .unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.take(bound).read_to_end(&mut bytes).map_err(|error| {
        BundleVerifyError::io(format!(
            "cannot read trust file {}: {error}",
            path.display()
        ))
    })?;
    if bytes.len() > MAX_VERIFIER_TRUST_BYTES {
        return Err(BundleVerifyError::trust_invalid(
            "verifier trust file exceeds its byte limit",
        ));
    }
    VerifierTrust::load(&bytes).map_err(|error| BundleVerifyError::trust_invalid(error.to_string()))
}

/// The trust file's pinned kernels as a resolver: each kernel's Receipt key
/// and, if any, its Checkpoint key. No key is trusted in two roles.
pub struct PinnedKernels {
    kernels: Vec<PinnedKernel>,
    keys: DisjointRoleKeys,
}

impl PinnedKernels {
    pub fn from_trust(trust: &VerifierTrust) -> Result<Self, BundleVerifyError> {
        trust
            .validate()
            .map_err(|error| BundleVerifyError::trust_invalid(error.to_string()))?;
        let kernels = trust.kernels.clone();
        let pins = kernels.iter().flat_map(|kernel| {
            std::iter::once((AuthorityRole::Receipt, kernel.receipt.clone())).chain(
                kernel
                    .checkpoint
                    .iter()
                    .map(|key| (AuthorityRole::Checkpoint, key.clone())),
            )
        });
        let keys = DisjointRoleKeys::from_pins(pins)
            .map_err(|error| BundleVerifyError::trust_invalid(error.to_string()))?;
        Ok(Self { kernels, keys })
    }

    #[must_use]
    pub fn kernels(&self) -> &[PinnedKernel] {
        &self.kernels
    }

    /// Whether one pinned kernel holds both `receipt` (Receipt) and
    /// `checkpoint` (Checkpoint).
    #[must_use]
    pub fn same_kernel(&self, receipt: &KeyId, checkpoint: &KeyId) -> bool {
        self.kernels.iter().any(|kernel| {
            kernel.receipt.id() == *receipt
                && kernel
                    .checkpoint
                    .as_ref()
                    .is_some_and(|key| key.id() == *checkpoint)
        })
    }
}

impl RoleKeyResolver for PinnedKernels {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        self.keys.resolve(role, id)
    }
}
