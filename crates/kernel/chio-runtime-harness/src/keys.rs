//! Role keys for one runtime loopback run.
//!
//! The buyer and vendor DSSE keys and each vendor's Receipt key come from the
//! caller's loopback role seeds, so the live receipts and envelopes bind the
//! same holders as the proof package. Every other role holder is generated
//! fresh for the run: the kernel's Capability, Dispatch and Checkpoint slots,
//! the OperatorConfig authority that signs the runtime trust bundle and the
//! treaty epoch, both kernels' FederationIdentity handshake keys, the
//! capability subject and the governance authority.

use std::sync::Arc;

use chio_attest_loopback::LoopbackRoleSeeds;
use chio_core::crypto::{AuthorityRole, Keypair, PublicKey, RoleSigner, Signer};

use crate::RuntimeLoopbackError;

/// The role holders one loopback step uses. A holder is shared, so a slot
/// that takes its signer by value gets one from [`owned`].
pub(crate) struct LoopbackStepKeys {
    /// Seeded vendor Receipt key: the host kernel's Receipt slot.
    pub(crate) vendor_receipt: Arc<RoleSigner>,
    /// Seeded vendor DSSE key: the host kernel's ExemptDsse slot.
    pub(crate) vendor_dsse: Arc<RoleSigner>,
    /// Seeded buyer DSSE key: the origin kernel's bilateral co-signer.
    pub(crate) buyer_dsse: Arc<RoleSigner>,
    pub(crate) capability: Arc<RoleSigner>,
    pub(crate) dispatch: Arc<RoleSigner>,
    pub(crate) checkpoint: Arc<RoleSigner>,
    /// Signs the runtime verifier trust bundle and the treaty epoch.
    pub(crate) operator: Arc<RoleSigner>,
    pub(crate) buyer_identity: Arc<RoleSigner>,
    pub(crate) vendor_identity: Arc<RoleSigner>,
    /// The capability subject. Only its public key is used.
    pub(crate) agent: PublicKey,
    /// The governance authority whose receipt a destructive step's treaty
    /// DSSE references. Only its key id is used.
    pub(crate) governance: PublicKey,
}

fn generated(role: AuthorityRole) -> Arc<RoleSigner> {
    Arc::new(RoleSigner::new(role, Arc::new(Keypair::generate())))
}

/// A signer for the holder's key under the holder's role, for a slot that
/// owns its signer.
pub(crate) fn owned(holder: &Arc<RoleSigner>) -> RoleSigner {
    let shared: Arc<dyn Signer> = holder.clone();
    RoleSigner::new(holder.role(), shared)
}

impl LoopbackStepKeys {
    pub(crate) fn new(
        seeds: &LoopbackRoleSeeds,
        step_index: usize,
    ) -> Result<Self, RuntimeLoopbackError> {
        let seeded = |result: Result<RoleSigner, chio_attest_loopback::ChioPackageError>| {
            result.map_err(|error| {
                RuntimeLoopbackError::message(format!(
                    "Chio runtime loopback role seeds for step {step_index}: {error}"
                ))
            })
        };
        Ok(Self {
            vendor_receipt: Arc::new(seeded(seeds.vendor_receipt_signer(step_index))?),
            vendor_dsse: Arc::new(seeded(seeds.vendor_dsse_signer(step_index))?),
            buyer_dsse: Arc::new(seeds.buyer_dsse_signer()),
            capability: generated(AuthorityRole::Capability),
            dispatch: generated(AuthorityRole::Dispatch),
            checkpoint: generated(AuthorityRole::Checkpoint),
            operator: generated(AuthorityRole::OperatorConfig),
            buyer_identity: generated(AuthorityRole::FederationIdentity),
            vendor_identity: generated(AuthorityRole::FederationIdentity),
            agent: Keypair::generate().public_key(),
            governance: Keypair::generate().public_key(),
        })
    }

    /// Keys for every step of a run, generated before the shared receipt
    /// store opens so it can pin each step's Receipt and Capability keys.
    pub(crate) fn for_run(
        seeds: &LoopbackRoleSeeds,
        steps: usize,
    ) -> Result<Vec<Self>, RuntimeLoopbackError> {
        (0..steps).map(|index| Self::new(seeds, index)).collect()
    }
}

/// The public key a role signer selects.
pub(crate) fn public_key(signer: &RoleSigner) -> Result<PublicKey, RuntimeLoopbackError> {
    signer.public_key().map_err(|error| {
        RuntimeLoopbackError::message(format!(
            "Chio runtime loopback {:?} key: {error}",
            signer.role()
        ))
    })
}
