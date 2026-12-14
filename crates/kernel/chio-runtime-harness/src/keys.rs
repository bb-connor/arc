//! Role keys for one runtime loopback run.
//!
//! The buyer and vendor DSSE keys and each vendor's Receipt key come from the
//! caller's loopback role seeds, so the live receipts and envelopes bind the
//! same holders as the proof package. Every other role holder is generated
//! fresh for the run: the kernel's Capability, Dispatch and Checkpoint slots,
//! the OperatorConfig authority that signs the runtime trust bundle and the
//! treaty epoch, both kernels' FederationIdentity handshake keys, and the
//! capability subject.

use std::sync::Arc;

use chio_attest_loopback::LoopbackRoleSeeds;
use chio_core::crypto::{AuthorityRole, Keypair, PublicKey, RoleSigner, Signer as _};

use crate::RuntimeLoopbackError;

/// The role holders one loopback step uses.
pub(crate) struct LoopbackStepKeys {
    /// Seeded vendor Receipt key: the host kernel's Receipt slot.
    pub(crate) vendor_receipt: RoleSigner,
    /// Seeded vendor DSSE key: the host kernel's ExemptDsse slot.
    pub(crate) vendor_dsse: RoleSigner,
    /// Seeded buyer DSSE key: the origin kernel's bilateral co-signer.
    pub(crate) buyer_dsse: RoleSigner,
    pub(crate) capability: RoleSigner,
    pub(crate) dispatch: RoleSigner,
    pub(crate) checkpoint: RoleSigner,
    /// Signs the runtime verifier trust bundle and the treaty epoch.
    pub(crate) operator: RoleSigner,
    pub(crate) buyer_identity: RoleSigner,
    pub(crate) vendor_identity: RoleSigner,
    /// The capability subject. Only its public key is used.
    pub(crate) agent: PublicKey,
}

fn generated(role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::generate()))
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
            vendor_receipt: seeded(seeds.vendor_receipt_signer(step_index))?,
            vendor_dsse: seeded(seeds.vendor_dsse_signer(step_index))?,
            buyer_dsse: seeds.buyer_dsse_signer(),
            capability: generated(AuthorityRole::Capability),
            dispatch: generated(AuthorityRole::Dispatch),
            checkpoint: generated(AuthorityRole::Checkpoint),
            operator: generated(AuthorityRole::OperatorConfig),
            buyer_identity: generated(AuthorityRole::FederationIdentity),
            vendor_identity: generated(AuthorityRole::FederationIdentity),
            agent: Keypair::generate().public_key(),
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
