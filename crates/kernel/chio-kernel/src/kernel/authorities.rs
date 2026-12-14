//! Immutable signing slots for one kernel authority snapshot.
//!
//! Installation reads each configured signer identity once. Build the
//! resolver from the same slots and policy before publishing the snapshot.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use chio_core_types::crypto::{
    AuthorityRole, KeyId, PublicKey, RoleSigner, Signer, SigningMessage, SigningOutcome,
};
use chio_kernel_core::{
    CheckpointSigner, NativeCleanupSigner, NativeReceiptSigner, ReceiptSigner, ReceiptSigningError,
};

use super::effect_obligation::cancellation::{FaultAttempt, ReturnAttempt};
use super::evaluation::receipt_permit::NativeAllowPermit;
use super::kernel_drop_guard::CleanupFault;

mod federation;
mod frozen;
mod issuance;
pub(crate) mod lease;
mod lineage;
pub(crate) mod publication;
mod seeds;
mod session_anchor;
mod snapshot;
pub use frozen::{FrozenSignerIdentityV1, FrozenSignerMismatch};
pub use issuance::{CapabilityIssuerLease, CapabilityIssuerView};
pub use seeds::{AuthoritySeedSource, LocalRootSeed, SeedSourceError};
pub use snapshot::KernelAuthoritySnapshot;

#[cfg(test)]
mod tests;

/// The three mandatory slots plus a closed set of deployment requirements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityProfile {
    Local,
    Checkpointing,
    FindingMarket,
    Federated,
    CheckpointingFindingMarket,
    CheckpointingFederated,
    FindingMarketFederated,
    All,
}

impl AuthorityProfile {
    /// Whether installation requires this slot. A supplied optional slot is
    /// always checked, even when the profile does not require it.
    #[must_use]
    pub fn requires(self, role: AuthorityRole) -> bool {
        match role {
            AuthorityRole::Receipt | AuthorityRole::Dispatch | AuthorityRole::Capability => true,
            AuthorityRole::Checkpoint => matches!(
                self,
                Self::Checkpointing
                    | Self::CheckpointingFindingMarket
                    | Self::CheckpointingFederated
                    | Self::All
            ),
            AuthorityRole::FindingPool => matches!(
                self,
                Self::FindingMarket
                    | Self::CheckpointingFindingMarket
                    | Self::FindingMarketFederated
                    | Self::All
            ),
            AuthorityRole::ExemptDsse => matches!(
                self,
                Self::Federated
                    | Self::CheckpointingFederated
                    | Self::FindingMarketFederated
                    | Self::All
            ),
            _ => false,
        }
    }
}

/// Operator-supplied signers. Installation never generates missing keys.
pub struct KernelAuthoritiesSpec {
    pub receipt: RoleSigner,
    pub dispatch: RoleSigner,
    pub capability: RoleSigner,
    pub checkpoint: Option<RoleSigner>,
    pub finding_pool: Option<RoleSigner>,
    pub exempt_dsse: Option<RoleSigner>,
}

/// Installation errors retain the affected roles without exposing signer
/// details, backend errors or seed material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KernelAuthoritiesError {
    #[error("slot {slot} received a signer for {role}")]
    SlotRoleMismatch {
        slot: AuthorityRole,
        role: AuthorityRole,
    },
    #[error("one key is assigned to both {first} and {second}")]
    KeyInTwoRoles {
        first: AuthorityRole,
        second: AuthorityRole,
    },
    #[error("signer unavailable for {role}")]
    SignerUnavailable { role: AuthorityRole },
    #[error("required signing slot missing for {role}")]
    MissingSlot { role: AuthorityRole },
    #[error("required seed missing for {role}")]
    MissingSeed { role: AuthorityRole },
    #[error("seed source unavailable for {role}")]
    SeedSource { role: AuthorityRole },
    #[error("own {role} key appears in the capability issuer trust set")]
    OwnKeyInTrustSet { role: AuthorityRole },
    #[error("invalid kernel resolver keys")]
    InvalidResolverKeys,
    #[error("kernel authority generation exhausted")]
    GenerationExhausted,
    #[error("invalid scope root or issuer is not currently authorized")]
    InvalidIssuerRoot,
}

// A RoleSigner checks its backend's current identity. Also bind the outcome
// to the identity installed in this snapshot, even if the backend rotated
// consistently between installation and signing.
struct FrozenSigner {
    backend: RoleSigner,
    key: PublicKey,
}

impl Signer for FrozenSigner {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        Ok(self.key.clone())
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        let outcome = self.backend.sign(message)?;
        if outcome.public_key != self.key || outcome.public_key.as_bytes() != self.key.as_bytes() {
            return Err(chio_core_types::Error::SignerKeyMismatch);
        }
        Ok(outcome)
    }
}

/// Follows the installed snapshot, so a background checkpoint writer signs
/// each batch with the Checkpoint slot current at that batch, never with a
/// signer captured when the store was attached.
pub(in crate::kernel) struct CurrentCheckpointSigner {
    authorities: Arc<arc_swap::ArcSwap<KernelAuthoritySnapshot>>,
}

impl CurrentCheckpointSigner {
    pub(in crate::kernel) fn role_signer(
        authorities: Arc<arc_swap::ArcSwap<KernelAuthoritySnapshot>>,
    ) -> RoleSigner {
        RoleSigner::new(AuthorityRole::Checkpoint, Arc::new(Self { authorities }))
    }
}

fn unresolved_checkpoint() -> chio_core_types::Error {
    chio_core_types::Error::UnresolvedSigner {
        role: AuthorityRole::Checkpoint,
    }
}

impl Signer for CurrentCheckpointSigner {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        let snapshot = self.authorities.load();
        let slot = snapshot.authorities().checkpoint.as_ref();
        slot.map(|slot| slot.key.clone())
            .ok_or_else(unresolved_checkpoint)
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        let snapshot = self.authorities.load();
        let slot = snapshot.authorities().checkpoint.as_ref();
        slot.ok_or_else(unresolved_checkpoint)?.signer.sign(message)
    }
}

struct Slot {
    signer: RoleSigner,
    key: PublicKey,
    id: KeyId,
}

impl Slot {
    fn install(
        backend: RoleSigner,
        assigned: &mut BTreeMap<KeyId, AuthorityRole>,
    ) -> Result<Self, KernelAuthoritiesError> {
        let role = backend.role();
        let key = backend
            .public_key()
            .map_err(|_| KernelAuthoritiesError::SignerUnavailable { role })?;
        let id = key.id();
        if let Some(first) = assigned.insert(id, role) {
            return Err(KernelAuthoritiesError::KeyInTwoRoles {
                first,
                second: role,
            });
        }
        let frozen = FrozenSigner {
            backend,
            key: key.clone(),
        };
        Ok(Self {
            signer: RoleSigner::new(role, Arc::new(frozen)),
            key,
            id,
        })
    }
}

/// Role-disjoint signers and their frozen public identities.
pub struct KernelAuthorities {
    receipt: Slot,
    dispatch: Slot,
    capability: Slot,
    checkpoint: Option<Slot>,
    finding_pool: Option<Slot>,
    exempt_dsse: Option<Slot>,
    federation_peers: BTreeMap<String, federation::EnrolledPeer>,
}

impl KernelAuthorities {
    /// Validate slot presence and role before touching any backend. The
    /// resolver separately checks issuer trust and verify-only collisions.
    pub fn new(
        spec: KernelAuthoritiesSpec,
        profile: AuthorityProfile,
    ) -> Result<Self, KernelAuthoritiesError> {
        for (slot, supplied) in [
            (AuthorityRole::Receipt, Some(&spec.receipt)),
            (AuthorityRole::Dispatch, Some(&spec.dispatch)),
            (AuthorityRole::Capability, Some(&spec.capability)),
            (AuthorityRole::Checkpoint, spec.checkpoint.as_ref()),
            (AuthorityRole::FindingPool, spec.finding_pool.as_ref()),
            (AuthorityRole::ExemptDsse, spec.exempt_dsse.as_ref()),
        ] {
            match supplied {
                Some(signer) if signer.role() != slot => {
                    return Err(KernelAuthoritiesError::SlotRoleMismatch {
                        slot,
                        role: signer.role(),
                    });
                }
                None if profile.requires(slot) => {
                    return Err(KernelAuthoritiesError::MissingSlot { role: slot });
                }
                _ => {}
            }
        }

        let mut assigned = BTreeMap::new();
        let mut install = |signer| Slot::install(signer, &mut assigned);
        Ok(Self {
            receipt: install(spec.receipt)?,
            dispatch: install(spec.dispatch)?,
            capability: install(spec.capability)?,
            checkpoint: spec.checkpoint.map(&mut install).transpose()?,
            finding_pool: spec.finding_pool.map(&mut install).transpose()?,
            exempt_dsse: spec.exempt_dsse.map(install).transpose()?,
            federation_peers: BTreeMap::new(),
        })
    }

    /// Borrow the portable receipt signer without reading the backend.
    pub fn receipt(&self) -> Result<ReceiptSigner<'_>, KernelAuthoritiesError> {
        ReceiptSigner::new(&self.receipt.signer).map_err(|_| {
            KernelAuthoritiesError::SlotRoleMismatch {
                slot: AuthorityRole::Receipt,
                role: self.receipt.signer.role(),
            }
        })
    }

    /// The role backend stays private. Only the native grant owner can
    /// supply the one-use permit for this signer.
    pub(in crate::kernel) fn native_receipt(
        &self,
    ) -> Result<NativeReceiptSigner<'_, NativeAllowPermit>, ReceiptSigningError> {
        NativeReceiptSigner::new(&self.receipt.signer, NativeAllowPermit::project)
    }

    /// The original classified dispatch alone can supply this attempt.
    pub(in crate::kernel) fn sign_governed_terminal(
        &self,
        attempt: super::active_response_coordinator::GovernedTerminalAttempt<'_>,
    ) -> Result<chio_core_types::receipt::body::ChioReceipt, ReceiptSigningError> {
        use super::active_response_coordinator::GovernedTerminalAttempt;

        if !attempt.belongs_to(self) {
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        chio_kernel_core::receipts::GovernedTerminalSigner::new(
            &self.receipt.signer,
            GovernedTerminalAttempt::project,
        )?
        .sign(attempt)
    }

    /// The original classified cancellation alone can supply this attempt.
    pub(in crate::kernel) fn sign_governed_compensation(
        &self,
        attempt: super::active_response_coordinator::GovernedCompensationAttempt<'_>,
    ) -> Result<chio_core_types::receipt::body::ChioReceipt, ReceiptSigningError> {
        use super::active_response_coordinator::GovernedCompensationAttempt;

        if !attempt.belongs_to(self) {
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        chio_kernel_core::receipts::GovernedCompensationSigner::new(
            &self.receipt.signer,
            GovernedCompensationAttempt::project,
        )?
        .sign(attempt)
    }

    /// Only the original durable finalizer can consume this slot. Even
    /// another installation with the same public key is not its owner.
    pub(in crate::kernel) fn sign_durable_terminal(
        &self,
        attempt: super::admission_coordinator::DurableTerminalAttempt<'_>,
    ) -> Result<chio_core_types::receipt::body::ChioReceipt, ReceiptSigningError> {
        use super::admission_coordinator::DurableTerminalAttempt;

        if !attempt.belongs_to(self) {
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        chio_kernel_core::DurableTerminalSigner::new(
            &self.receipt.signer,
            DurableTerminalAttempt::project,
        )?
        .sign(attempt)
    }

    /// A fault comes from a failed release on the original request. The
    /// guard cannot access the Receipt backend or authorize a decision.
    pub(in crate::kernel) fn cleanup_receipt<'a>(
        &self,
    ) -> Result<NativeCleanupSigner<'_, 'a, CleanupFault<'a>>, ReceiptSigningError> {
        NativeCleanupSigner::for_native_match(&self.receipt.signer, CleanupFault::project)
    }

    /// Project one fault attempt from the retained ordinary dispatch.
    pub(in crate::kernel) fn cancellation_receipt<'a>(
        &self,
    ) -> Result<
        chio_kernel_core::NativeCancellationSigner<'_, 'a, FaultAttempt<'a>>,
        ReceiptSigningError,
    > {
        chio_kernel_core::NativeCancellationSigner::new(&self.receipt.signer, FaultAttempt::project)
    }

    /// A live return can only consume the dispatch owner's classified attempt.
    pub(in crate::kernel) fn returned_cancellation_receipt<'a>(
        &self,
    ) -> Result<
        chio_kernel_core::NativeCancellationReturnSigner<'_, 'a, ReturnAttempt<'a>>,
        ReceiptSigningError,
    > {
        chio_kernel_core::NativeCancellationReturnSigner::new(
            &self.receipt.signer,
            ReturnAttempt::project,
        )
    }

    /// Only a reserved child can reach the nested receipt schema. Keep
    /// the underlying role signer inside the installed authority set.
    pub(in crate::kernel) fn sign_child_receipt(
        &self,
        attempt: super::nested_flow_bridge::child::ChildAttempt<'_>,
    ) -> Result<crate::ChildRequestReceipt, crate::KernelError> {
        let body = attempt.project(&self.receipt.key)?;
        crate::ChildRequestReceipt::sign(body, &self.receipt.signer)
            .map_err(|error| crate::KernelError::ReceiptSigningFailed(error.to_string()))
    }

    /// Borrow the portable checkpoint signer when this slot is installed.
    pub fn checkpoint(&self) -> Result<Option<CheckpointSigner<'_>>, KernelAuthoritiesError> {
        self.checkpoint
            .as_ref()
            .map(|slot| {
                CheckpointSigner::new(&slot.signer).map_err(|_| {
                    KernelAuthoritiesError::SlotRoleMismatch {
                        slot: AuthorityRole::Checkpoint,
                        role: slot.signer.role(),
                    }
                })
            })
            .transpose()
    }

    /// The Checkpoint slot for a caller that must issue a checkpoint now.
    pub(in crate::kernel) fn require_checkpoint(
        &self,
    ) -> Result<CheckpointSigner<'_>, KernelAuthoritiesError> {
        self.checkpoint()?
            .ok_or(KernelAuthoritiesError::MissingSlot {
                role: AuthorityRole::Checkpoint,
            })
    }

    #[must_use]
    pub fn dispatch(&self) -> &RoleSigner {
        &self.dispatch.signer
    }

    #[must_use]
    pub fn capability(&self) -> &RoleSigner {
        &self.capability.signer
    }

    #[must_use]
    pub fn finding_pool(&self) -> Option<&RoleSigner> {
        self.finding_pool.as_ref().map(|slot| &slot.signer)
    }

    #[must_use]
    pub fn exempt_dsse(&self) -> Option<&RoleSigner> {
        self.exempt_dsse.as_ref().map(|slot| &slot.signer)
    }

    fn slots(&self) -> impl Iterator<Item = &Slot> {
        [
            Some(&self.receipt),
            Some(&self.dispatch),
            Some(&self.capability),
            self.checkpoint.as_ref(),
            self.finding_pool.as_ref(),
            self.exempt_dsse.as_ref(),
        ]
        .into_iter()
        .flatten()
    }

    /// The identity frozen at installation, or none for an uninstalled role.
    #[must_use]
    pub fn key_id(&self, role: AuthorityRole) -> Option<KeyId> {
        self.slots()
            .find(|slot| slot.signer.role() == role)
            .map(|slot| slot.id)
    }

    /// Build this snapshot's resolver without querying a signer again.
    pub(crate) fn slot_keys(&self) -> impl Iterator<Item = (AuthorityRole, &PublicKey)> + '_ {
        self.slots().map(|slot| (slot.signer.role(), &slot.key))
    }
}

impl fmt::Debug for KernelAuthorities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KernelAuthorities")
            .field("receipt", &self.receipt.id)
            .field("dispatch", &self.dispatch.id)
            .field("capability", &self.capability.id)
            .field("checkpoint", &self.key_id(AuthorityRole::Checkpoint))
            .field("finding_pool", &self.key_id(AuthorityRole::FindingPool))
            .field("exempt_dsse", &self.key_id(AuthorityRole::ExemptDsse))
            .finish()
    }
}
