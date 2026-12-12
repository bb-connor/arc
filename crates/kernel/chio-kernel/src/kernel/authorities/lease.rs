//! Local evidence for a retained tool operation. No persistence or signing.
//!
//! A fresh begin pairs an independently prepared request with the store's
//! creation result. A replay can only check an existing original. The active
//! store lease is a separate, short-lived observation of that same operation.

use chio_core_types::crypto::{AuthorityRole, RoleKeyResolver};

use super::{FrozenSignerIdentityV1, KernelAuthoritySnapshot};
use crate::admission_operation::{
    AdmissionBeginResult, AdmissionIdentifier, AdmissionOperationBindingV1, AdmissionOperationId,
    AdmissionOperationKind, AdmissionOperationV1, AdmissionRecoveryLease,
    AuthenticatedRequestNamespace, ProviderAttemptBindingV1, StoreMutationFence,
    I_JSON_MAX_SAFE_INTEGER,
};

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(in crate::kernel) enum LeaseError {
    #[error("independent original admission evidence is required")]
    MissingOriginal,
    #[error("unsupported admission profile or terminal operation")]
    UnsupportedOperation,
    #[error("invalid admission operation or creation result")]
    InvalidOperation,
    #[error("admission namespace or claimant does not match")]
    WrongOwner,
    #[error("invalid or unavailable admission signing roles")]
    InvalidSelection,
    #[error("admission signer or request conflicts with the original operation")]
    OperationConflict { operation_id: AdmissionOperationId },
    #[error("admission store ownership or qualified lease changed")]
    Fenced,
    #[error("invalid or regressing admission clock")]
    InvalidClock,
    #[error("admission lease expired")]
    Expired,
}

/// Inputs from the authenticated kernel boundary, never from a lease, retained
/// artifact or caller-supplied resolver. Pin one snapshot per request. Derive
/// required roles from trusted intent before begin, including any future caller
/// authorization or local proposal. A missing attachment cannot narrow intent.
pub(in crate::kernel) struct LeaseRequest<'a> {
    pub(in crate::kernel) namespace: &'a AuthenticatedRequestNamespace,
    pub(in crate::kernel) claimant: &'a AdmissionIdentifier,
    pub(in crate::kernel) operation: &'a AdmissionOperationV1,
    pub(in crate::kernel) required_roles: &'a [AuthorityRole],
    pub(in crate::kernel) snapshot: &'a KernelAuthoritySnapshot,
    pub(in crate::kernel) active_fence: &'a StoreMutationFence,
}

/// Capture the signer selection before begin and consume it exactly once.
#[must_use]
pub(in crate::kernel) struct PreparedLeaseIdentity<'a> {
    operation: &'a AdmissionOperationV1,
    selected: OriginalLeaseIdentity,
}

impl PreparedLeaseIdentity<'_> {
    /// Exact replay and conflict results cannot manufacture an original.
    pub(in crate::kernel) fn record_created(
        self,
        result: &AdmissionBeginResult,
    ) -> Result<OriginalLeaseIdentity, LeaseError> {
        let AdmissionBeginResult::Created(created) = result else {
            return Err(LeaseError::MissingOriginal);
        };
        if created != self.operation {
            return Err(LeaseError::InvalidOperation);
        }
        Ok(self.selected)
    }
}

/// Opaque and immutable. Only a fresh, independently observed creation can
/// supply this evidence. There is intentionally no constructor for old rows.
pub(in crate::kernel) struct OriginalLeaseIdentity {
    binding: AdmissionOperationBindingV1,
    signers: Vec<FrozenSignerIdentityV1>,
    claimant: AdmissionIdentifier,
    begin_fence: StoreMutationFence,
}

/// Borrow the precise store-qualified claim over a callback. This observation
/// cannot mutate storage, authorize a command, renew the claim or cross a restart.
#[must_use]
pub(in crate::kernel) struct ExpiringLease<'a> {
    request: &'a LeaseRequest<'a>,
    qualified: &'a AdmissionRecoveryLease,
    checked_at_ms: u64,
}

const SLOT_ORDER: [AuthorityRole; 6] = [
    AuthorityRole::Receipt,
    AuthorityRole::Dispatch,
    AuthorityRole::Capability,
    AuthorityRole::Checkpoint,
    AuthorityRole::FindingPool,
    AuthorityRole::ExemptDsse,
];

impl LeaseRequest<'_> {
    fn validate_request(&self) -> Result<(), LeaseError> {
        let operation = self.operation;
        operation
            .validate()
            .map_err(|_| LeaseError::InvalidOperation)?;
        let binding = operation.binding();
        if binding.kind() != AdmissionOperationKind::ToolDispatch
            || binding.participant_requirements().channel
            || operation.state().is_terminal()
        {
            return Err(LeaseError::UnsupportedOperation);
        }
        if binding.request_namespace_digest() != self.namespace.digest()
            || binding.coordinator_authority_id().as_str() != self.active_fence.store_uuid
        {
            return Err(LeaseError::WrongOwner);
        }
        if !(1..=I_JSON_MAX_SAFE_INTEGER).contains(&self.active_fence.owner_epoch)
            || AdmissionIdentifier::try_new("lease_id", self.active_fence.lease_id.as_str())
                .is_err()
        {
            return Err(LeaseError::Fenced);
        }
        Ok(())
    }

    fn select(&self) -> Result<Vec<FrozenSignerIdentityV1>, LeaseError> {
        let roles = self.required_roles;
        let dispatch = self
            .operation
            .binding()
            .participant_requirements()
            .execution_nonce
            || self
                .operation
                .provider_attempt()
                .is_some_and(ProviderAttemptBindingV1::is_caller_report);
        if roles.len() > SLOT_ORDER.len()
            || roles.first() != Some(&AuthorityRole::Receipt)
            || (dispatch && !roles.contains(&AuthorityRole::Dispatch))
            || (self.operation.threshold_proposal().is_some()
                && !roles.contains(&AuthorityRole::Capability))
        {
            return Err(LeaseError::InvalidSelection);
        }

        // Each required role must occur exactly once, in kernel slot order.
        let mut remaining = SLOT_ORDER.into_iter();
        let mut selected = Vec::with_capacity(roles.len());
        let slots = self.snapshot.authorities();
        for &role in roles {
            if !remaining.any(|candidate| candidate == role) {
                return Err(LeaseError::InvalidSelection);
            }
            let signer = slots
                .freeze(role)
                .map_err(|_| LeaseError::InvalidSelection)?;
            let resolved = self
                .snapshot
                .resolve(role, &signer.key_id())
                .ok_or(LeaseError::InvalidSelection)?;
            if resolved.id() != signer.key_id()
                || !slots
                    .slot_keys()
                    .any(|(slot, key)| slot == role && key.as_bytes() == resolved.as_bytes())
            {
                return Err(LeaseError::InvalidSelection);
            }
            // KernelAuthorities construction already enforces distinct slot keys.
            selected.push(signer);
        }
        Ok(selected)
    }

    /// Use the independently prepared operation and the admitting snapshot.
    pub(in crate::kernel) fn prepare(&self) -> Result<PreparedLeaseIdentity<'_>, LeaseError> {
        self.validate_request()?;
        let prepared = AdmissionOperationV1::prepare(
            self.operation.binding().clone(),
            self.active_fence.owner_epoch,
        )
        .map_err(|_| LeaseError::InvalidOperation)?;
        if self.operation != &prepared {
            return Err(LeaseError::InvalidOperation);
        }
        Ok(PreparedLeaseIdentity {
            operation: self.operation,
            selected: OriginalLeaseIdentity {
                binding: prepared.binding().clone(),
                signers: self.select()?,
                claimant: self.claimant.clone(),
                begin_fence: self.active_fence.clone(),
            },
        })
    }

    /// Check before asking the store to claim work. Retaining the previous key
    /// for verification alone cannot satisfy the role selection.
    pub(in crate::kernel) fn require_original(
        &self,
        original: Option<&OriginalLeaseIdentity>,
    ) -> Result<(), LeaseError> {
        let original = original.ok_or(LeaseError::MissingOriginal)?;
        self.validate_request()?;
        if self.namespace.digest() != original.binding.request_namespace_digest() {
            return Err(LeaseError::WrongOwner);
        }
        let conflict = || LeaseError::OperationConflict {
            operation_id: original.binding.operation_id().clone(),
        };
        if self.operation.binding() != &original.binding
            || self.select().map_err(|_| conflict())? != original.signers
        {
            return Err(conflict());
        }
        if self.claimant != &original.claimant {
            return Err(LeaseError::WrongOwner);
        }
        let begin = &original.begin_fence;
        if self.operation.coordinator_lease_epoch() != begin.owner_epoch
            || self.active_fence.store_uuid != begin.store_uuid
            || (self.active_fence != begin && self.active_fence.owner_epoch <= begin.owner_epoch)
        {
            return Err(LeaseError::Fenced);
        }
        Ok(())
    }

    /// Require both independent evidence and a freshly qualified store claim.
    /// The historical coordinator and the current serving fence are distinct.
    pub(in crate::kernel) fn bind<'a>(
        &'a self,
        original: Option<&OriginalLeaseIdentity>,
        qualified: &'a AdmissionRecoveryLease,
        trusted_now_ms: u64,
    ) -> Result<ExpiringLease<'a>, LeaseError> {
        let original = original.ok_or(LeaseError::MissingOriginal)?;
        self.require_original(Some(original))?;
        if qualified.operation_id() != original.binding.operation_id()
            || qualified.claimant_id() != &original.claimant
            || qualified.coordinator_lease_id().as_str() != original.begin_fence.lease_id
            || qualified.coordinator_lease_epoch() != original.begin_fence.owner_epoch
            || qualified.claimed_version() != self.operation.version()
            || qualified.store_fence() != self.active_fence
        {
            return Err(LeaseError::Fenced);
        }
        check_time(qualified, trusted_now_ms, 0)?;
        Ok(ExpiringLease {
            request: self,
            qualified,
            checked_at_ms: trusted_now_ms,
        })
    }
}

impl ExpiringLease<'_> {
    /// Consume the prior observation. Under the sequencer, independently
    /// reread the operation, qualified claim and serving fence, then sample time.
    /// The store must still enforce these predicates in the mutation transaction.
    pub(in crate::kernel) fn recheck(
        self,
        operation: &AdmissionOperationV1,
        current: &AdmissionRecoveryLease,
        active_fence: &StoreMutationFence,
        trusted_now_ms: u64,
    ) -> Result<Self, LeaseError> {
        if operation != self.request.operation
            || current != self.qualified
            || active_fence != self.request.active_fence
        {
            return Err(LeaseError::Fenced);
        }
        check_time(self.qualified, trusted_now_ms, self.checked_at_ms)?;
        Ok(Self {
            checked_at_ms: trusted_now_ms,
            ..self
        })
    }
}

fn check_time(
    lease: &AdmissionRecoveryLease,
    now_ms: u64,
    previous_ms: u64,
) -> Result<(), LeaseError> {
    if !(1..=I_JSON_MAX_SAFE_INTEGER).contains(&now_ms) || now_ms < previous_ms {
        return Err(LeaseError::InvalidClock);
    }
    if now_ms >= lease.expires_at_unix_ms() {
        return Err(LeaseError::Expired);
    }
    Ok(())
}
