//! A nested child keeps one unsigned attempt across clock and signing
//! outages. Only its session bridge can construct or update that attempt.

use crate::kernel::authorities::{FrozenSignerIdentityV1, KernelAuthoritySnapshot};
use crate::kernel::effect_obligation::recovery::PendingChildReceipt;
use crate::{ChildRequestReceiptBody, KernelError, OperationContext, OperationKind};
use chio_core_types::crypto::{AuthorityRole, PublicKey};

fn mismatch() -> KernelError {
    KernelError::ReceiptSigningFailed("nested receipt differs from its admitted child".into())
}

pub(super) fn receipt_key(snapshot: &KernelAuthoritySnapshot) -> Result<&PublicKey, KernelError> {
    let slots = snapshot.authorities();
    let pin = slots
        .freeze(AuthorityRole::Receipt)
        .map_err(|_| mismatch())?
        .original_receipt_key(slots)
        .ok_or_else(mismatch)?;
    if !snapshot.matches_active_key(AuthorityRole::Receipt, pin) {
        return Err(mismatch());
    }
    Ok(pin)
}

/// No raw signing capability travels with the child or the recovery queue.
pub(in crate::kernel) struct ReservedChild {
    body: ChildRequestReceiptBody,
    frozen: FrozenSignerIdentityV1,
    started_at_ms: u64,
    completed: bool,
}

impl ReservedChild {
    pub(super) fn begin(
        snapshot: &KernelAuthoritySnapshot,
        parent: &OperationContext,
        body: ChildRequestReceiptBody,
        started_at_ms: u64,
    ) -> Result<Self, KernelError> {
        if body.session_id != parent.session_id || body.parent_request_id != parent.request_id {
            return Err(mismatch());
        }
        Self::capture(snapshot, body, started_at_ms)
    }

    fn capture(
        snapshot: &KernelAuthoritySnapshot,
        body: ChildRequestReceiptBody,
        started_at_ms: u64,
    ) -> Result<Self, KernelError> {
        if body.timestamp != 0
            || body.id.is_empty()
            || body.request_id == body.parent_request_id
            || !matches!(
                body.operation_kind,
                OperationKind::ListRoots
                    | OperationKind::CreateMessage
                    | OperationKind::CreateElicitation
            )
            || !snapshot.matches_active_key(AuthorityRole::Receipt, &body.kernel_key)
        {
            return Err(mismatch());
        }
        let frozen = snapshot
            .authorities()
            .freeze(AuthorityRole::Receipt)
            .map_err(|_| mismatch())?;
        Ok(Self {
            body,
            frozen,
            started_at_ms,
            completed: false,
        })
    }

    pub(in crate::kernel) fn body(&self) -> &ChildRequestReceiptBody {
        &self.body
    }

    /// Preserve the original request even when outcome encoding failed.
    /// An interrupted client leaves the initial unknown outcome in custody.
    pub(super) fn record_outcome(
        &mut self,
        body: ChildRequestReceiptBody,
    ) -> Result<(), KernelError> {
        let held = &self.body;
        if self.completed
            || body.timestamp != 0
            || body.id != held.id
            || body.session_id != held.session_id
            || body.request_id != held.request_id
            || body.parent_request_id != held.parent_request_id
            || body.operation_kind != held.operation_kind
            || body.policy_hash != held.policy_hash
            || body.kernel_key.id() != held.kernel_key.id()
            || body.kernel_key.as_bytes() != held.kernel_key.as_bytes()
        {
            return Err(mismatch());
        }
        self.body = body;
        self.completed = true;
        Ok(())
    }
}

/// The authority accepts this private projection instead of an arbitrary body.
pub(in crate::kernel) struct ChildAttempt<'a> {
    reserved: &'a ReservedChild,
    now_ms: u64,
}

impl ChildAttempt<'_> {
    pub(in crate::kernel) fn project(
        self,
        pin: &PublicKey,
    ) -> Result<ChildRequestReceiptBody, KernelError> {
        let held = &self.reserved.body;
        if self.now_ms < self.reserved.started_at_ms
            || !self.reserved.frozen.matches_receipt_key(pin)
            || pin.id() != held.kernel_key.id()
            || pin.as_bytes() != held.kernel_key.as_bytes()
        {
            return Err(mismatch());
        }
        Ok(ChildRequestReceiptBody {
            timestamp: self.now_ms / 1_000,
            ..held.clone()
        })
    }
}

impl PendingChildReceipt {
    /// Live calls pass their entry snapshot. Recovery passes the current
    /// snapshot only after checking parent custody and reading the clock.
    pub(in crate::kernel) fn sign_reserved(
        &mut self,
        snapshot: &KernelAuthoritySnapshot,
        now_ms: u64,
    ) -> Result<(), KernelError> {
        let Self::Unsigned(reserved) = self else {
            return Err(mismatch());
        };
        if snapshot
            .authorities()
            .require_frozen(&reserved.frozen)
            .is_err()
            || !snapshot.matches_active_key(AuthorityRole::Receipt, &reserved.body.kernel_key)
        {
            return Err(KernelError::OperationConflict {
                operation_id: reserved.body.request_id.to_string(),
            });
        }
        let signed = snapshot
            .authorities()
            .sign_child_receipt(ChildAttempt { reserved, now_ms })?;
        *self = Self::Signed(signed);
        Ok(())
    }

    #[cfg(test)]
    pub(in crate::kernel) fn for_test(
        snapshot: &KernelAuthoritySnapshot,
        body: ChildRequestReceiptBody,
        started_at_ms: u64,
    ) -> Result<Self, KernelError> {
        ReservedChild::capture(snapshot, body, started_at_ms).map(Self::Unsigned)
    }
}
