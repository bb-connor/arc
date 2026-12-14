//! An acknowledgement witness with no signing material or receipt payload.
//! A restart or eviction requires independently authenticated history.
use super::*;
use chio_core_types::{sha256, Hash};

pub(in crate::kernel::admission_terminal_receipt) struct DeliveredTerminal {
    instance: Weak<()>,
    owner: Weak<KernelAuthoritySnapshot>,
    operations: Weak<dyn AdmissionOperationStore>,
    approvals: Weak<dyn ApprovalStore>,
    commitment: Hash,
    ack_version: u64,
}

const _: () = assert!(std::mem::size_of::<DeliveredTerminal>() < 512);

// Process-local equality only. Bind the complete operation, reservation and
// immutable parts of both actions. Approval cleanup can advance independently.
fn commitment(
    row: &AdmissionOperation,
    reservation: &ApprovalReservation,
    approval: &AdmissionCleanupAction,
    receipt: &AdmissionCleanupAction,
) -> Result<Hash, KernelError> {
    fn immutable(a: &AdmissionCleanupAction) -> (&str, &str, &str, &str, &str, Hash) {
        (
            a.action_id(),
            a.operation_id(),
            a.request_binding_hash(),
            a.kind().as_str(),
            a.payload_hash(),
            sha256(a.payload_json().as_bytes()),
        )
    }
    let binding = (
        row.kind().as_str(),
        row.operation_id(),
        row.coordinator_authority_id(),
        row.request_id(),
        row.capability_id(),
        row.authorization_capability_hash(),
        row.request_binding_hash(),
        row.policy_hash(),
        row.broker_attempt_id(),
        row.budget_hold_id(),
        row.approval_set_hash(),
        row.execution_nonce_id(),
    );
    let outcome = (
        row.state().as_str(),
        row.dispatch_state().as_str(),
        row.coordinator_lease_epoch(),
        row.version(),
        row.last_error(),
    );
    let bytes = chio_core_types::crypto::canonical_json_bytes(&(
        binding,
        outcome,
        reservation,
        immutable(approval),
        immutable(receipt),
    ))
    .map_err(|_| changed())?;
    Ok(sha256(&bytes))
}

impl DeliveredTerminal {
    pub(in crate::kernel::admission_terminal_receipt) fn same_delivery(
        &self,
        other: &Self,
    ) -> bool {
        Weak::ptr_eq(&self.instance, &other.instance)
            && Weak::ptr_eq(&self.owner, &other.owner)
            && Weak::ptr_eq(&self.operations, &other.operations)
            && Weak::ptr_eq(&self.approvals, &other.approvals)
            && self.ack_version == other.ack_version
            && self.commitment == other.commitment
    }

    pub(in crate::kernel::admission_terminal_receipt) fn belongs_to(
        &self,
        held: &OriginalTerminal,
    ) -> bool {
        Weak::ptr_eq(&self.instance, &Arc::downgrade(&held.delivery_instance))
            && self.ack_version == held.delivery_ack_version.load(Ordering::Acquire)
    }

    pub(super) fn capture(held: &OriginalTerminal) -> Result<Self, KernelError> {
        let ack_version = held.delivery_ack_version.load(Ordering::Acquire);
        if ack_version < 2 {
            return Err(changed());
        }
        Ok(Self {
            instance: Arc::downgrade(&held.delivery_instance),
            owner: Arc::downgrade(&held.original),
            operations: held.operations.clone(),
            approvals: held.approvals.clone(),
            commitment: commitment(
                &held.terminal,
                &held.approval,
                &held.approval_action,
                &held.action,
            )?,
            ack_version,
        })
    }

    fn read(
        &self,
        store: &dyn AdmissionOperationStore,
        approvals: &dyn ApprovalStore,
        terminal: &AdmissionOperation,
    ) -> Result<AdmissionCleanupAction, KernelError> {
        let id = terminal.operation_id();
        let actions = store.load_cleanup_actions(id)?;
        let mut candidates = actions
            .iter()
            .filter(|item| item.kind() == AdmissionCleanupActionKind::Approval);
        let approval = candidates.next().ok_or_else(changed)?.clone();
        if candidates.next().is_some() || approval.last_error().is_some() {
            return Err(changed());
        }
        let receipt = terminal_action(actions, terminal)?;
        let reservation = approvals
            .get_approval_reservation(id)
            .map_err(|_| changed())?
            .ok_or_else(changed)?;
        if receipt.state() != AdmissionCleanupActionState::Completed
            || receipt.version() != self.ack_version
            || receipt.claim_token().is_some()
            || receipt.claim_deadline_unix_ms().is_some()
            || receipt.last_error().is_some()
            || commitment(terminal, &reservation, &approval, &receipt)? != self.commitment
            || store.load(id)?.as_ref() != Some(terminal)
        {
            return Err(changed());
        }
        Ok(receipt)
    }

    pub(in crate::kernel::admission_terminal_receipt) fn verify(
        &self,
        kernel: &ChioKernel,
        store: &dyn AdmissionOperationStore,
        terminal: &AdmissionOperation,
    ) -> Result<TerminalReceiptOutboxPayload, KernelError> {
        let owner = self.owner.upgrade().ok_or_else(changed)?;
        let _permit = acquire_original_use(&owner).ok_or_else(changed)?;
        let approvals = kernel.approval_store.as_deref().ok_or_else(changed)?;
        if !Arc::ptr_eq(&kernel.authority_snapshot(), &owner)
            || !same_store(&self.operations, store)
            || !same_store(&self.approvals, approvals)
            || !approvals.supports_classified_approval_reservations()
            || !approvals.supports_classified_approval_cancellation()
        {
            return Err(changed());
        }
        let receipt = self.read(store, approvals, terminal)?;
        let payload = decode_payload(&receipt)?;
        kernel.validate_anchored_terminal_payload(
            store,
            terminal,
            &payload,
            receipt_pin(&owner)?,
        )?;
        if self.read(store, approvals, terminal)? != receipt {
            return Err(changed());
        }
        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::{ApprovalReservationMember, ApprovalSetReservationInput};
    use crate::security_admission_operation::PreparedAdmissionOperation;
    type ResultBox<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn sample(request: &str) -> ResultBox<AdmissionOperation> {
        Ok(AdmissionOperation::prepared(PreparedAdmissionOperation {
            kind: AdmissionOperationKind::GovernedActiveResponse,
            coordinator_authority_id: "executor".into(),
            request_id: request.into(),
            capability_id: "operator".into(),
            authorization_capability_hash: "11".repeat(32),
            request_binding_hash: "22".repeat(32),
            policy_hash: "33".repeat(32),
            broker_attempt_id: None,
            budget_hold_id: None,
            approval_set_hash: Some("44".repeat(32)),
            execution_nonce_id: None,
            coordinator_lease_epoch: 7,
        })?)
    }

    fn reservation(row: &AdmissionOperation, member: &str) -> ResultBox<ApprovalReservation> {
        Ok(ApprovalReservation::from_persisted_parts(
            row.operation_id().to_owned(),
            ApprovalSetReservationInput::new(
                "44".repeat(32),
                vec![ApprovalReservationMember::new(
                    member.to_owned(),
                    "55".repeat(32),
                )?],
                1000,
            )?,
            ReplayReservationState::Committed,
        )?)
    }

    #[test]
    fn completed_witness_binds_both_actions_operation_and_exact_roster() -> ResultBox {
        let row = sample("request")?;
        let grant = reservation(&row, "first")?;
        let action = |kind, data: &str| {
            AdmissionCleanupAction::pending(&row, kind, &serde_json::json!({"test":data}))
        };
        let approval = action(AdmissionCleanupActionKind::Approval, "approval")?;
        let receipt = action(AdmissionCleanupActionKind::TerminalReceipt, "issued")?;
        let pinned = commitment(&row, &grant, &approval, &receipt)?;

        assert_ne!(
            pinned,
            commitment(&sample("other")?, &grant, &approval, &receipt)?
        );
        assert_ne!(
            pinned,
            commitment(&row, &reservation(&row, "second")?, &approval, &receipt)?
        );
        assert_ne!(
            pinned,
            commitment(
                &row,
                &grant,
                &action(AdmissionCleanupActionKind::Approval, "another")?,
                &receipt
            )?
        );
        assert_ne!(
            pinned,
            commitment(
                &row,
                &grant,
                &approval,
                &action(AdmissionCleanupActionKind::TerminalReceipt, "replacement")?
            )?
        );
        let ack = approval
            .claim_checked("lease".into(), 10, 20)?
            .acknowledge_checked()?;
        assert_eq!(pinned, commitment(&row, &grant, &ack, &receipt)?);
        Ok(())
    }
}
