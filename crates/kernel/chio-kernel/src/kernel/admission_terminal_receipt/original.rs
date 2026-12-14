//! Keep the signed instance across an uncertain write. This table is
//! process-local. A restart needs independent original custody. Decoding a
//! journal or selecting today's key cannot create a retained entry.
use super::{
    exact_cleanup_action, receipt_metadata_string, terminal_action, AdmissionCleanupAction,
    AdmissionCleanupActionKind, AdmissionCleanupActionState, AdmissionOperation,
    AdmissionOperationKind, AdmissionOperationState, AdmissionOperationStore, ChioKernel,
    KernelError, TerminalReceiptOutboxPayload,
};
use crate::approval::{ApprovalReservation, ApprovalStore};
use crate::kernel::active_response_coordinator::GovernedTerminalOrigin;
use crate::kernel::authorities::{
    publication::{acquire_original_use, OriginalUsePermit},
    KernelAuthoritySnapshot,
};
use crate::security_admission_operation::ReplayReservationState;
use chio_core_types::crypto::{AuthorityRole, PublicKey};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Weak,
};

#[path = "reconcile.rs"]
mod reconcile;
pub(super) use reconcile::DeliveredTerminal;

fn decode_payload(
    action: &AdmissionCleanupAction,
) -> Result<TerminalReceiptOutboxPayload, KernelError> {
    chio_core::canonical::UntrustedJsonText::from_wire(
        action.payload_json().as_bytes(),
        crate::security_admission_operation::MAX_ADMISSION_CLEANUP_PAYLOAD_BYTES,
    )
    .and_then(|input| input.decode_signed())
    .map_err(KernelError::from)
}

pub(in crate::kernel) struct OriginalTerminal {
    original: Arc<KernelAuthoritySnapshot>,
    operations: Weak<dyn AdmissionOperationStore>,
    approvals: Weak<dyn ApprovalStore>,
    approval: ApprovalReservation,
    approval_action: AdmissionCleanupAction,
    start: AdmissionOperation,
    pending: Option<AdmissionOperation>,
    terminal: AdmissionOperation,
    action: AdmissionCleanupAction,
    // Zero until this instance delivered the signed payload. Each subsequent
    // claim advances the version; a late callback cannot regress it.
    delivery_ack_version: AtomicU64,
    // A weak reference to this allocation distinguishes retries from another
    // retention of the same operation, without keeping a signed payload alive.
    delivery_instance: Arc<()>,
}

fn changed() -> KernelError {
    KernelError::Internal("terminal receipt requires its independently retained original".into())
}

pub(super) fn receipt_pin(snapshot: &KernelAuthoritySnapshot) -> Result<&PublicKey, KernelError> {
    let owner = snapshot.authorities();
    owner
        .freeze(AuthorityRole::Receipt)
        .map_err(|_| changed())?
        .original_receipt_key(owner)
        .filter(|pin| snapshot.matches_active_key(AuthorityRole::Receipt, pin))
        .ok_or_else(changed)
}

fn same_store<T: ?Sized>(enrolled: &Weak<T>, supplied: &T) -> bool {
    enrolled
        .upgrade()
        .is_some_and(|store| std::ptr::addr_eq(store.as_ref(), supplied))
}

pub(super) fn require_same_executor(
    payload: &TerminalReceiptOutboxPayload,
    receipt: &super::ChioReceipt,
) -> Result<(), KernelError> {
    let retained = payload.executor_receipt.as_ref().ok_or_else(changed)?;
    if chio_core_types::crypto::canonical_json_bytes(retained).map_err(|_| changed())?
        != chio_core_types::crypto::canonical_json_bytes(receipt).map_err(|_| changed())?
    {
        return Err(changed());
    }
    Ok(())
}

impl OriginalTerminal {
    /// Called only by the live issuer, before submitting the exact signed
    /// action to the operation store. Only the owner of this slot can seal it.
    pub(super) fn retain(
        kernel: &ChioKernel,
        origin: GovernedTerminalOrigin<'_>,
        start: &AdmissionOperation,
        pending: Option<AdmissionOperation>,
        terminal: AdmissionOperation,
        action: AdmissionCleanupAction,
    ) -> Result<Arc<Self>, KernelError> {
        let GovernedTerminalOrigin {
            original,
            slot,
            approval,
            action: approval_action,
        } = origin;
        let id = start.operation_id();
        let operations = kernel
            .admission_operation_store
            .as_ref()
            .ok_or_else(changed)?;
        let approvals = kernel.approval_store.as_ref().ok_or_else(changed)?;
        if start.kind() != AdmissionOperationKind::GovernedActiveResponse
            || !terminal.has_same_prepared_binding(start)
            || start.coordinator_lease_epoch() != terminal.coordinator_lease_epoch()
            || action.operation_id() != id
            || action.request_binding_hash() != start.request_binding_hash()
            || action.kind() != AdmissionCleanupActionKind::TerminalReceipt
            || action.state() != AdmissionCleanupActionState::Pending
            || action.version() != 0
            || !Arc::ptr_eq(&kernel.authority_snapshot(), original)
            || operations.load(id)?.as_ref() != Some(start)
        {
            return Err(changed());
        }
        let held = Arc::new(Self {
            original: Arc::clone(original),
            operations: Arc::downgrade(operations),
            approvals: Arc::downgrade(approvals),
            approval: approval.clone(),
            approval_action,
            start: start.clone(),
            pending,
            terminal,
            action,
            delivery_ack_version: AtomicU64::new(0),
            delivery_instance: Arc::new(()),
        });
        held.check_approval(operations.as_ref(), approvals.as_ref(), start)?;
        held.verify_payload(kernel, operations.as_ref())?;
        slot.retain(id, Arc::clone(&held))?;
        Ok(held)
    }

    pub(super) fn lookup(
        kernel: &ChioKernel,
        store: &dyn AdmissionOperationStore,
        operation: &AdmissionOperation,
    ) -> Result<Arc<Self>, KernelError> {
        let held = kernel
            .pending_terminal_receipts
            .get(operation.operation_id())?;
        if !same_store(&held.operations, store)
            || !(operation == &held.start
                || Some(operation) == held.pending.as_ref()
                || operation == &held.terminal)
        {
            return Err(changed());
        }
        Ok(held)
    }

    fn pin(&self, kernel: &ChioKernel) -> Result<OriginalUsePermit, KernelError> {
        let permit = acquire_original_use(&self.original).ok_or_else(changed)?;
        if !Arc::ptr_eq(&kernel.authority_snapshot(), &self.original) {
            return Err(changed());
        }
        Ok(permit)
    }

    fn payload(&self) -> Result<TerminalReceiptOutboxPayload, KernelError> {
        decode_payload(&self.action)
    }

    fn check_approval(
        &self,
        store: &dyn AdmissionOperationStore,
        approvals: &dyn ApprovalStore,
        operation: &AdmissionOperation,
    ) -> Result<(), KernelError> {
        let id = operation.operation_id();
        let expected = if self.pending.is_some() {
            ReplayReservationState::Cancelled
        } else {
            ReplayReservationState::Committed
        };
        if !same_store(&self.approvals, approvals)
            || !approvals.supports_classified_approval_reservations()
            || !approvals.supports_classified_approval_cancellation()
            || self.approval.operation_id() != id
            || self.approval.state() != expected
            || operation.approval_set_hash()
                != Some(self.approval.approval_set().approval_set_hash())
            || approvals
                .get_approval_reservation(id)
                .map_err(|_| changed())?
                .as_ref()
                != Some(&self.approval)
        {
            return Err(changed());
        }
        let mut actions = store
            .load_cleanup_actions(id)?
            .into_iter()
            .filter(|action| action.kind() == AdmissionCleanupActionKind::Approval);
        let approval = actions.next().ok_or_else(changed)?;
        if actions.next().is_some()
            || !exact_cleanup_action(&approval, &self.approval_action)
            || (operation == &self.start && approval != self.approval_action)
        {
            return Err(changed());
        }
        Ok(())
    }

    fn verify_payload(
        &self,
        kernel: &ChioKernel,
        store: &dyn AdmissionOperationStore,
    ) -> Result<TerminalReceiptOutboxPayload, KernelError> {
        let payload = self.payload()?;
        let key = receipt_pin(&self.original)?;
        kernel.validate_anchored_terminal_payload(store, &self.terminal, &payload, key)?;
        if self.pending.is_some()
            && receipt_metadata_string(
                &payload.receipt,
                "/protocol_admission/admission_operation/approval_action_id",
            ) != Some(self.approval_action.action_id())
        {
            return Err(changed());
        }
        Ok(payload)
    }

    fn exact_row(
        &self,
        store: &dyn AdmissionOperationStore,
        operation: &AdmissionOperation,
    ) -> Result<AdmissionCleanupAction, KernelError> {
        let id = operation.operation_id();
        let action = terminal_action(store.load_cleanup_actions(id)?, operation)?;
        if !exact_cleanup_action(&action, &self.action)
            || store.load(id)?.as_ref() != Some(operation)
        {
            return Err(changed());
        }
        Ok(action)
    }

    fn before_transition(
        &self,
        kernel: &ChioKernel,
        store: &dyn AdmissionOperationStore,
        approvals: Option<&dyn ApprovalStore>,
        operation: &AdmissionOperation,
    ) -> Result<(), KernelError> {
        if !same_store(&self.operations, store) {
            return Err(changed());
        }
        self.verify_payload(kernel, store)?;
        self.check_approval(store, approvals.ok_or_else(changed)?, operation)?;
        if let Some(pending) = self.pending.as_ref() {
            if operation == pending || operation == &self.terminal {
                let approved =
                    kernel.require_governed_compensation_tombstone(store, approvals, operation)?;
                if approved != self.approval_action.action_id() {
                    return Err(changed());
                }
            }
        }
        if store.load(operation.operation_id())?.as_ref() != Some(operation) {
            return Err(changed());
        }
        Ok(())
    }

    pub(super) fn stage_first(
        &self,
        kernel: &ChioKernel,
        store: &dyn AdmissionOperationStore,
    ) -> Result<AdmissionOperation, KernelError> {
        let _permit = self.pin(kernel)?;
        self.before_transition(kernel, store, kernel.approval_store.as_deref(), &self.start)?;
        let next = self.pending.as_ref().unwrap_or(&self.terminal);
        let staged = kernel.swap_terminal_receipt_with_action(
            store,
            &self.start,
            next,
            self.action.clone(),
        )?;
        self.exact_row(store, &staged)?;
        Ok(staged)
    }

    pub(super) fn stage_compensation(
        &self,
        kernel: &ChioKernel,
        store: &dyn AdmissionOperationStore,
        pending: &AdmissionOperation,
        terminal: &AdmissionOperation,
        payload: &TerminalReceiptOutboxPayload,
    ) -> Result<AdmissionOperation, KernelError> {
        let _permit = self.pin(kernel)?;
        if self.pending.as_ref() != Some(pending)
            || terminal != &self.terminal
            || self.exact_row(store, pending)? != self.action
            || AdmissionCleanupAction::pending(
                pending,
                AdmissionCleanupActionKind::TerminalReceipt,
                payload,
            )? != self.action
        {
            return Err(changed());
        }
        let approvals = self.approvals.upgrade().ok_or_else(changed)?;
        self.before_transition(kernel, store, Some(approvals.as_ref()), pending)?;
        kernel.swap_terminal_receipt_with_action(store, pending, terminal, self.action.clone())
    }

    pub(super) fn finalize_compensation(
        self: &Arc<Self>,
        kernel: &ChioKernel,
        store: &dyn AdmissionOperationStore,
        approvals: Option<&dyn ApprovalStore>,
        pending: &AdmissionOperation,
    ) -> Result<AdmissionOperation, KernelError> {
        let _permit = self.pin(kernel)?;
        if self.pending.as_ref() != Some(pending) || self.exact_row(store, pending)? != self.action
        {
            return Err(changed());
        }
        self.before_transition(kernel, store, approvals, pending)?;
        let terminal = kernel.stage_terminal_receipt_outbox_with_store(
            store,
            pending,
            &self.terminal,
            &self.payload()?,
        )?;
        if !self.publish(kernel, store, approvals, &terminal)? {
            return Err(KernelError::Internal(
                "compensation publication pending".into(),
            ));
        }
        Ok(terminal)
    }

    fn confirmed_ack(&self, action: &AdmissionCleanupAction) -> bool {
        let version = self.delivery_ack_version.load(Ordering::Acquire);
        version >= 2
            && action.version() == version
            && action.state() == AdmissionCleanupActionState::Completed
            && action.last_error().is_none()
            && action.claim_token().is_none()
            && action.claim_deadline_unix_ms().is_none()
            && exact_cleanup_action(action, &self.action)
    }

    pub(super) fn publish(
        self: &Arc<Self>,
        kernel: &ChioKernel,
        store: &dyn AdmissionOperationStore,
        approvals: Option<&dyn ApprovalStore>,
        terminal: &AdmissionOperation,
    ) -> Result<bool, KernelError> {
        let _permit = self.pin(kernel)?;
        if terminal != &self.terminal {
            return Err(changed());
        }
        kernel.ensure_receipt_persistence_ready()?;
        self.before_transition(kernel, store, approvals, terminal)?;
        let payload = self.payload()?;
        let done = kernel.claim_and_publish_terminal_receipt(
            store,
            terminal,
            &self.action,
            || self.before_transition(kernel, store, approvals, terminal),
            |expected_ack, check_claim| {
                kernel.record_terminal_outbox_receipt(
                    &self.original,
                    &payload.receipt,
                    check_claim,
                )?;
                self.before_transition(kernel, store, approvals, terminal)?;
                check_claim()?;
                self.delivery_ack_version
                    .fetch_max(expected_ack.version(), Ordering::AcqRel);
                Ok(())
            },
        )?;
        if !done {
            return Ok(false);
        }
        // A forged Completed action is not evidence of publication. Require
        // the positive return from this instance's append and delivery.
        self.before_transition(kernel, store, approvals, terminal)?;
        if !self.confirmed_ack(&self.exact_row(store, terminal)?) {
            return Err(changed());
        }
        kernel.pending_terminal_receipts.confirm(
            terminal.operation_id(),
            self,
            DeliveredTerminal::capture(self)?,
        )?;
        Ok(true)
    }

    /// A journal may commit an ACK even when its response or readback is
    /// lost. Completed actions are absent from its pending-only inventory.
    /// Reconcile those using local ownership, with no append or new signature.
    pub(super) fn reconcile_acknowledgement(
        self: &Arc<Self>,
        kernel: &ChioKernel,
        store: &dyn AdmissionOperationStore,
        approvals: Option<&dyn ApprovalStore>,
        expected_coordinator: Option<&str>,
    ) -> Result<bool, KernelError> {
        if self.delivery_ack_version.load(Ordering::Acquire) == 0
            || !same_store(&self.operations, store)
        {
            return Ok(false);
        }
        let terminal = &self.terminal;
        let id = terminal.operation_id();
        let slots = &kernel.pending_terminal_receipts;
        if !slots.still_retained(id, self)? {
            return Ok(false);
        }
        if expected_coordinator.is_some_and(|name| terminal.coordinator_authority_id() != name) {
            return Err(changed());
        }
        let _permit = self.pin(kernel)?;
        if self.exact_row(store, terminal)?.state() != AdmissionCleanupActionState::Completed {
            return Ok(false);
        }
        self.before_transition(kernel, store, approvals, terminal)?;
        if !self.confirmed_ack(&self.exact_row(store, terminal)?) {
            return Err(changed());
        }
        slots.confirm(id, self, DeliveredTerminal::capture(self)?)
    }

    pub(super) fn read_terminal(
        kernel: &ChioKernel,
        store: &dyn AdmissionOperationStore,
        operation: &AdmissionOperation,
    ) -> Result<TerminalReceiptOutboxPayload, KernelError> {
        use super::pending::TerminalObservation;
        match kernel
            .pending_terminal_receipts
            .observe(operation.operation_id())?
        {
            TerminalObservation::Confirmed(proof) => proof.verify(kernel, store, operation),
            TerminalObservation::Retained(held) => held.verify_staged(kernel, store, operation),
        }
    }

    pub(super) fn verify_staged(
        &self,
        kernel: &ChioKernel,
        store: &dyn AdmissionOperationStore,
        operation: &AdmissionOperation,
    ) -> Result<TerminalReceiptOutboxPayload, KernelError> {
        let _permit = self.pin(kernel)?;
        if !same_store(&self.operations, store)
            || (operation != &self.terminal && Some(operation) != self.pending.as_ref())
        {
            return Err(changed());
        }
        let action = self.exact_row(store, operation)?;
        if operation == &self.terminal {
            if action.state() == AdmissionCleanupActionState::Completed
                && !self.confirmed_ack(&action)
            {
                return Err(changed());
            }
        } else if action != self.action {
            return Err(changed());
        }
        self.verify_payload(kernel, store)
    }

    pub(super) fn repeat_stage(
        &self,
        kernel: &ChioKernel,
        store: &dyn AdmissionOperationStore,
        current: &AdmissionOperation,
        reason: &str,
    ) -> Result<AdmissionOperation, KernelError> {
        let pending = self.pending.as_ref().ok_or_else(changed)?;
        if current != &self.start || pending.last_error() != Some(reason) {
            return Err(changed());
        }
        self.stage_first(kernel, store)
    }

    pub(super) fn repeat_completion(
        self: &Arc<Self>,
        kernel: &ChioKernel,
        store: &dyn AdmissionOperationStore,
        current: &AdmissionOperation,
        executor_receipt: &super::ChioReceipt,
    ) -> Result<AdmissionOperation, KernelError> {
        let _permit = self.pin(kernel)?;
        let payload = self.verify_payload(kernel, store)?;
        require_same_executor(&payload, executor_receipt)?;
        if self.pending.is_some()
            || current != &self.start
            || self.terminal.state() != AdmissionOperationState::Completed
        {
            return Err(changed());
        }
        let terminal = self.stage_first(kernel, store)?;
        if !self.publish(kernel, store, kernel.approval_store.as_deref(), &terminal)? {
            return Err(KernelError::Internal(
                "completion publication pending".into(),
            ));
        }
        Ok(terminal)
    }
}

impl ChioKernel {
    pub(in crate::kernel) fn require_signed_governed_compensation(
        &self,
        store: &dyn AdmissionOperationStore,
        operation: &AdmissionOperation,
        approval_action_id: &str,
    ) -> Result<(), KernelError> {
        let payload = OriginalTerminal::read_terminal(self, store, operation)?;
        if payload.terminal_state != AdmissionOperationState::CompensatedBeforeDispatch
            || receipt_metadata_string(
                &payload.receipt,
                "/protocol_admission/admission_operation/approval_action_id",
            ) != Some(approval_action_id)
        {
            return Err(changed());
        }
        Ok(())
    }
}
