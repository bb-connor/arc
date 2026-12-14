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
    atomic::{AtomicBool, Ordering},
    Arc, Weak,
};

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
    delivered: AtomicBool,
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
            delivered: AtomicBool::new(false),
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
        chio_core::canonical::UntrustedJsonText::from_wire(
            self.action.payload_json().as_bytes(),
            crate::security_admission_operation::MAX_ADMISSION_CLEANUP_PAYLOAD_BYTES,
        )
        .and_then(|input| input.decode_signed())
        .map_err(KernelError::from)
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
        let done =
            kernel.claim_and_publish_terminal_receipt(store, terminal, &self.action, || {
                self.before_transition(kernel, store, approvals, terminal)?;
                let payload = self.payload()?;
                kernel.record_terminal_outbox_receipt(&self.original, &payload.receipt)?;
                self.before_transition(kernel, store, approvals, terminal)?;
                self.delivered.store(true, Ordering::Release);
                Ok(())
            })?;
        if !done {
            return Ok(false);
        }
        // A forged Completed action is not evidence of publication. Require
        // the positive return from this instance's append and delivery.
        self.before_transition(kernel, store, approvals, terminal)?;
        if !self.delivered.load(Ordering::Acquire)
            || self.exact_row(store, terminal)?.state() != AdmissionCleanupActionState::Completed
        {
            return Err(changed());
        }
        kernel
            .pending_terminal_receipts
            .acknowledge(terminal.operation_id(), self)?;
        Ok(true)
    }

    pub(super) fn verify_staged(
        &self,
        kernel: &ChioKernel,
        store: &dyn AdmissionOperationStore,
        operation: &AdmissionOperation,
    ) -> Result<TerminalReceiptOutboxPayload, KernelError> {
        let _permit = self.pin(kernel)?;
        if operation != &self.terminal && Some(operation) != self.pending.as_ref() {
            return Err(changed());
        }
        let action = self.exact_row(store, operation)?;
        if operation == &self.terminal {
            if action.state() == AdmissionCleanupActionState::Completed
                && !self.delivered.load(Ordering::Acquire)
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
        let executor = payload.executor_receipt.as_ref().ok_or_else(changed)?;
        // Do not accept a different, even independently valid, signed instance.
        if self.pending.is_some()
            || current != &self.start
            || self.terminal.state() != AdmissionOperationState::Completed
            || chio_core_types::crypto::canonical_json_bytes(executor).map_err(|_| changed())?
                != chio_core_types::crypto::canonical_json_bytes(executor_receipt)
                    .map_err(|_| changed())?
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
        let held = OriginalTerminal::lookup(self, store, operation)?;
        if held.pending.is_none() || approval_action_id != held.approval_action.action_id() {
            return Err(changed());
        }
        held.verify_staged(self, store, operation)?;
        Ok(())
    }
}
