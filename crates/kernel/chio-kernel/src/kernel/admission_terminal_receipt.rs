use serde::{Deserialize, Serialize};

use super::*;
use crate::security_admission_operation::{
    AdmissionCleanupAction, AdmissionCleanupActionKind, AdmissionCleanupActionState,
    AdmissionDispatchState, AdmissionOperation, AdmissionOperationCasOutcome,
    AdmissionOperationCompareAndSwap, AdmissionOperationKind, AdmissionOperationState,
    AdmissionOperationStore,
};

mod compensation;
mod executor;
mod original;
mod recovery_scan;
use original::DeliveredTerminal;
pub(in crate::kernel) mod pending;
pub(in crate::kernel) use original::OriginalTerminal;
mod governed;
mod verification;
use verification::terminal_action;

const TERMINAL_RECEIPT_OUTBOX_SCHEMA: &str = "chio.admission-terminal-receipt.v1";
const MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION: usize = 4_096;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TerminalReceiptOutboxPayload {
    schema: String,
    operation_id: String,
    request_binding_hash: String,
    terminal_state: AdmissionOperationState,
    terminal_dispatch_state: AdmissionDispatchState,
    terminal_coordinator_lease_epoch: u64,
    terminal_version: u64,
    terminal_last_error: Option<String>,
    receipt_authority_id: String,
    receipt: ChioReceipt,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    executor_receipt: Option<ChioReceipt>,
}

impl ChioKernel {
    pub(super) fn stage_compensation_pending_with_terminal_receipt(
        &self,
        store: &dyn AdmissionOperationStore,
        current: &AdmissionOperation,
        reason: &str,
    ) -> Result<AdmissionOperation, KernelError> {
        self.ensure_receipt_persistence_ready()?;
        if current.state() == AdmissionOperationState::CompensatedBeforeDispatch {
            self.validate_terminal_compensation_receipt(store, current)?;
            return Ok(current.clone());
        }
        if current.state() == AdmissionOperationState::CompensationPending {
            self.validate_staged_compensation_receipt(store, current)?;
            return Ok(current.clone());
        }
        if current.dispatch_state() != AdmissionDispatchState::NotStarted
            || current.state().is_terminal()
        {
            return Err(KernelError::Internal(format!(
                "admission operation {} cannot stage pre-dispatch compensation from {}",
                current.operation_id(),
                current.state().as_str()
            )));
        }
        let bounded_reason = super::active_response_coordinator::bounded_admission_error(reason);
        // Re-entry can only stage the previously signed instance. Reading
        // a reservation or observing a conflict cannot authorize a denial.
        OriginalTerminal::lookup(self, store, current)?.repeat_stage(
            self,
            store,
            current,
            &bounded_reason,
        )
    }

    fn validate_staged_compensation_receipt(
        &self,
        store: &dyn AdmissionOperationStore,
        compensation_pending: &AdmissionOperation,
    ) -> Result<TerminalReceiptOutboxPayload, KernelError> {
        if compensation_pending.state() != AdmissionOperationState::CompensationPending {
            return Err(KernelError::Internal(
                "staged compensation receipt requires compensation_pending state".to_string(),
            ));
        }
        OriginalTerminal::lookup(self, store, compensation_pending)?.verify_staged(
            self,
            store,
            compensation_pending,
        )
    }

    fn validate_terminal_compensation_receipt(
        &self,
        store: &dyn AdmissionOperationStore,
        terminal: &AdmissionOperation,
    ) -> Result<TerminalReceiptOutboxPayload, KernelError> {
        if terminal.state() != AdmissionOperationState::CompensatedBeforeDispatch {
            return Err(KernelError::Internal(
                "terminal compensation receipt validation requires a compensated operation"
                    .to_string(),
            ));
        }
        OriginalTerminal::read_terminal(self, store, terminal)
    }

    pub(super) fn validate_terminal_receipt_binding_with_store(
        &self,
        store: &dyn AdmissionOperationStore,
        terminal: &AdmissionOperation,
    ) -> Result<(), KernelError> {
        OriginalTerminal::read_terminal(self, store, terminal)?;
        Ok(())
    }

    pub(super) fn finalize_staged_compensation_terminal_receipt(
        &self,
        store: &dyn AdmissionOperationStore,
        compensation_pending: &AdmissionOperation,
        approval_store: Option<&dyn crate::approval::ApprovalStore>,
    ) -> Result<AdmissionOperation, KernelError> {
        OriginalTerminal::lookup(self, store, compensation_pending)?.finalize_compensation(
            self,
            store,
            approval_store,
            compensation_pending,
        )
    }

    /// Returning a recovered proof is safe only for the exact executor
    /// envelope that the original wrapper signed and successfully delivered.
    pub(super) fn verify_completed_governed_readback(
        &self,
        store: &dyn AdmissionOperationStore,
        current: &AdmissionOperation,
        executor_receipt: &ChioReceipt,
    ) -> Result<(), KernelError> {
        if current.kind() != AdmissionOperationKind::GovernedActiveResponse
            || current.state() != AdmissionOperationState::Completed
            || current.dispatch_state() != AdmissionDispatchState::EffectCompleted
        {
            return Err(KernelError::Internal(
                "governed proof requires a completed operation".into(),
            ));
        }
        use pending::TerminalObservation;
        let id = current.operation_id();
        let proofs = &self.pending_terminal_receipts;
        let delivered = match proofs.observe(id)? {
            TerminalObservation::Confirmed(proof) => proof,
            TerminalObservation::Retained(held) => {
                let payload = held.verify_staged(self, store, current)?;
                original::require_same_executor(&payload, executor_receipt)?;
                if !held.publish(self, store, self.approval_store.as_deref(), current)? {
                    return Err(KernelError::Internal(
                        "governed receipt publication still pending".into(),
                    ));
                }
                // The FIFO may evict an old delivery and admit a new
                // operation with the same ID while the publisher returns.
                proofs
                    .confirmed(id)?
                    .filter(|proof| proof.belongs_to(&held))
                    .ok_or_else(|| {
                        KernelError::Internal(
                            "governed receipt acknowledgement is unavailable".into(),
                        )
                    })?
            }
        };
        let confirmed = delivered.verify(self, store, current)?;
        original::require_same_executor(&confirmed, executor_receipt)?;
        if !proofs
            .confirmed(id)?
            .is_some_and(|proof| std::sync::Arc::ptr_eq(&delivered, &proof))
        {
            return Err(KernelError::Internal(
                "governed receipt acknowledgement changed during verification".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn finalize_active_response_completion_terminal_receipt(
        &self,
        store: &dyn AdmissionOperationStore,
        dispatch_committed: &AdmissionOperation,
        executor_receipt: &ChioReceipt,
    ) -> Result<AdmissionOperation, KernelError> {
        if dispatch_committed.kind() != AdmissionOperationKind::GovernedActiveResponse
            || dispatch_committed.state() != AdmissionOperationState::DispatchCommitted
            || dispatch_committed.dispatch_state() != AdmissionDispatchState::Committed
        {
            return Err(KernelError::Internal(
                "active-response terminal receipt requires a committed governed response"
                    .to_string(),
            ));
        }
        if dispatch_committed.policy_hash() != self.config.policy_hash {
            return Err(KernelError::ReceiptSigningFailed(
                "active-response terminal receipt policy does not match the installed kernel"
                    .to_string(),
            ));
        }
        OriginalTerminal::lookup(self, store, dispatch_committed)?.repeat_completion(
            self,
            store,
            dispatch_committed,
            executor_receipt,
        )
    }

    fn stage_terminal_receipt_outbox_with_store(
        &self,
        store: &dyn AdmissionOperationStore,
        current: &AdmissionOperation,
        expected_terminal: &AdmissionOperation,
        payload: &TerminalReceiptOutboxPayload,
    ) -> Result<AdmissionOperation, KernelError> {
        let held = OriginalTerminal::lookup(self, store, current)?;
        held.stage_compensation(self, store, current, expected_terminal, payload)
    }

    fn swap_terminal_receipt_with_action(
        &self,
        store: &dyn AdmissionOperationStore,
        current: &AdmissionOperation,
        expected_terminal: &AdmissionOperation,
        action: AdmissionCleanupAction,
    ) -> Result<AdmissionOperation, KernelError> {
        let request = AdmissionOperationCompareAndSwap {
            operation_id: current.operation_id(),
            expected_version: current.version(),
            coordinator_lease_epoch: current.coordinator_lease_epoch(),
            next_state: expected_terminal.state(),
            next_dispatch_state: expected_terminal.dispatch_state(),
            next_coordinator_lease_epoch: expected_terminal.coordinator_lease_epoch(),
            last_error: expected_terminal.last_error().map(ToOwned::to_owned),
        };
        let terminal = match store.compare_and_swap_with_cleanup_action(request, action.clone()) {
            Ok(AdmissionOperationCasOutcome::Applied(terminal)) => terminal,
            Ok(AdmissionOperationCasOutcome::Conflict(current)) => self
                .validate_recovered_terminal_outbox_commit(
                    store,
                    expected_terminal,
                    &action,
                    current,
                    None,
                )?,
            Ok(AdmissionOperationCasOutcome::Missing) => {
                return Err(KernelError::Internal(
                    "terminal receipt operation disappeared during atomic outbox commit"
                        .to_string(),
                ))
            }
            Err(error) => {
                let current = store.load(current.operation_id())?.ok_or_else(|| {
                    KernelError::Internal(
                        "terminal receipt operation disappeared after uncertain atomic commit"
                            .to_string(),
                    )
                })?;
                self.validate_recovered_terminal_outbox_commit(
                    store,
                    expected_terminal,
                    &action,
                    current,
                    Some(error.to_string()),
                )?
            }
        };
        if !same_operation_projection(&terminal, expected_terminal) {
            return Err(KernelError::Internal(
                "atomic terminal receipt commit returned a different operation projection"
                    .to_string(),
            ));
        }
        Ok(terminal)
    }

    fn validate_recovered_terminal_outbox_commit(
        &self,
        store: &dyn AdmissionOperationStore,
        expected: &AdmissionOperation,
        expected_action: &AdmissionCleanupAction,
        current: AdmissionOperation,
        uncertain_error: Option<String>,
    ) -> Result<AdmissionOperation, KernelError> {
        let retained = terminal_action(
            store.load_cleanup_actions(expected.operation_id())?,
            expected,
        );
        if same_operation_projection(&current, expected)
            && retained.is_ok_and(|action| exact_cleanup_action(&action, expected_action))
        {
            return Ok(current);
        }
        Err(KernelError::Internal(match uncertain_error {
            Some(error) => format!(
                "terminal receipt atomic commit is uncertain after `{error}` and exact recovery failed"
            ),
            None => format!(
                "terminal receipt atomic commit conflicted at {} without its exact signed outbox",
                current.state().as_str()
            ),
        }))
    }

    pub(super) fn recover_terminal_receipt_outboxes_with_store(
        &self,
        store: &dyn AdmissionOperationStore,
        kind: AdmissionOperationKind,
        expected_coordinator_authority_id: Option<&str>,
    ) -> Result<usize, KernelError> {
        self.recover_terminal_receipt_outboxes_progress(
            store,
            kind,
            expected_coordinator_authority_id,
            self.approval_store.as_deref(),
        )?
        .into_ready_count()
    }

    /// One complete paged pass. An outbox whose lease another token still
    /// holds stays pending for that holder and counts as item-local pending
    /// progress, which refuses readiness for this whole invocation. Every
    /// other item failure accumulates into one bounded refusal of the pass,
    /// and inventory and operation load faults outside an item return at
    /// once; neither is ever counted as pending.
    pub(super) fn recover_terminal_receipt_outboxes_progress(
        &self,
        store: &dyn AdmissionOperationStore,
        kind: AdmissionOperationKind,
        expected_coordinator_authority_id: Option<&str>,
        approval_store: Option<&dyn crate::approval::ApprovalStore>,
    ) -> Result<super::admission_cleanup::ActiveResponseRecoveryProgress, KernelError> {
        self.ensure_receipt_persistence_ready()?;
        let mut progress = super::admission_cleanup::ActiveResponseRecoveryProgress::default();
        let mut failures = recovery_scan::Failures::default();
        if kind == AdmissionOperationKind::GovernedActiveResponse {
            // Enumerate a bounded snapshot. The table lock never covers I/O.
            // A failed retained ACK cannot starve later originals or the
            // pending-only journal, but still refuses readiness for this pass.
            for (id, held) in self.pending_terminal_receipts.retained()? {
                match held.reconcile_acknowledgement(
                    self,
                    store,
                    approval_store,
                    expected_coordinator_authority_id,
                ) {
                    Ok(true) => progress.record_completed()?,
                    Ok(false) => {}
                    Err(error) => failures.record(&id, error)?,
                }
            }
        }
        let mut cursor: Option<String> = None;
        loop {
            let mut operation_ids = store.list_operations_with_pending_cleanup_action_page(
                kind,
                AdmissionCleanupActionKind::TerminalReceipt,
                cursor.as_deref(),
                MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION + 1,
            )?;
            let more_remaining =
                operation_ids.len() > MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION;
            operation_ids.truncate(MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION);
            for operation_id in operation_ids {
                if cursor
                    .as_deref()
                    .is_some_and(|last| operation_id.as_str() <= last)
                {
                    return Err(KernelError::Internal(
                        "terminal receipt recovery page did not advance its exact cursor"
                            .to_string(),
                    ));
                }
                cursor = Some(operation_id.clone());
                // A store read fault is fatal. Classify and publish only the
                // exact row loaded for this cursor, never a second lookup.
                let loaded = store.load(&operation_id)?;
                let result = (|| {
                    let operation = loaded.ok_or_else(|| {
                        KernelError::Internal(format!(
                            "terminal receipt operation {operation_id} disappeared during recovery"
                        ))
                    })?;
                    if expected_coordinator_authority_id
                        .is_some_and(|expected| operation.coordinator_authority_id() != expected)
                    {
                        return Err(KernelError::Internal(format!(
                            "terminal receipt operation {operation_id} belongs to a different coordinator authority"
                        )));
                    }
                    if operation.kind() != kind || operation.operation_id() != operation_id {
                        return Err(KernelError::Internal(
                            "terminal receipt inventory returned another operation or kind".into(),
                        ));
                    }
                    if operation.state() == AdmissionOperationState::CompensationPending {
                        return Ok(None);
                    }
                    let action =
                        terminal_action(store.load_cleanup_actions(&operation_id)?, &operation)?;
                    if action.state() == AdmissionCleanupActionState::Completed {
                        return Err(KernelError::Internal(format!(
                            "terminal receipt operation {operation_id} has no pending signed outbox"
                        )));
                    }
                    OriginalTerminal::lookup(self, store, &operation)?
                        .publish(self, store, approval_store, &operation)
                        .map(Some)
                })();
                match result {
                    Ok(None) => {}
                    Ok(Some(true)) => progress.record_completed()?,
                    Ok(Some(false)) => progress.record_pending(|| {
                        KernelError::Internal(
                            "one or more terminal receipt outboxes remain after the paged recovery pass"
                                .to_string(),
                        )
                    })?,
                    Err(error) => failures.record(&operation_id, error)?,
                }
            }
            if !more_remaining {
                break;
            }
        }
        failures.finish()?;
        // A count bound, not set equality: no more outboxes may remain than
        // this pass left under another lease. Those stay pending for this
        // whole invocation even if their holders finish meanwhile.
        let mut remaining = 0usize;
        let mut remaining_cursor: Option<String> = None;
        loop {
            let mut operation_ids = store.list_operations_with_pending_cleanup_action_page(
                kind,
                AdmissionCleanupActionKind::TerminalReceipt,
                remaining_cursor.as_deref(),
                MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION + 1,
            )?;
            let more_remaining =
                operation_ids.len() > MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION;
            operation_ids.truncate(MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION);
            for operation_id in operation_ids {
                if remaining_cursor
                    .as_deref()
                    .is_some_and(|last| operation_id.as_str() <= last)
                {
                    return Err(KernelError::Internal(
                        "terminal receipt recovery page did not advance its exact cursor"
                            .to_string(),
                    ));
                }
                remaining = remaining.checked_add(1).ok_or_else(|| {
                    KernelError::Internal(
                        "terminal receipt remaining count overflowed usize".to_string(),
                    )
                })?;
                if remaining > progress.pending {
                    return Err(KernelError::Internal(
                        "one or more terminal receipt outboxes remain after the paged recovery pass"
                            .to_string(),
                    ));
                }
                remaining_cursor = Some(operation_id);
            }
            if !more_remaining {
                break;
            }
        }
        Ok(progress)
    }

    fn validate_anchored_terminal_payload(
        &self,
        store: &dyn AdmissionOperationStore,
        operation: &AdmissionOperation,
        payload: &TerminalReceiptOutboxPayload,
        kernel_pin: &chio_core::crypto::PublicKey,
    ) -> Result<(), KernelError> {
        validate_terminal_receipt_payload(operation, payload, kernel_pin)?;
        if operation.kind() != AdmissionOperationKind::GovernedActiveResponse
            || operation.state() != AdmissionOperationState::Completed
        {
            return Ok(());
        }
        let executor_receipt = payload.executor_receipt.as_ref().ok_or_else(|| {
            KernelError::Internal(
                "completed active-response terminal outbox lacks executor evidence".to_string(),
            )
        })?;
        let evidence = self.verified_terminal_executor(store, operation, executor_receipt)?;
        evidence.require_wrapper(&payload.receipt)
    }
}

/// Terminal projection metadata: the admission operation and its request id.
/// A governed approval names its action in the operation object.
fn security_admission_operation_metadata(
    operation: &AdmissionOperation,
    approval_action_id: Option<&str>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut admission_operation = serde_json::json!({
        "operation_id": operation.operation_id(),
        "state": operation.state().as_str(),
        "dispatch_state": operation.dispatch_state().as_str(),
        "version": operation.version(),
        "last_error": operation.last_error(),
    });
    if let (Some(action), Some(fields)) = (approval_action_id, admission_operation.as_object_mut())
    {
        fields.insert(
            "approval_action_id".to_owned(),
            serde_json::Value::String(action.to_owned()),
        );
    }
    let mut metadata = serde_json::Map::new();
    metadata.insert(
        "protocol_admission".to_owned(),
        serde_json::json!({ "admission_operation": admission_operation }),
    );
    metadata.insert(
        "receipt_context".to_owned(),
        serde_json::json!({ "request_id": operation.request_id() }),
    );
    metadata
}

fn validate_terminal_receipt_payload(
    operation: &AdmissionOperation,
    payload: &TerminalReceiptOutboxPayload,
    kernel_public_key: &chio_core::crypto::PublicKey,
) -> Result<(), KernelError> {
    if payload.schema != TERMINAL_RECEIPT_OUTBOX_SCHEMA
        || payload.operation_id != operation.operation_id()
        || payload.request_binding_hash != operation.request_binding_hash()
        || payload.terminal_state != operation.state()
        || payload.terminal_dispatch_state != operation.dispatch_state()
        || payload.terminal_coordinator_lease_epoch != operation.coordinator_lease_epoch()
        || payload.terminal_version != operation.version()
        || payload.terminal_last_error.as_deref() != operation.last_error()
        || !matches!(
            (operation.state(), operation.dispatch_state()),
            (
                AdmissionOperationState::Completed,
                AdmissionDispatchState::EffectCompleted
            ) | (
                AdmissionOperationState::OutcomeUnknownAfterDispatch,
                AdmissionDispatchState::OutcomeUnknown
            ) | (
                AdmissionOperationState::CompensatedBeforeDispatch,
                AdmissionDispatchState::NotStarted
            )
        )
    {
        return Err(KernelError::Internal(
            "terminal receipt outbox changed its operation projection".to_string(),
        ));
    }
    let receipt_authority_id = format!("kernel:{}", payload.receipt.signer.to_hex());
    let evidence_shape_valid = matches!(
        (
            operation.kind(),
            operation.state(),
            payload.executor_receipt.as_ref(),
        ),
        (
            AdmissionOperationKind::GovernedActiveResponse,
            AdmissionOperationState::Completed,
            Some(_),
        ) | (
            AdmissionOperationKind::GovernedActiveResponse,
            AdmissionOperationState::CompensatedBeforeDispatch,
            None,
        ) | (AdmissionOperationKind::ToolDispatch, _, None)
    );
    if !evidence_shape_valid
        || payload.receipt.signer != kernel_public_key.id()
        || payload.receipt_authority_id != receipt_authority_id
        || (operation.kind() == AdmissionOperationKind::ToolDispatch
            && receipt_authority_id != operation.coordinator_authority_id())
        || payload.receipt.trust_level != chio_core::receipt::kinds::TrustLevel::Mediated
        || payload.receipt.capability_id != operation.capability_id()
        || payload.receipt.policy_hash != operation.policy_hash()
        || receipt_metadata_string(&payload.receipt, "/receipt_context/request_id")
            != Some(operation.request_id())
        || receipt_metadata_string(
            &payload.receipt,
            "/protocol_admission/admission_operation/operation_id",
        ) != Some(operation.operation_id())
        || receipt_metadata_string(
            &payload.receipt,
            "/protocol_admission/admission_operation/state",
        ) != Some(operation.state().as_str())
        || receipt_metadata_string(
            &payload.receipt,
            "/protocol_admission/admission_operation/dispatch_state",
        ) != Some(operation.dispatch_state().as_str())
        || receipt_metadata_u64(
            &payload.receipt,
            "/protocol_admission/admission_operation/version",
        ) != Some(operation.version())
        || !receipt_metadata_last_error_matches(&payload.receipt, operation.last_error())
    {
        return Err(KernelError::Internal(
            "signed terminal receipt does not carry the exact operation projection".to_string(),
        ));
    }
    if !payload
        .receipt
        .verify_signature(kernel_public_key)
        .map_err(|error| {
            KernelError::ReceiptSigningFailed(format!(
                "terminal receipt outbox signature verification failed: {error}"
            ))
        })?
    {
        return Err(KernelError::ReceiptSigningFailed(
            "terminal receipt outbox contains an invalid signature".to_string(),
        ));
    }
    Ok(())
}

fn receipt_metadata_string<'a>(receipt: &'a ChioReceipt, pointer: &str) -> Option<&'a str> {
    receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.pointer(pointer))
        .and_then(serde_json::Value::as_str)
}

fn receipt_metadata_u64(receipt: &ChioReceipt, pointer: &str) -> Option<u64> {
    receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.pointer(pointer))
        .and_then(serde_json::Value::as_u64)
}

fn receipt_metadata_last_error_matches(receipt: &ChioReceipt, expected: Option<&str>) -> bool {
    let value = receipt.metadata.as_ref().and_then(|metadata| {
        metadata.pointer("/protocol_admission/admission_operation/last_error")
    });
    match (value, expected) {
        (Some(serde_json::Value::Null), None) => true,
        (Some(serde_json::Value::String(actual)), Some(expected)) => actual == expected,
        _ => false,
    }
}

fn same_operation_projection(actual: &AdmissionOperation, expected: &AdmissionOperation) -> bool {
    actual.has_same_prepared_binding(expected)
        && actual.state() == expected.state()
        && actual.dispatch_state() == expected.dispatch_state()
        && actual.coordinator_lease_epoch() == expected.coordinator_lease_epoch()
        && actual.version() == expected.version()
        && actual.last_error() == expected.last_error()
}

fn exact_cleanup_action(
    actual: &AdmissionCleanupAction,
    expected: &AdmissionCleanupAction,
) -> bool {
    actual.action_id() == expected.action_id()
        && actual.operation_id() == expected.operation_id()
        && actual.request_binding_hash() == expected.request_binding_hash()
        && actual.kind() == expected.kind()
        && actual.payload_json() == expected.payload_json()
        && actual.payload_hash() == expected.payload_hash()
        && matches!(
            actual.state(),
            AdmissionCleanupActionState::Pending
                | AdmissionCleanupActionState::Claimed
                | AdmissionCleanupActionState::Completed
        )
}

#[cfg(test)]
#[path = "admission_terminal_receipt/pending_outbox_cursor_tests.rs"]
mod pending_outbox_cursor_tests;
