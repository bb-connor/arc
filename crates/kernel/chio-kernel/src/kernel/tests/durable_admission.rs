use super::*;

#[path = "durable_admission/nonce_signing_identity.rs"]
mod nonce_signing_identity;

#[path = "durable_admission/cleanup_fault_ownership.rs"]
mod cleanup_fault_ownership;
#[path = "durable_admission/configuration.rs"]
mod configuration;
#[path = "durable_admission/cumulative_budget.rs"]
mod cumulative_budget;
#[path = "durable_admission/output_finalization.rs"]
mod output_finalization;
#[path = "durable_admission/pre_dispatch.rs"]
mod pre_dispatch;
#[path = "durable_admission/recovery.rs"]
mod recovery;
#[path = "durable_admission/signer_pins.rs"]
mod signer_pins;
#[path = "durable_admission/terminal_refusal.rs"]
mod terminal_refusal;
use terminal_refusal::compensation_response;

#[path = "durable_admission/unknown_incident_assertions.rs"]
mod unknown_incident_assertions;
use receipt_projection::AdmissionReceiptProjectionStore;
use unknown_incident_assertions::{
    assert_original_unknown_incident, assert_unknown_replay, unknown_after,
    url_elicitation_after_dispatch,
};

#[path = "durable_admission/admitted_metadata.rs"]
mod admitted_metadata;
#[path = "durable_admission/authority_profile.rs"]
mod authority_profile;
#[path = "durable_admission/caller_budget_snapshot.rs"]
mod caller_budget_snapshot;
#[path = "durable_admission/delivery_revalidation.rs"]
mod delivery_revalidation;
#[path = "durable_admission/dispatch_commit_failure.rs"]
mod dispatch_commit_failure;
#[path = "durable_admission/dispatch_elapsed.rs"]
mod dispatch_elapsed;
#[path = "durable_admission/dpop_acquisition.rs"]
pub(super) mod dpop_acquisition;
#[path = "durable_admission/federation_context.rs"]
mod federation_context;
#[path = "durable_admission/governed_acquisition.rs"]
mod governed_acquisition;
#[path = "durable_admission/identity_disposition.rs"]
mod identity_disposition;
#[path = "durable_admission/monetary.rs"]
mod monetary;
#[path = "durable_admission/native_acquisition.rs"]
mod native_acquisition;
#[path = "durable_admission/native_dispatch_ledger.rs"]
mod native_dispatch_ledger;
#[path = "durable_admission/native_egress.rs"]
mod native_egress;
#[path = "durable_admission/operation_store.rs"]
mod operation_store;
#[path = "durable_admission/payment_recovery.rs"]
mod payment_recovery;
#[path = "durable_admission/receipt_projection.rs"]
mod receipt_projection;
#[path = "durable_admission/recovery_actor.rs"]
mod recovery_actor;
#[path = "durable_admission/recovery_lease.rs"]
mod recovery_lease;
#[path = "durable_admission/return_context.rs"]
mod return_context;
#[path = "durable_admission/review_boundaries.rs"]
mod review_boundaries;
#[path = "durable_admission/review_regressions.rs"]
mod review_regressions;
#[path = "durable_admission/runtime_participant.rs"]
mod runtime_participant;
#[path = "durable_admission/security_binding.rs"]
mod security_binding;

#[derive(Default)]
pub(super) struct TestAdmissionState {
    pub(super) operation: Option<AdmissionOperationV1>,
    pub(super) retained_request: Option<crate::admission_operation::RetainedToolAdmissionRequestV1>,
    claim: Option<UntrustedAdmissionRecoveryClaim>,
    raw_outcome: Option<RawInvocationOutcomeV1>,
    tool_outcome: Option<ToolOutcomeRecordV1>,
    post_return_evaluation: Option<PostReturnEvaluationRecordV1>,
    resolved_output: Option<CanonicalResolvedOutputBlobV1>,
    pub(super) receipt: Option<chio_core::receipt::body::ChioReceipt>,
    terminal_evidence: Option<Box<TestTerminalEvidence>>,
    threshold: Option<Box<TestThresholdReservation>>,
    budget_authorization: Option<crate::budget_store::BudgetAuthorizeHoldRequest>,
    payment_journal: Option<crate::payment::PaymentJournalRecord>,
    payment_release_evidence: Option<crate::tool_outcome::PersistedMonetaryReleaseEvidenceV1>,
    recovery_status: Option<crate::admission_operation::AdmissionRecoveryStatusV1>,
}

// Keep the first signed reservation. The original host, never this record,
// supplies the verification keys and the route for every later check.
struct TestThresholdReservation {
    route: crate::admission_operation::OriginalThresholdRoute,
    reserved_at_unix_ms: u64,
    evidence: crate::ThresholdApprovalReplayReservationV1,
}

impl TestThresholdReservation {
    fn check(
        authority: &crate::admission_operation::OriginalThresholdAuthority,
        usage: crate::admission_operation::AdmissionAuthorityUse,
        operation: &AdmissionOperationV1,
        evidence: &crate::ThresholdApprovalReplayReservationV1,
        trusted_now_unix_ms: u64,
    ) -> Result<(), AdmissionOperationStoreError> {
        use crate::admission_operation::{AdmissionDigest, AdmissionOperationStoreError::Fenced};

        let proposal = evidence.proposal();
        let verified = authority.verify_reservation(
            operation.binding(),
            usage,
            proposal.clone(),
            evidence.requirement(),
            evidence.tokens().to_vec(),
        )?;
        let proposal_hash = proposal.artifact_digest().map_err(|_| Fenced)?;
        let set_hash = verified
            .verified_set()
            .approval_set_hash()
            .map_err(|_| Fenced)?;
        let now = trusted_now_unix_ms / 1_000;
        if &verified != evidence
            || operation.threshold_approval_requirement() != Some(evidence.requirement())
            || operation
                .threshold_proposal_hash()
                .map(AdmissionDigest::as_str)
                != Some(proposal_hash.as_str())
            || operation.approval_set_hash().map(AdmissionDigest::as_str) != Some(set_hash.as_str())
            || proposal.validate_at(now).is_err()
            || verified
                .tokens()
                .iter()
                .any(|vote| now < vote.issued_at || now >= vote.expires_at)
        {
            return Err(Fenced);
        }
        Ok(())
    }
}

impl TestAdmissionState {
    /// Only initial parking and the separate singular family may carry
    /// approval attachments through a generic compare-and-swap.
    fn qualify_generic_approval(
        &self,
        command: &AdmissionOperationCommand,
        updated: &AdmissionOperationV1,
        usage: crate::admission_operation::AdmissionAuthorityUse,
    ) -> Result<(), AdmissionOperationStoreError> {
        use crate::admission_operation::AdmissionAttachment::{
            ApprovalSetHash, BudgetHoldId, ThresholdApprovalRequirement, ThresholdProposal,
            ThresholdProposalHash,
        };
        use crate::admission_operation::AdmissionAuthorityUse;
        use crate::admission_operation::AdmissionOperationState::{
            ApprovalRequired, ApprovalReserved,
        };
        use crate::admission_operation::AdmissionOperationStoreError::Fenced;

        match (command.next_state(), command.attachments()) {
            (
                Some(ApprovalRequired),
                [ThresholdProposalHash(_), BudgetHoldId(_), ThresholdProposal(_), ThresholdApprovalRequirement(_)],
            ) if command.last_error().is_none()
                && command.terminal_replay().is_none()
                && self.threshold.is_none()
                && updated.approval_set_hash().is_none() =>
            {
                let prior = self.operation.as_ref().ok_or(Fenced)?;
                if usage == AdmissionAuthorityUse::Fresh
                    && (prior.threshold_proposal().is_some()
                        || prior.threshold_approval_requirement().is_some()
                        || prior.threshold_proposal_hash().is_some())
                {
                    return Err(Fenced);
                }
            }
            (Some(ApprovalReserved), [ThresholdProposalHash(p), ApprovalSetHash(s)])
                if p == s
                    && self.threshold.is_none()
                    && updated.threshold_proposal().is_none()
                    && updated.threshold_approval_requirement().is_none() => {}
            (Some(ApprovalRequired | ApprovalReserved), _) => return Err(Fenced),
            (_, attachments)
                if attachments.iter().any(|attachment| {
                    matches!(
                        attachment,
                        ThresholdProposalHash(_)
                            | ApprovalSetHash(_)
                            | ThresholdProposal(_)
                            | ThresholdApprovalRequirement(_)
                    )
                }) =>
            {
                return Err(Fenced)
            }
            _ => {}
        }
        Ok(())
    }
}

// Only the original provider can authenticate this history. Keeping the source
// operation lets a reader check the entire transition without writing it again.
struct TestTerminalEvidence {
    source: AdmissionOperationV1,
    claim: UntrustedAdmissionRecoveryClaim,
    projection: AdmissionTerminalProjection,
    canonical: crate::admission_operation::CanonicalAdmissionTerminalProjection,
}

impl TestTerminalEvidence {
    fn receipt_bytes(
        &self,
        replay: &AdmissionTerminalReplay,
    ) -> Result<Option<&[u8]>, ReceiptStoreError> {
        use crate::admission_operation::{
            AdmissionProjectionRecordKind, MAX_ADMISSION_TERMINAL_MANIFEST_BYTES,
            MAX_ADMISSION_TERMINAL_PROJECTION_BYTES, MAX_ADMISSION_TERMINAL_RECORDS,
            MAX_ADMISSION_TERMINAL_RECORD_BYTES,
        };

        let mismatch = || ReceiptStoreError::Conflict("test terminal evidence mismatch".into());
        let saved = &self.canonical;
        if saved.projection_bytes().len() > MAX_ADMISSION_TERMINAL_PROJECTION_BYTES
            || saved.manifest_bytes().len() > MAX_ADMISSION_TERMINAL_MANIFEST_BYTES
            || saved.records().len() > MAX_ADMISSION_TERMINAL_RECORDS
            || saved
                .records()
                .iter()
                .any(|record| record.canonical_bytes().len() > MAX_ADMISSION_TERMINAL_RECORD_BYTES)
            || saved.projection_digest() != replay.projection_digest()
        {
            return Err(mismatch());
        }
        // This compares the body, ordered manifest, every signed record and
        // their SHA-256 commitments. Return only the bytes retained at commit.
        let checked = self
            .projection
            .canonical_projection()
            .map_err(|_| mismatch())?;
        if &checked != saved {
            return Err(mismatch());
        }
        let mut receipts = saved
            .records()
            .iter()
            .filter(|record| record.commitment().kind() == AdmissionProjectionRecordKind::Receipt);
        match (replay, receipts.next()) {
            (AdmissionTerminalReplay::Receipt { receipt_id, .. }, Some(record))
                if record.commitment().record_id() == receipt_id && receipts.next().is_none() =>
            {
                Ok(Some(record.canonical_bytes()))
            }
            (
                AdmissionTerminalReplay::Incident { .. }
                | AdmissionTerminalReplay::EconomicMutation { .. },
                None,
            ) => Ok(None),
            _ => Err(mismatch()),
        }
    }
}

pub(in crate::kernel) struct TestAdmissionOperationStore {
    original_authorities:
        std::sync::Arc<dyn crate::admission_operation::OriginalAdmissionAuthorities>,
    caller_share_times: std::sync::Mutex<Vec<u64>>,
    recovery_pages: operation_store::TestRecoveryPages,
    recovery_lease_faults: recovery_lease::TestRecoveryLeaseFaults,
    native_recovery: native_acquisition::TestNative,
    native_egress: native_egress::TestEgress,
    native_dispatch_ledger: native_dispatch_ledger::TestLedger,
    dpop_recovery: dpop_acquisition::TestDpop,
    approval_recovery: governed_acquisition::TestApproval,
    runtime_recovery: runtime_participant::TestRuntimeRecovery,
    pub(super) fence: std::sync::Mutex<StoreMutationFence>,
    lose_next_begin_ack: std::sync::atomic::AtomicBool,
    fail_next_replay_read: std::sync::atomic::AtomicBool,
    replay_lookup_override: std::sync::Mutex<Option<AdmissionOperationV1>>,
    capture_pending_failure: std::sync::atomic::AtomicU8,
    lose_next_command_ack: std::sync::atomic::AtomicBool,
    fail_next_outcome_write: std::sync::atomic::AtomicBool,
    fail_next_evaluation_begin: std::sync::atomic::AtomicBool,
    fail_next_evaluation_stage: std::sync::atomic::AtomicBool,
    fail_next_evaluation_finalization: std::sync::atomic::AtomicBool,
    fail_next_terminal_projection: std::sync::atomic::AtomicBool,
    fail_next_payment_settlement_intent: std::sync::atomic::AtomicBool,
    fail_next_budget_authorization: std::sync::atomic::AtomicBool,
    panic_capture_boundary: std::sync::atomic::AtomicU8,
    substitute_capture_participant: std::sync::atomic::AtomicBool,
    budget: std::sync::Arc<crate::budget_store::InMemoryBudgetStore>,
    pub(super) state: std::sync::Mutex<TestAdmissionState>,
}

impl TestAdmissionOperationStore {
    pub(super) fn new(
        fence: StoreMutationFence,
        original_authorities: std::sync::Arc<
            dyn crate::admission_operation::OriginalAdmissionAuthorities,
        >,
    ) -> Self {
        Self {
            original_authorities,
            caller_share_times: std::sync::Mutex::new(Vec::new()),
            recovery_pages: operation_store::TestRecoveryPages::default(),
            recovery_lease_faults: recovery_lease::TestRecoveryLeaseFaults::default(),
            native_recovery: native_acquisition::TestNative::default(),
            native_egress: native_egress::TestEgress::default(),
            native_dispatch_ledger: native_dispatch_ledger::TestLedger::default(),
            dpop_recovery: dpop_acquisition::TestDpop::default(),
            approval_recovery: governed_acquisition::TestApproval::default(),
            runtime_recovery: runtime_participant::TestRuntimeRecovery::default(),
            fence: std::sync::Mutex::new(fence),
            lose_next_begin_ack: std::sync::atomic::AtomicBool::new(false),
            fail_next_replay_read: std::sync::atomic::AtomicBool::new(false),
            replay_lookup_override: std::sync::Mutex::new(None),
            capture_pending_failure: std::sync::atomic::AtomicU8::new(0),
            lose_next_command_ack: std::sync::atomic::AtomicBool::new(false),
            fail_next_outcome_write: std::sync::atomic::AtomicBool::new(false),
            fail_next_evaluation_begin: std::sync::atomic::AtomicBool::new(false),
            fail_next_evaluation_stage: std::sync::atomic::AtomicBool::new(false),
            fail_next_evaluation_finalization: std::sync::atomic::AtomicBool::new(false),
            fail_next_terminal_projection: std::sync::atomic::AtomicBool::new(false),
            fail_next_payment_settlement_intent: std::sync::atomic::AtomicBool::new(false),
            fail_next_budget_authorization: std::sync::atomic::AtomicBool::new(false),
            panic_capture_boundary: std::sync::atomic::AtomicU8::new(0),
            substitute_capture_participant: std::sync::atomic::AtomicBool::new(false),
            budget: std::sync::Arc::new(crate::budget_store::InMemoryBudgetStore::new()),
            state: std::sync::Mutex::new(TestAdmissionState::default()),
        }
    }

    /// Keep the provider's retirement fence through the generic state write.
    fn check_generic_approval(
        &self,
        state: &TestAdmissionState,
        command: &AdmissionOperationCommand,
        result: &AdmissionCommandResult,
        trusted_now_unix_ms: u64,
    ) -> Result<
        Option<crate::admission_operation::OriginalThresholdAuthority>,
        AdmissionOperationStoreError,
    > {
        use crate::admission_operation::AdmissionOperationState::{
            ApprovalRequired, BudgetAuthorized, CapturePending, DispatchCommitted, ReadyToDispatch,
        };
        use crate::admission_operation::AdmissionOperationStoreError::Fenced;
        use crate::admission_operation::{AdmissionAuthorityUse, OriginalThresholdRoute};

        let (updated, usage) = match result {
            AdmissionCommandResult::Applied(op) => (op, AdmissionAuthorityUse::Fresh),
            AdmissionCommandResult::Idempotent(op) => (op, AdmissionAuthorityUse::Historical),
        };
        let saved = state.threshold.as_deref();
        state.qualify_generic_approval(command, updated, usage)?;
        // Expiry and compensation paths must still be able to close a hold.
        if !matches!(
            updated.state(),
            ApprovalRequired
                | BudgetAuthorized
                | ReadyToDispatch
                | CapturePending
                | DispatchCommitted
        ) {
            return Ok(None);
        }
        let Some(proposal) = updated.threshold_proposal() else {
            if saved.is_some()
                || updated.threshold_approval_requirement().is_some()
                || updated.threshold_proposal_hash() != updated.approval_set_hash()
            {
                return Err(Fenced);
            }
            return Ok(None);
        };
        let binding = updated.binding();
        let authority = self
            .original_authorities
            .resolve_threshold(binding, usage)?;
        if let Some(stored) = saved {
            if stored.route != authority.route()
                || stored.evidence.proposal() != proposal
                || trusted_now_unix_ms < stored.reserved_at_unix_ms
            {
                return Err(Fenced);
            }
            TestThresholdReservation::check(
                &authority,
                usage,
                updated,
                &stored.evidence,
                trusted_now_unix_ms,
            )?;
        } else {
            if authority.route() != OriginalThresholdRoute::CumulativeParked
                || !matches!(updated.state(), ApprovalRequired | BudgetAuthorized)
                || updated.approval_set_hash().is_some()
            {
                return Err(Fenced);
            }
            let requirement = updated.threshold_approval_requirement().ok_or(Fenced)?;
            authority.verify_proposal(binding, usage, proposal, requirement)?;
            proposal
                .validate_at(trusted_now_unix_ms / 1_000)
                .map_err(|_| Fenced)?;
        }
        Ok(Some(authority))
    }

    fn project_terminal(
        &self,
        source: &AdmissionOperationV1,
        claim: &UntrustedAdmissionRecoveryClaim,
        projection: &AdmissionTerminalProjection,
        usage: crate::admission_operation::AdmissionAuthorityUse,
    ) -> Result<AdmissionOperationV1, ReceiptStoreError> {
        let mismatch =
            || ReceiptStoreError::Conflict("terminal projection recovery claim mismatch".into());
        let context = projection.context();
        if claim.operation_id() != &context.operation_id
            || claim.coordinator_lease_id() != &context.coordinator_lease_id
            || claim.coordinator_lease_epoch() != context.coordinator_lease_epoch
            || claim.store_fence() != &context.store_fence
            || claim.claimed_version() != source.version()
            || context.trusted_time_unix_ms >= claim.expires_at_unix_ms()
        {
            return Err(mismatch());
        }
        let authority = self
            .original_authorities
            .resolve(source.binding(), usage)
            .map_err(|_| {
                ReceiptStoreError::Conflict("original test admission authority unavailable".into())
            })?;
        let claimant =
            crate::admission_operation::execution_nonce_coordinator_id(authority.dispatch_key())
                .map_err(|_| mismatch())?;
        if claim.claimant_id() != &claimant {
            return Err(mismatch());
        }
        // Rechecks the complete original binding and purpose, participants,
        // chronology, independent Receipt pin, signature and receipt metadata.
        source
            .apply_terminal_projection(
                projection,
                &self.admission_projection_capabilities(),
                &authority,
                usage,
            )
            .map_err(|error| ReceiptStoreError::Conflict(error.to_string()))
    }

    fn fail_next_outcome_write(&self) {
        self.fail_next_outcome_write.store(true, Ordering::SeqCst);
    }

    fn fail_next_terminal_projection(&self) {
        self.fail_next_terminal_projection
            .store(true, Ordering::SeqCst);
    }

    fn fail_next_evaluation_begin(&self) {
        self.fail_next_evaluation_begin
            .store(true, Ordering::SeqCst);
    }

    fn fail_next_evaluation_stage(&self) {
        self.fail_next_evaluation_stage
            .store(true, Ordering::SeqCst);
    }

    fn fail_next_evaluation_finalization(&self) {
        self.fail_next_evaluation_finalization
            .store(true, Ordering::SeqCst);
    }

    fn outcome_versions(&self) -> (Option<u64>, Option<u64>) {
        let state = self.state.lock().expect("test admission state lock");
        (
            state
                .post_return_evaluation
                .as_ref()
                .map(PostReturnEvaluationRecordV1::version),
            state
                .tool_outcome
                .as_ref()
                .map(ToolOutcomeRecordV1::version),
        )
    }

    fn rotate_fence(&self, fence: StoreMutationFence) {
        *self.fence.lock().expect("test admission fence lock") = fence;
    }

    pub(in crate::kernel) fn operation(&self) -> AdmissionOperationV1 {
        self.state
            .lock()
            .expect("test admission state lock")
            .operation
            .clone()
            .expect("retained operation")
    }

    fn has_operation(&self) -> bool {
        self.state
            .lock()
            .expect("test admission state lock")
            .operation
            .is_some()
    }

    fn payment_journal(&self) -> Option<crate::payment::PaymentJournalRecord> {
        self.state
            .lock()
            .expect("test admission state lock")
            .payment_journal
            .clone()
    }

    fn payment_release_evidence(
        &self,
    ) -> Option<crate::tool_outcome::PersistedMonetaryReleaseEvidenceV1> {
        self.state
            .lock()
            .expect("test admission state lock")
            .payment_release_evidence
            .clone()
    }

    fn fail_next_payment_settlement_intent(&self) {
        self.fail_next_payment_settlement_intent
            .store(true, Ordering::SeqCst);
    }

    fn fail_next_budget_authorization(&self) {
        self.fail_next_budget_authorization
            .store(true, Ordering::SeqCst);
    }

    pub(in crate::kernel) fn budget_store(
        &self,
    ) -> std::sync::Arc<crate::budget_store::InMemoryBudgetStore> {
        self.budget.clone()
    }

    fn require_fence(
        &self,
        fence: &StoreMutationFence,
    ) -> Result<(), AdmissionOperationStoreError> {
        (fence == &*self.fence.lock().expect("test admission fence lock"))
            .then_some(())
            .ok_or(AdmissionOperationStoreError::Fenced)
    }
}

impl ReceiptStore for TestAdmissionOperationStore {
    fn opening_status(
        &self,
        _receipt_id: &str,
    ) -> Result<crate::receipt_store::OpeningStatus, crate::receipt_store::ReceiptStoreError> {
        Ok(crate::receipt_store::OpeningStatus::Unknown)
    }
    fn read_openings(
        &self,
        _receipt_id: &str,
        _scope: &crate::receipt_store::OpeningReadScope,
    ) -> Result<crate::receipt_store::OpeningState, crate::receipt_store::ReceiptStoreError> {
        Ok(crate::receipt_store::OpeningState::Unknown)
    }
    fn erase_openings(
        &self,
        _receipt_id: &str,
        _erased_at: u64,
    ) -> Result<(), crate::receipt_store::ReceiptStoreError> {
        Err(crate::receipt_store::ReceiptStoreError::Unsupported(
            "test double holds no receipt openings".to_string(),
        ))
    }
    fn append_chio_receipt(
        &self,
        _receipt: &chio_core::receipt::body::ChioReceipt,
    ) -> Result<(), ReceiptStoreError> {
        Err(ReceiptStoreError::Unsupported(
            "test admissions require a terminal projection".to_owned(),
        ))
    }

    fn admission_projection_capabilities(&self) -> AdmissionProjectionCapabilities {
        AdmissionProjectionCapabilities {
            operation_terminal: true,
            tool_outcome: true,
            payment_terminal: true,
            incident_terminal: true,
            ..AdmissionProjectionCapabilities::default()
        }
    }

    fn commit_admission_projection(
        &self,
        projection: &AdmissionTerminalProjection,
    ) -> Result<AdmissionTerminal, ReceiptStoreError> {
        if self
            .fail_next_terminal_projection
            .swap(false, Ordering::SeqCst)
        {
            return Err(ReceiptStoreError::Conflict(
                "injected terminal projection failure".to_owned(),
            ));
        }
        let mut state = self.state.lock().map_err(|_| {
            ReceiptStoreError::Conflict("test admission state lock poisoned".to_owned())
        })?;
        let operation = state
            .operation
            .clone()
            .ok_or_else(|| ReceiptStoreError::NotFound("test admission operation".to_owned()))?;
        let claim = state.claim.as_ref().ok_or_else(|| {
            ReceiptStoreError::Conflict("terminal projection has no recovery claim".to_owned())
        })?;
        let fence = self.fence.lock().map_err(|_| {
            ReceiptStoreError::Conflict("test admission fence lock poisoned".into())
        })?;
        if *fence != projection.context().store_fence
            || state.terminal_evidence.is_some()
            || state.receipt.is_some()
        {
            return Err(ReceiptStoreError::Conflict(
                "test terminal projection is fenced".into(),
            ));
        }
        let updated = self.project_terminal(
            &operation,
            claim,
            projection,
            crate::admission_operation::AdmissionAuthorityUse::Fresh,
        )?;
        let replay = updated
            .terminal_replay()
            .cloned()
            .ok_or_else(|| ReceiptStoreError::Conflict("terminal replay is absent".to_owned()))?;
        let evidence = Box::new(TestTerminalEvidence {
            source: operation,
            claim: claim.clone(),
            projection: projection.clone(),
            canonical: projection
                .canonical_projection()
                .map_err(|error| ReceiptStoreError::Canonical(error.to_string()))?,
        });
        let receipt = evidence
            .receipt_bytes(&replay)?
            .map(|bytes| {
                chio_core::canonical::UntrustedJsonText::from_wire(
                    bytes,
                    crate::admission_operation::MAX_ADMISSION_TERMINAL_RECORD_BYTES,
                )?
                .decode_canonical::<ChioReceipt>()
            })
            .transpose()?;
        state.terminal_evidence = Some(evidence);
        state.receipt = receipt;
        state.operation = Some(updated.clone());
        state.claim = None;
        Ok(AdmissionTerminal {
            operation_id: updated.binding().operation_id().clone(),
            state: updated.state(),
            replay,
        })
    }

    fn load_chio_receipt(
        &self,
        receipt_id: &str,
    ) -> Result<Option<chio_core::receipt::body::ChioReceipt>, ReceiptStoreError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| {
                ReceiptStoreError::Conflict("test admission state lock poisoned".to_owned())
            })?
            .receipt
            .as_ref()
            .filter(|receipt| receipt.id == receipt_id)
            .cloned())
    }

    fn append_child_receipt(
        &self,
        _receipt: &chio_core::receipt::lineage::ChildRequestReceipt,
    ) -> Result<(), ReceiptStoreError> {
        Err(ReceiptStoreError::Unsupported(
            "test child receipt persistence".to_owned(),
        ))
    }
}

struct QualifiedDurablePaymentAdapter {
    authorization_references: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    settlement_actions: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
    settlement_references: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl PaymentAdapter for QualifiedDurablePaymentAdapter {
    fn egress_allowance_digest(&self) -> &str {
        crate::payment::EMPTY_PRIVATE_NETWORK_ALLOWANCE_DIGEST
    }

    fn rail_id(&self) -> &'static str {
        "test-reversible"
    }

    fn rail_mode(&self) -> Option<PaymentRailMode> {
        Some(PaymentRailMode::ReversibleHold)
    }

    fn authorize(
        &self,
        request: &PaymentAuthorizeRequest,
    ) -> Result<PaymentAuthorization, PaymentError> {
        self.authorization_references
            .lock()
            .map_err(|_| PaymentError::RailError("test payment lock poisoned".to_owned()))?
            .push(request.reference.clone());
        Ok(PaymentAuthorization {
            authorization_id: "authorization-durable".to_owned(),
            state: PaymentAuthorizationState::Held,
            metadata: serde_json::json!({}),
        })
    }

    fn capture(
        &self,
        authorization_id: &str,
        _amount_units: u64,
        _currency: &str,
        reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        self.settlement_actions
            .lock()
            .map_err(|_| PaymentError::RailError("test payment lock poisoned".to_owned()))?
            .push("capture");
        self.settlement_references
            .lock()
            .map_err(|_| PaymentError::RailError("test payment lock poisoned".to_owned()))?
            .push(reference.to_owned());
        Ok(PaymentResult {
            transaction_id: authorization_id.to_owned(),
            settlement_status: RailSettlementStatus::Settled,
            metadata: serde_json::json!({}),
        })
    }

    fn release(
        &self,
        authorization_id: &str,
        reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        self.settlement_actions
            .lock()
            .map_err(|_| PaymentError::RailError("test payment lock poisoned".to_owned()))?
            .push("release");
        self.settlement_references
            .lock()
            .map_err(|_| PaymentError::RailError("test payment lock poisoned".to_owned()))?
            .push(reference.to_owned());
        Ok(PaymentResult {
            transaction_id: authorization_id.to_owned(),
            settlement_status: RailSettlementStatus::Released,
            metadata: serde_json::json!({}),
        })
    }

    fn refund(
        &self,
        transaction_id: &str,
        _amount_units: u64,
        _currency: &str,
        _reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        Ok(PaymentResult {
            transaction_id: transaction_id.to_owned(),
            settlement_status: RailSettlementStatus::Refunded,
            metadata: serde_json::json!({}),
        })
    }

    fn replayed_authorization_metadata(&self, _: &str) -> Result<serde_json::Value, PaymentError> {
        Ok(serde_json::json!({}))
    }
}

impl QualifiedAdmissionProjectionStore for TestAdmissionOperationStore {
    fn load_terminal_receipt_bytes(
        &self,
        expected: &AdmissionOperationV1,
        active_fence: &StoreMutationFence,
    ) -> Result<Vec<u8>, ReceiptStoreError> {
        let mismatch =
            || ReceiptStoreError::Conflict("test terminal receipt evidence mismatch".into());
        let state = self.state.lock().map_err(|_| mismatch())?;
        let fence = self.fence.lock().map_err(|_| mismatch())?;
        let saved = state.terminal_evidence.as_deref().ok_or_else(mismatch)?;
        let historical = &saved.projection.context().store_fence;
        if &*fence != active_fence
            || historical.store_uuid != active_fence.store_uuid
            || (historical != active_fence && historical.owner_epoch >= active_fence.owner_epoch)
            || active_fence.owner_epoch > crate::admission_operation::I_JSON_MAX_SAFE_INTEGER
            || AdmissionIdentifier::try_new("store_lease_id", &active_fence.lease_id).is_err()
            || state.operation.as_ref() != Some(expected)
        {
            return Err(mismatch());
        }
        let replay = expected.terminal_replay().ok_or_else(mismatch)?;
        let bytes = saved.receipt_bytes(replay)?.ok_or_else(mismatch)?;
        let verified = self.project_terminal(
            &saved.source,
            &saved.claim,
            &saved.projection,
            crate::admission_operation::AdmissionAuthorityUse::Historical,
        )?;
        if &verified != expected {
            return Err(mismatch());
        }
        let receipt = state.receipt.as_ref().ok_or_else(mismatch)?;
        if chio_core::canonical::canonical_json_bytes(receipt).map_err(|_| mismatch())? != bytes {
            return Err(mismatch());
        }
        Ok(bytes.to_vec())
    }

    fn reserve_threshold_approval_and_commit_admission(
        &self,
        command: &AdmissionOperationCommand,
        reservation: &crate::ThresholdApprovalReplayReservationV1,
        trusted_now_unix_ms: u64,
    ) -> Result<AdmissionCommandResult, AdmissionOperationStoreError> {
        use crate::admission_operation::AdmissionAttachment::{
            ApprovalSetHash, ThresholdApprovalRequirement, ThresholdProposal, ThresholdProposalHash,
        };
        use crate::admission_operation::AdmissionOperationStoreError::Fenced;
        use crate::admission_operation::{AdmissionAuthorityUse, OriginalThresholdRoute};

        let mut state = self.state.lock().map_err(|_| Fenced)?;
        let fence = self.fence.lock().map_err(|_| Fenced)?;
        let operation = state
            .operation
            .as_ref()
            .filter(|op| op.binding().operation_id() == command.operation_id())
            .ok_or(AdmissionOperationStoreError::NotFound)?;
        let lease = command.recovery_lease();
        if lease.store_fence() != &*fence
            || state.claim.as_ref() != Some(lease.untrusted_claim())
            || command.next_state() != Some(AdmissionOperationState::ApprovalReserved)
            || command.terminal_replay().is_some()
            || command.last_error().is_some()
        {
            return Err(Fenced);
        }
        // Pure transition checks lease expiry, version, attachment conflicts
        // and state legality before we decide whether this is a new write.
        let result = operation.apply_command(command, trusted_now_unix_ms)?;
        let (updated, usage) = match &result {
            AdmissionCommandResult::Applied(op) => (op, AdmissionAuthorityUse::Fresh),
            AdmissionCommandResult::Idempotent(op) => (op, AdmissionAuthorityUse::Historical),
        };
        let binding = operation.binding();
        let authority = self
            .original_authorities
            .resolve_threshold(binding, usage)?;
        let route = authority.route();
        match (route, command.attachments()) {
            (
                OriginalThresholdRoute::CumulativeParked,
                [ThresholdProposalHash(_), ApprovalSetHash(_)],
            ) => {}
            (
                OriginalThresholdRoute::Direct,
                [ThresholdProposalHash(_), ApprovalSetHash(_), ThresholdProposal(p), ThresholdApprovalRequirement(r)],
            ) if p.as_ref() == reservation.proposal()
                && r.as_ref() == reservation.requirement() => {}
            _ => return Err(Fenced),
        }
        TestThresholdReservation::check(
            &authority,
            usage,
            updated,
            reservation,
            trusted_now_unix_ms,
        )?;
        if usage == AdmissionAuthorityUse::Historical {
            let stored = state.threshold.as_deref().ok_or(Fenced)?;
            if stored.route != route
                || trusted_now_unix_ms < stored.reserved_at_unix_ms
                || updated.threshold_proposal() != Some(stored.evidence.proposal())
                || stored.evidence.proposal().body() != reservation.proposal().body()
                || !stored.evidence.same_verified_set(reservation)
            {
                return Err(Fenced);
            }
            TestThresholdReservation::check(
                &authority,
                usage,
                updated,
                &stored.evidence,
                stored.reserved_at_unix_ms,
            )?;
            return Ok(result);
        }

        let parked = route == OriginalThresholdRoute::CumulativeParked;
        if state.threshold.is_some()
            || operation.approval_set_hash().is_some()
            || parked != operation.threshold_proposal().is_some()
            || parked != operation.threshold_proposal_hash().is_some()
            || parked != operation.threshold_approval_requirement().is_some()
            || updated.threshold_proposal() != Some(reservation.proposal())
        {
            return Err(Fenced);
        }
        state.threshold = Some(Box::new(TestThresholdReservation {
            route,
            reserved_at_unix_ms: trusted_now_unix_ms,
            evidence: reservation.clone(),
        }));
        state.operation = Some(updated.clone());
        state.claim = None;
        let lost_ack = self.lose_next_command_ack.swap(false, Ordering::SeqCst);
        // Publish under both the serving lease and the host's rotation fence.
        drop(state);
        if lost_ack {
            return Err(AdmissionOperationStoreError::OutcomeUnknown(
                "injected command acknowledgement loss".into(),
            ));
        }
        Ok(result)
    }

    fn load_payment_journal(
        &self,
        operation_id: &str,
        active_fence: &StoreMutationFence,
    ) -> Result<
        Option<crate::payment::PaymentJournalRecord>,
        crate::receipt_store::AdmissionPaymentJournalError,
    > {
        self.require_fence(active_fence)
            .map_err(|_| crate::receipt_store::AdmissionPaymentJournalError::Fenced)?;
        Ok(self
            .state
            .lock()
            .map_err(|_| {
                crate::receipt_store::AdmissionPaymentJournalError::Invariant(
                    "test admission state lock poisoned".to_owned(),
                )
            })?
            .payment_journal
            .as_ref()
            .filter(|journal| journal.operation_id == operation_id)
            .cloned())
    }

    fn advance_payment_journal(
        &self,
        advance: crate::receipt_store::AdmissionPaymentJournalAdvance<'_>,
    ) -> Result<
        crate::payment::PaymentJournalRecord,
        crate::receipt_store::AdmissionPaymentJournalError,
    > {
        let crate::receipt_store::AdmissionPaymentJournalAdvance {
            operation,
            recovery_lease,
            expected,
            transition,
            release_evidence,
            active_fence,
            trusted_now_unix_ms: _,
        } = advance;
        self.require_fence(active_fence)
            .map_err(|_| crate::receipt_store::AdmissionPaymentJournalError::Fenced)?;
        let desired = expected.apply_transition(transition).map_err(|error| {
            crate::receipt_store::AdmissionPaymentJournalError::Invariant(error.to_string())
        })?;
        let mut state = self.state.lock().map_err(|_| {
            crate::receipt_store::AdmissionPaymentJournalError::Invariant(
                "test admission state lock poisoned".to_owned(),
            )
        })?;
        if state.operation.as_ref() != Some(operation)
            || state.claim.as_ref() != Some(recovery_lease.untrusted_claim())
        {
            return Err(crate::receipt_store::AdmissionPaymentJournalError::Fenced);
        }
        match (transition, release_evidence) {
            (
                crate::payment::PaymentJournalTransition::BeginRelease { authority }
                | crate::payment::PaymentJournalTransition::BeginPrepaymentRefund { authority },
                Some(evidence),
            ) => {
                let persisted = evidence.to_persisted();
                if persisted.operation_id.as_str() != authority.operation_id
                    || persisted.operation_version != authority.operation_version
                    || persisted.evidence_id.as_str() != authority.evidence_id
                    || persisted.bundle_digest.as_str() != authority.evidence_digest
                {
                    return Err(
                        crate::receipt_store::AdmissionPaymentJournalError::Invariant(
                            "test release evidence binding mismatch".to_owned(),
                        ),
                    );
                }
                if state
                    .payment_release_evidence
                    .as_ref()
                    .is_some_and(|stored| stored != &persisted)
                {
                    return Err(
                        crate::receipt_store::AdmissionPaymentJournalError::Conflict(
                            "test release evidence replay mismatch".to_owned(),
                        ),
                    );
                }
                state.payment_release_evidence = Some(persisted);
            }
            (
                crate::payment::PaymentJournalTransition::BeginRelease { .. }
                | crate::payment::PaymentJournalTransition::BeginPrepaymentRefund { .. },
                None,
            )
            | (_, Some(_)) => {
                return Err(
                    crate::receipt_store::AdmissionPaymentJournalError::Invariant(
                        "test release transition evidence mismatch".to_owned(),
                    ),
                );
            }
            (_, None) => {}
        }
        if state.payment_journal.as_ref() == Some(&desired) {
            return Ok(desired);
        }
        if state.payment_journal.as_ref() != Some(expected) {
            return Err(
                crate::receipt_store::AdmissionPaymentJournalError::Conflict(
                    "test payment journal compare-and-set conflicted".to_owned(),
                ),
            );
        }
        state.payment_journal = Some(desired.clone());
        Ok(desired)
    }

    fn begin_payment_settlement(
        &self,
        begin: crate::receipt_store::AdmissionPaymentSettlementBegin<'_>,
    ) -> Result<
        crate::receipt_store::AdmissionPaymentSettlement,
        crate::receipt_store::AdmissionPaymentJournalError,
    > {
        if self
            .fail_next_payment_settlement_intent
            .swap(false, Ordering::SeqCst)
        {
            return Err(
                crate::receipt_store::AdmissionPaymentJournalError::OutcomeUnknown(
                    "injected payment settlement intent failure".to_owned(),
                ),
            );
        }
        let journal = match begin.transition {
            Some(transition) => self.advance_payment_journal(
                crate::receipt_store::AdmissionPaymentJournalAdvance {
                    operation: begin.operation,
                    recovery_lease: begin.recovery_lease,
                    expected: begin.expected,
                    transition,
                    release_evidence: begin.release_evidence,
                    active_fence: begin.active_fence,
                    trusted_now_unix_ms: begin.trusted_now_unix_ms,
                },
            )?,
            None => {
                if begin.release_evidence.is_some() {
                    return Err(
                        crate::receipt_store::AdmissionPaymentJournalError::Invariant(
                            "test payment settlement evidence requires a transition".to_owned(),
                        ),
                    );
                }
                self.load_payment_journal(
                    begin.operation.binding().operation_id().as_str(),
                    begin.active_fence,
                )?
                .filter(|journal| journal == begin.expected)
                .ok_or_else(|| {
                    crate::receipt_store::AdmissionPaymentJournalError::Conflict(
                        "test payment settlement journal changed".to_owned(),
                    )
                })?
            }
        };
        let budget = crate::budget_store::BudgetStore::reconcile_budget_hold(
            self.budget.as_ref(),
            begin.budget_reconcile,
        )
        .map_err(|error| {
            crate::receipt_store::AdmissionPaymentJournalError::Invariant(error.to_string())
        })?;
        Ok(crate::receipt_store::AdmissionPaymentSettlement {
            journal,
            budget,
            budget_already_reconciled: false,
        })
    }

    fn authorize_budget_and_commit_admission(
        &self,
        operation: &AdmissionOperationV1,
        recovery_lease: &crate::admission_operation::AdmissionRecoveryLease,
        request: crate::budget_store::BudgetAuthorizeHoldRequest,
        payment_journal: Option<crate::payment::PaymentJournalRecord>,
        credit_exposure: Option<chio_credit::obligation::CreditExposureReservationRequest>,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<
        crate::receipt_store::AdmissionBudgetAuthorization,
        crate::receipt_store::AdmissionBudgetAuthorizationError,
    > {
        self.require_fence(active_fence)
            .map_err(|_| crate::receipt_store::AdmissionBudgetAuthorizationError::Fenced)?;
        request.validate().map_err(|error| {
            crate::receipt_store::AdmissionBudgetAuthorizationError::Invariant(error.to_string())
        })?;
        if operation.binding().participant_requirements().payment != payment_journal.is_some()
            || operation
                .binding()
                .participant_requirements()
                .credit_exposure
                != credit_exposure.is_some()
        {
            return Err(
                crate::receipt_store::AdmissionBudgetAuthorizationError::Invariant(
                    "test monetary participant mismatch".to_owned(),
                ),
            );
        }
        if let Some(credit_exposure) = credit_exposure.as_ref() {
            credit_exposure.validate().map_err(|error| {
                crate::receipt_store::AdmissionBudgetAuthorizationError::Invariant(
                    error.to_string(),
                )
            })?;
            if credit_exposure.operation_id != operation.binding().operation_id().as_str()
                || credit_exposure.request_id != operation.replay_key().request_id.as_str()
            {
                return Err(
                    crate::receipt_store::AdmissionBudgetAuthorizationError::Invariant(
                        "test credit exposure participant mismatch".to_owned(),
                    ),
                );
            }
        }
        if let Some(journal) = payment_journal.as_ref() {
            journal.validate().map_err(|error| {
                crate::receipt_store::AdmissionBudgetAuthorizationError::Invariant(
                    error.to_string(),
                )
            })?;
        }
        if self
            .fail_next_budget_authorization
            .swap(false, Ordering::SeqCst)
        {
            return Err(
                crate::receipt_store::AdmissionBudgetAuthorizationError::Invariant(
                    "authorization backend unavailable".to_owned(),
                ),
            );
        }
        let request_for_replay = request.clone();
        let decision =
            crate::budget_store::BudgetStore::authorize_budget_hold(self.budget.as_ref(), request)
                .map_err(|error| {
                    crate::receipt_store::AdmissionBudgetAuthorizationError::Invariant(
                        error.to_string(),
                    )
                })?;
        let mut state = self.state.lock().map_err(|_| {
            crate::receipt_store::AdmissionBudgetAuthorizationError::Invariant(
                "test admission state lock poisoned".to_owned(),
            )
        })?;
        let stored = state.operation.clone().ok_or_else(|| {
            crate::receipt_store::AdmissionBudgetAuthorizationError::Invariant(
                "test admission operation is absent".to_owned(),
            )
        })?;
        if &stored != operation {
            return Err(crate::receipt_store::AdmissionBudgetAuthorizationError::Fenced);
        }
        if stored.state() == AdmissionOperationState::BudgetAuthorized {
            let journal_matches = match (&state.payment_journal, &payment_journal) {
                (None, None) => true,
                (Some(stored), Some(proposed)) => stored.matches_hold_replay(proposed),
                _ => false,
            };
            if state.budget_authorization.as_ref() != Some(&request_for_replay) || !journal_matches
            {
                return Err(
                    crate::receipt_store::AdmissionBudgetAuthorizationError::Invariant(
                        "test combined authorization replay mismatch".to_owned(),
                    ),
                );
            }
            return Ok(crate::receipt_store::AdmissionBudgetAuthorization {
                decision,
                operation: stored,
            });
        }
        if !matches!(
            decision,
            crate::budget_store::BudgetAuthorizeHoldDecision::Authorized(_)
        ) {
            return Ok(crate::receipt_store::AdmissionBudgetAuthorization {
                decision,
                operation: stored,
            });
        }
        if state.claim.as_ref() != Some(recovery_lease.untrusted_claim()) {
            return Err(crate::receipt_store::AdmissionBudgetAuthorizationError::Fenced);
        }
        let hold_id = request_for_replay.hold_id.as_deref().ok_or_else(|| {
            crate::receipt_store::AdmissionBudgetAuthorizationError::Invariant(
                "test combined authorization omitted hold_id".to_owned(),
            )
        })?;
        let mut attachments = vec![AdmissionAttachment::BudgetHoldId(
            AdmissionIdentifier::try_new("budget_hold_id", hold_id.to_owned())?,
        )];
        if stored.binding().participant_requirements().payment {
            attachments.push(AdmissionAttachment::PaymentParticipantId(
                AdmissionIdentifier::try_new(
                    "payment_participant_id",
                    stored.binding().operation_id().as_str().to_owned(),
                )?,
            ));
        }
        let command = AdmissionOperationCommand::new(
            stored.binding().operation_id().clone(),
            stored.version(),
            recovery_lease.clone(),
            attachments,
            Some(AdmissionOperationState::BudgetAuthorized),
            None,
            None,
        )?;
        let updated = stored
            .apply_command(&command, trusted_now_unix_ms)?
            .into_operation();
        state.operation = Some(updated.clone());
        state.claim = None;
        state.budget_authorization = Some(request_for_replay);
        state.payment_journal = payment_journal;
        Ok(crate::receipt_store::AdmissionBudgetAuthorization {
            decision,
            operation: updated,
        })
    }

    fn capture_invocation_and_commit_dispatch(
        &self,
        operation: &AdmissionOperationV1,
        recovery_lease: &crate::admission_operation::AdmissionRecoveryLease,
        request: crate::budget_store::BudgetCaptureInvocationRequest,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<crate::receipt_store::AdmissionBudgetCapture, AdmissionCaptureError> {
        let panic_boundary = self.panic_capture_boundary.swap(0, Ordering::SeqCst);
        assert_ne!(panic_boundary, 1, "injected panic before capture mutation");
        self.require_fence(active_fence)
            .map_err(|_| AdmissionCaptureError::Fenced)?;
        request
            .validate()
            .map_err(|error| AdmissionCaptureError::Invariant(error.to_string()))?;
        if operation.state() != AdmissionOperationState::CapturePending
            || operation.binding().capability_id().as_str() != request.capability_id
            || operation
                .budget_hold_id()
                .is_none_or(|hold_id| hold_id.as_str() != request.hold_id)
        {
            return Err(AdmissionCaptureError::Invariant(
                "test combined capture binding mismatch".to_owned(),
            ));
        }
        let decision = crate::budget_store::BudgetStore::capture_invocation_reservations(
            self.budget.as_ref(),
            request,
        )
        .map_err(|error| AdmissionCaptureError::Invariant(error.to_string()))?;
        let command = AdmissionOperationCommand::new(
            operation.binding().operation_id().clone(),
            operation.version(),
            recovery_lease.clone(),
            Vec::new(),
            Some(AdmissionOperationState::DispatchCommitted),
            None,
            None,
        )
        .map_err(AdmissionCaptureError::Operation)?;
        let operation = self
            .compare_and_swap(&command, trusted_now_unix_ms)
            .map(AdmissionCommandResult::into_operation)
            .map_err(|error| AdmissionCaptureError::Invariant(error.to_string()))?;
        assert_ne!(
            panic_boundary, 2,
            "injected panic after dispatch commitment"
        );
        let operation = if self
            .substitute_capture_participant
            .swap(false, Ordering::SeqCst)
        {
            return_context::substitute_captured_participant(operation)?
        } else {
            operation
        };
        Ok(crate::receipt_store::AdmissionBudgetCapture {
            decision,
            operation,
        })
    }

    fn list_admission_receipts_after(
        &self,
        after_receipt_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<chio_core::receipt::body::ChioReceipt>, ReceiptStoreError> {
        let receipt = self
            .state
            .lock()
            .map_err(|_| {
                ReceiptStoreError::Conflict("test admission state lock poisoned".to_owned())
            })?
            .receipt
            .clone();
        Ok(receipt
            .into_iter()
            .filter(|receipt| after_receipt_id.is_none_or(|after| receipt.id.as_str() > after))
            .take(limit)
            .collect())
    }
}

impl ToolOutcomeStore for TestAdmissionOperationStore {
    fn record_tool_returned(
        &self,
        operation: &AdmissionOperationV1,
        recovery_lease: &crate::admission_operation::AdmissionRecoveryLease,
        blob: &CanonicalInvocationBlobV1,
        record: &ToolOutcomeRecordV1,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<ToolOutcomeInsertResultV1, ToolOutcomeStoreError> {
        self.require_fence(active_fence)
            .map_err(|_| ToolOutcomeStoreError::Fenced)?;
        record
            .validate_for_store_insert(operation, blob, active_fence, trusted_now_unix_ms)
            .map_err(|error| ToolOutcomeStoreError::Invariant(error.to_string()))?;
        if self.fail_next_outcome_write.swap(false, Ordering::SeqCst) {
            return Err(ToolOutcomeStoreError::Unavailable(
                "injected tool outcome write failure".to_owned(),
            ));
        }
        let mut state = self.state.lock().expect("test admission state lock");
        let current = state
            .operation
            .as_ref()
            .filter(|current| *current == operation)
            .cloned()
            .ok_or(ToolOutcomeStoreError::CasConflict)?;
        if let Some(existing) = state.tool_outcome.as_ref() {
            if !existing.same_immutable_outcome(record) {
                return Err(ToolOutcomeStoreError::Conflict);
            }
            return Ok(ToolOutcomeInsertResultV1::ExactReplay {
                outcome: existing.clone(),
                operation: current,
            });
        }
        let command = crate::tool_outcome::finalizing_outcome_command(
            operation,
            recovery_lease.clone(),
            record.outcome_id().clone(),
        )
        .map_err(|error| ToolOutcomeStoreError::Invariant(error.to_string()))?;
        let finalizing = current
            .apply_command(&command, trusted_now_unix_ms)
            .map_err(|error| ToolOutcomeStoreError::Invariant(error.to_string()))?
            .into_operation();
        let raw = RawInvocationOutcomeV1::from_canonical_bytes(blob.bytes())
            .map_err(|error| ToolOutcomeStoreError::Invariant(error.to_string()))?;
        state.raw_outcome = Some(raw);
        state.tool_outcome = Some(record.clone());
        state.operation = Some(finalizing.clone());
        Ok(ToolOutcomeInsertResultV1::Inserted {
            outcome: record.clone(),
            operation: finalizing,
        })
    }

    fn lookup_by_operation(
        &self,
        operation_id: &AdmissionOperationId,
    ) -> Result<Option<ToolOutcomeRecordV1>, ToolOutcomeStoreError> {
        Ok(self
            .state
            .lock()
            .expect("test admission state lock")
            .tool_outcome
            .as_ref()
            .filter(|outcome| outcome.operation_id() == operation_id)
            .cloned())
    }

    fn load_raw_invocation_by_operation(
        &self,
        operation_id: &AdmissionOperationId,
    ) -> Result<Option<RawInvocationOutcomeV1>, ToolOutcomeStoreError> {
        let state = self.state.lock().expect("test admission state lock");
        Ok(state
            .tool_outcome
            .as_ref()
            .filter(|outcome| outcome.operation_id() == operation_id)
            .and(state.raw_outcome.clone()))
    }

    fn lookup_post_return_evaluation(
        &self,
        operation_id: &AdmissionOperationId,
    ) -> Result<Option<PostReturnEvaluationRecordV1>, ToolOutcomeStoreError> {
        let state = self.state.lock().expect("test admission state lock");
        Ok(state
            .post_return_evaluation
            .as_ref()
            .filter(|evaluation| evaluation.operation_id() == operation_id)
            .cloned())
    }

    fn begin_post_return_evaluation(
        &self,
        recovery_lease: &crate::admission_operation::AdmissionRecoveryLease,
        record: &PostReturnEvaluationRecordV1,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<PostReturnEvaluationRecordV1, ToolOutcomeStoreError> {
        self.require_fence(active_fence)
            .map_err(|_| ToolOutcomeStoreError::Fenced)?;
        let mut state = self.state.lock().expect("test admission state lock");
        let operation = state
            .operation
            .as_ref()
            .ok_or(ToolOutcomeStoreError::NotFound)?;
        let outcome = state
            .tool_outcome
            .as_ref()
            .ok_or(ToolOutcomeStoreError::NotFound)?;
        if state.claim.as_ref() != Some(recovery_lease.untrusted_claim()) {
            return Err(ToolOutcomeStoreError::Fenced);
        }
        record
            .validate_against(operation, outcome)
            .and_then(|_| record.validate_for_store_mutation(trusted_now_unix_ms))
            .map_err(|error| ToolOutcomeStoreError::Invariant(error.to_string()))?;
        if self
            .fail_next_evaluation_begin
            .swap(false, Ordering::SeqCst)
        {
            return Err(ToolOutcomeStoreError::Unavailable(
                "injected evaluation begin failure".to_owned(),
            ));
        }
        match state.post_return_evaluation.as_ref() {
            Some(existing) if existing == record => Ok(existing.clone()),
            Some(_) => Err(ToolOutcomeStoreError::Conflict),
            None => {
                state.post_return_evaluation = Some(record.clone());
                Ok(record.clone())
            }
        }
    }

    fn stage_post_return_evaluation(
        &self,
        operation_id: &AdmissionOperationId,
        expected_version: u64,
        recovery_lease: &crate::admission_operation::AdmissionRecoveryLease,
        next: &PostReturnEvaluationRecordV1,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<PostReturnEvaluationRecordV1, ToolOutcomeStoreError> {
        self.require_fence(active_fence)
            .map_err(|_| ToolOutcomeStoreError::Fenced)?;
        let mut state = self.state.lock().expect("test admission state lock");
        if state.claim.as_ref() != Some(recovery_lease.untrusted_claim()) {
            return Err(ToolOutcomeStoreError::Fenced);
        }
        let current = state
            .post_return_evaluation
            .as_ref()
            .filter(|evaluation| evaluation.operation_id() == operation_id)
            .cloned()
            .ok_or(ToolOutcomeStoreError::NotFound)?;
        if current.version() != expected_version {
            return Err(ToolOutcomeStoreError::CasConflict);
        }
        validate_evaluation_store_successor(&current, next)
            .and_then(|_| next.validate_for_store_mutation(trusted_now_unix_ms))
            .map_err(|error| ToolOutcomeStoreError::Invariant(error.to_string()))?;
        if self
            .fail_next_evaluation_stage
            .swap(false, Ordering::SeqCst)
        {
            return Err(ToolOutcomeStoreError::Unavailable(
                "injected evaluation stage failure".to_owned(),
            ));
        }
        state.post_return_evaluation = Some(next.clone());
        Ok(next.clone())
    }

    fn finalize_post_return(
        &self,
        operation_id: &AdmissionOperationId,
        expected_evaluation_version: u64,
        recovery_lease: &crate::admission_operation::AdmissionRecoveryLease,
        terminal_evaluation: &PostReturnEvaluationRecordV1,
        expected_outcome_version: u64,
        terminal_outcome: &ToolOutcomeRecordV1,
        resolved_output: Option<&CanonicalResolvedOutputBlobV1>,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<(PostReturnEvaluationRecordV1, ToolOutcomeRecordV1), ToolOutcomeStoreError> {
        self.require_fence(active_fence)
            .map_err(|_| ToolOutcomeStoreError::Fenced)?;
        let mut state = self.state.lock().expect("test admission state lock");
        if state.claim.as_ref() != Some(recovery_lease.untrusted_claim()) {
            return Err(ToolOutcomeStoreError::Fenced);
        }
        let operation = state
            .operation
            .as_ref()
            .ok_or(ToolOutcomeStoreError::NotFound)?;
        let current_outcome = state
            .tool_outcome
            .as_ref()
            .ok_or(ToolOutcomeStoreError::NotFound)?;
        let current_evaluation = state
            .post_return_evaluation
            .as_ref()
            .filter(|evaluation| evaluation.operation_id() == operation_id)
            .ok_or(ToolOutcomeStoreError::NotFound)?;
        if current_evaluation.version() != expected_evaluation_version
            || current_outcome.version() != expected_outcome_version
        {
            return Err(ToolOutcomeStoreError::CasConflict);
        }
        validate_terminal_store_pair(
            operation,
            current_outcome,
            current_evaluation,
            terminal_evaluation,
            terminal_outcome,
            resolved_output,
        )
        .and_then(|_| terminal_evaluation.validate_for_store_mutation(trusted_now_unix_ms))
        .map_err(|error| ToolOutcomeStoreError::Invariant(error.to_string()))?;
        if self
            .fail_next_evaluation_finalization
            .swap(false, Ordering::SeqCst)
        {
            return Err(ToolOutcomeStoreError::Unavailable(
                "injected evaluation finalization failure".to_owned(),
            ));
        }
        state.post_return_evaluation = Some(terminal_evaluation.clone());
        state.tool_outcome = Some(terminal_outcome.clone());
        state.resolved_output = resolved_output.cloned();
        Ok((terminal_evaluation.clone(), terminal_outcome.clone()))
    }

    fn load_resolved_output_by_operation(
        &self,
        operation_id: &AdmissionOperationId,
    ) -> Result<Option<CanonicalResolvedOutputBlobV1>, ToolOutcomeStoreError> {
        let state = self.state.lock().expect("test admission state lock");
        Ok(state
            .tool_outcome
            .as_ref()
            .filter(|outcome| outcome.operation_id() == operation_id)
            .and(state.resolved_output.clone()))
    }
}

impl QualifiedToolOutcomeStore for TestAdmissionOperationStore {}

fn assert_same_receipt(left: &ChioReceipt, right: &ChioReceipt) {
    assert_eq!(
        chio_core::canonical::canonical_json_bytes(left).expect("canonical left receipt"),
        chio_core::canonical::canonical_json_bytes(right).expect("canonical right receipt")
    );
}

pub(super) fn admission_test_fence() -> StoreMutationFence {
    StoreMutationFence {
        store_uuid: "test-admission-authority".to_string(),
        lease_id: "test-admission-lease".to_string(),
        owner_epoch: 1,
    }
}

pub(super) struct DurableAdmissionCheckingServer {
    pub(super) id: String,
    pub(super) tools: Vec<String>,
    pub(super) invocations: std::sync::Arc<AtomicU64>,
    pub(super) store: std::sync::Arc<TestAdmissionOperationStore>,
}

#[async_trait::async_trait]
impl ToolServerConnection for DurableAdmissionCheckingServer {
    fn server_id(&self) -> &str {
        &self.id
    }

    fn tool_names(&self) -> Vec<String> {
        self.tools.clone()
    }

    async fn invoke(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        assert_eq!(
            self.store.operation().state(),
            AdmissionOperationState::DispatchCommitted,
            "dispatch must be durably committed before tool invocation"
        );
        self.invocations.fetch_add(1, Ordering::SeqCst);
        Ok(serde_json::json!({
            "tool": tool_name,
            "echo": arguments,
        }))
    }
}

struct DurableIncompleteStreamServer {
    invocations: std::sync::Arc<AtomicU64>,
    store: std::sync::Arc<TestAdmissionOperationStore>,
}

#[async_trait::async_trait]
impl ToolServerConnection for DurableIncompleteStreamServer {
    fn server_id(&self) -> &str {
        "durable-server"
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["mutate".to_owned()]
    }

    async fn invoke_stream(
        &self,
        _tool_name: &str,
        _arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<Option<ToolServerStreamResult>, KernelError> {
        assert_eq!(
            self.store.operation().state(),
            AdmissionOperationState::DispatchCommitted,
            "dispatch must be durably committed before tool invocation"
        );
        self.invocations.fetch_add(1, Ordering::SeqCst);
        Ok(Some(ToolServerStreamResult::Incomplete {
            stream: ToolCallStream {
                chunks: vec![ToolCallChunk {
                    data: serde_json::json!({"partial": "ledger-7"}),
                }],
            },
            reason: "transport ended after the side effect".to_owned(),
        }))
    }

    async fn invoke(
        &self,
        _tool_name: &str,
        _arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        Err(KernelError::Internal(
            "streaming durable server unexpectedly used value invocation".to_owned(),
        ))
    }
}

pub(in crate::kernel) fn durable_admission_fixture(
    request_id: &str,
) -> (
    ChioKernel,
    ToolCallRequest,
    std::sync::Arc<TestAdmissionOperationStore>,
    std::sync::Arc<AtomicU64>,
) {
    durable_admission_fixture_with_grants(request_id, vec![make_grant("durable-server", "mutate")])
}

pub(in crate::kernel) fn durable_admission_fixture_with_grants(
    request_id: &str,
    grants: Vec<ToolGrant>,
) -> (
    ChioKernel,
    ToolCallRequest,
    std::sync::Arc<TestAdmissionOperationStore>,
    std::sync::Arc<AtomicU64>,
) {
    durable_admission_fixture_with_clock(request_id, grants, chio_test_support::clock::clock())
}

fn durable_admission_fixture_with_clock(
    request_id: &str,
    grants: Vec<ToolGrant>,
    clock: Arc<dyn chio_security_types::clock::Clock>,
) -> (
    ChioKernel,
    ToolCallRequest,
    std::sync::Arc<TestAdmissionOperationStore>,
    std::sync::Arc<AtomicU64>,
) {
    issued_durable_fixture(request_id, grants, clock).0
}

type DurableFixtureParts = (
    ChioKernel,
    ToolCallRequest,
    std::sync::Arc<TestAdmissionOperationStore>,
    std::sync::Arc<AtomicU64>,
);

// Retain the public subject from issuance. The foreign-owner control also
// needs the exact original slots and scope policy on its second kernel.
struct DurableFixtureOrigin {
    subject: PublicKey,
    authorities: std::sync::Arc<crate::kernel::authorities::KernelAuthorities>,
    roots: std::collections::BTreeMap<
        chio_core_types::crypto::KeyId,
        chio_core_types::capability::attenuation::ScopeHash,
    >,
    policy_hash: String,
}

fn durable_approval_fixture(
    request_id: &str,
    grants: Vec<ToolGrant>,
) -> (DurableFixtureParts, DurableFixtureOrigin) {
    issued_durable_fixture(request_id, grants, chio_test_support::clock::clock())
}

/// A plain durable fixture whose kernel also holds the FindingPool slot, the
/// only authority for pool mutation receipts. `before_install` runs before
/// the durable admission store is installed.
fn finding_pool_durable_fixture(
    request_id: &str,
    before_install: impl FnOnce(&mut ChioKernel),
) -> DurableFixtureParts {
    use crate::kernel::authorities::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec};
    use chio_core_types::crypto::{AuthorityRole, RoleSigner};

    let fresh = |role| RoleSigner::new(role, Arc::new(make_keypair()));
    let mut config = make_config();
    config.authorities = Arc::new(
        KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: fresh(AuthorityRole::Receipt),
                dispatch: fresh(AuthorityRole::Dispatch),
                capability: fresh(AuthorityRole::Capability),
                checkpoint: Some(fresh(AuthorityRole::Checkpoint)),
                finding_pool: Some(fresh(AuthorityRole::FindingPool)),
                exempt_dsse: None,
            },
            AuthorityProfile::CheckpointingFindingMarket,
        )
        .expect("install finding pool test slots"),
    );
    issued_durable_fixture_from(
        request_id,
        vec![make_grant("durable-server", "mutate")],
        chio_test_support::clock::clock(),
        config,
        before_install,
    )
    .0
}

/// Install the durable admission store, its fence and both original-provider
/// slots, then register the checking tool server. Installation never enrolls.
pub(in crate::kernel) fn install_durable_admission_store<O>(
    kernel: &mut ChioKernel,
    origins: &std::sync::Arc<O>,
    tools: Vec<String>,
) -> Result<
    (
        std::sync::Arc<TestAdmissionOperationStore>,
        std::sync::Arc<AtomicU64>,
    ),
    crate::admission_operation::AdmissionOperationError,
>
where
    O: crate::admission_operation::OriginalAdmissionAuthorities
        + crate::OriginalToolRecoveries
        + 'static,
{
    let fence = admission_test_fence();
    let store = std::sync::Arc::new(TestAdmissionOperationStore::new(
        fence.clone(),
        origins.clone(),
    ));
    kernel.set_durable_admission_store(
        store.clone(),
        store.clone(),
        fence,
        origins.clone(),
        origins.clone(),
    )?;
    kernel.set_budget_store_handle(store.budget_store());
    let invocations = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(DurableAdmissionCheckingServer {
        id: "durable-server".to_string(),
        tools,
        invocations: invocations.clone(),
        store: store.clone(),
    }));
    Ok((store, invocations))
}

fn issued_durable_fixture(
    request_id: &str,
    grants: Vec<ToolGrant>,
    clock: Arc<dyn chio_security_types::clock::Clock>,
) -> (DurableFixtureParts, DurableFixtureOrigin) {
    issued_durable_fixture_from(request_id, grants, clock, make_config(), |_| {})
}

fn issued_durable_fixture_from(
    request_id: &str,
    grants: Vec<ToolGrant>,
    clock: Arc<dyn chio_security_types::clock::Clock>,
    mut config: KernelConfig,
    before_install: impl FnOnce(&mut ChioKernel),
) -> (DurableFixtureParts, DurableFixtureOrigin) {
    use crate::kernel::admission_coordinator::TestAdmissionEnrollment;
    use chio_core_types::crypto::AuthorityRole;

    // Decide solely from the test's independent issuance policy. Payment,
    // constraints, multiple grants and other profiles are not pre-enrolled.
    let plain = matches!(
        grants.as_slice(),
        [ToolGrant {
            server_id, tool_name, operations, constraints,
            max_invocations: None | Some(1),
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }] if server_id == "durable-server" && tool_name == "mutate"
            && operations.as_slice() == [Operation::Invoke] && constraints.is_empty()
    );
    let policy = make_scope(grants);
    let tools = policy
        .grants
        .iter()
        .map(|grant| grant.tool_name.clone())
        .collect::<Vec<_>>();
    config.policy_hash = sha256_hex(b"durable-admission-test-policy");
    let issuer = config
        .authorities
        .key_id(AuthorityRole::Capability)
        .expect("fixture Capability slot");
    assert!(config
        .capability_trust_roots
        .insert(
            issuer,
            scope_hash(&policy).expect("fixture issuance policy")
        )
        .is_none());
    let authorities = config.authorities.clone();
    let roots = config.capability_trust_roots.clone();
    let policy_hash = config.policy_hash.clone();
    let mut kernel =
        ChioKernel::new_with_clock(config, clock).expect("configured durable admission fixture");
    let snapshot = kernel.authority_snapshot();
    kernel.enable_unsafe_ephemeral_financial_dispatch_for_development();
    before_install(&mut kernel);
    // Only the plain profile is pre-enrolled. Every other profile is admitted
    // for real, and host custody keeps exactly what the kernel retains.
    let enrollment = TestAdmissionEnrollment::empty();
    let (store, invocations) = if plain {
        install_durable_admission_store(&mut kernel, &enrollment, tools)
    } else {
        install_durable_admission_store(
            &mut kernel,
            &crate::test_support::RetainedTestOrigins::new(),
            tools,
        )
    }
    .expect("qualified admission store");
    let subject = make_keypair().public_key();
    let capability = kernel
        .issue_capability(&subject, policy.clone(), 300)
        .expect("signed original fixture capability");
    let request = make_request_with_arguments(
        request_id,
        &capability,
        "mutate",
        "durable-server",
        serde_json::json!({"record": "ledger-7", "value": "settled"}),
    );
    if plain {
        // The one-shot registry keeps the original selection, verified body
        // and exact binding. A later setup change cannot re-enroll this entry.
        let verified = kernel
            .verify_capability_full_pre_admit(
                &snapshot,
                &request.capability,
                None,
                kernel
                    .read_authority_time()
                    .expect("original fixture authority time")
                    .as_secs(),
            )
            .expect("verified original plain invocation");
        enrollment
            .enroll_local(&kernel, snapshot, &policy, &request, &verified, &subject)
            .expect("exact local admission enrollment");
    }
    (
        (kernel, request, store, invocations),
        DurableFixtureOrigin {
            subject,
            authorities,
            roots,
            policy_hash,
        },
    )
}

// Other durable fixtures change grants, hooks or requests after construction.
// This fixture enrolls only its original, fully prepared local invocation.
mod enrolled_plain {
    use super::*;
    use crate::admission_operation::{AdmissionAuthorityUse, AdmissionRecoveryError};
    use crate::kernel::admission_coordinator::TestAdmissionEnrollment;
    use crate::kernel::authorities::KernelAuthoritySnapshot;
    use crate::kernel::receipt_identity::ReceiptTenant;
    use chio_core_types::crypto::AuthorityRole;
    use chio_kernel_core::VerifiedCapability;

    struct Fixture {
        kernel: ChioKernel,
        snapshot: Arc<KernelAuthoritySnapshot>,
        request: ToolCallRequest,
        verified: VerifiedCapability,
        enrollment: Arc<TestAdmissionEnrollment>,
        store: Arc<TestAdmissionOperationStore>,
        invocations: Arc<AtomicU64>,
    }

    impl Fixture {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let policy = make_scope(vec![make_grant("durable-server", "mutate")]);
            let mut config = make_config();
            config.policy_hash = sha256_hex(b"durable-admission-test-policy");
            let issuer = config
                .authorities
                .key_id(AuthorityRole::Capability)
                .ok_or("Capability slot")?;
            assert!(config
                .capability_trust_roots
                .insert(issuer, scope_hash(&policy)?)
                .is_none());
            let mut kernel = ChioKernel::new_with_clock(config, chio_test_support::clock::clock())?;
            let snapshot = kernel.authority_snapshot();
            let fence = admission_test_fence();
            let enrollment = TestAdmissionEnrollment::empty();
            let store = Arc::new(TestAdmissionOperationStore::new(
                fence.clone(),
                enrollment.clone(),
            ));
            kernel.set_durable_admission_store(
                store.clone(),
                store.clone(),
                fence,
                enrollment.clone(),
                enrollment.clone(),
            )?;
            kernel.set_budget_store_handle(store.budget_store());
            let invocations = Arc::new(AtomicU64::new(0));
            kernel.register_tool_server(Box::new(DurableAdmissionCheckingServer {
                id: "durable-server".into(),
                tools: vec!["mutate".into()],
                invocations: invocations.clone(),
                store: store.clone(),
            }));
            let subject = make_keypair().public_key();
            let capability = kernel.issue_capability(&subject, policy.clone(), 300)?;
            let request = make_request_with_arguments(
                "enrolled-plain",
                &capability,
                "mutate",
                "durable-server",
                serde_json::json!({"record": "ledger-7", "value": "settled"}),
            );
            let verified = kernel.verify_capability_full_pre_admit(
                &snapshot,
                &request.capability,
                None,
                kernel.read_authority_time()?.as_secs(),
            )?;
            assert_eq!(verified.issuer(), issuer);
            assert_eq!(verified.subject(), subject.id());
            assert!(verified.matches_verified_token_body(&request.capability));
            enrollment.enroll_local(
                &kernel,
                snapshot.clone(),
                &policy,
                &request,
                &verified,
                &subject,
            )?;
            Ok(Self {
                kernel,
                snapshot,
                request,
                verified,
                enrollment,
                store,
                invocations,
            })
        }

        fn begin(
            &self,
            request: &ToolCallRequest,
            tenant: ReceiptTenant<'_>,
        ) -> Result<Option<DurableToolAdmission>, KernelError> {
            let matching = resolve_required_matching_grants(
                &request.capability,
                &request.tool_name,
                &request.server_id,
                &request.arguments,
                request.model_metadata.as_ref(),
            )?;
            self.kernel
                .begin_durable_tool_admission(
                    &self.snapshot,
                    &self.verified,
                    tenant,
                    request,
                    &matching,
                    self.kernel.read_authority_time()?.get(),
                )
                .map_err(|failure| *failure.error)
        }
    }

    #[test]
    fn plain_admission_requires_the_enrolled_request_and_tenant(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let fixture = Fixture::new()?;
        let mut wrong_id = fixture.request.clone();
        wrong_id.request_id = "other-request".into();
        let mut wrong_arguments = fixture.request.clone();
        wrong_arguments.arguments["value"] = serde_json::json!("changed");
        for (request, tenant) in [
            (&wrong_id, ReceiptTenant::LocalSystem),
            (&wrong_arguments, ReceiptTenant::LocalSystem),
            (
                &fixture.request,
                ReceiptTenant::Authenticated("other-tenant"),
            ),
        ] {
            assert!(matches!(fixture.begin(request, tenant),
                Err(KernelError::AdmissionRecovery(error))
                    if matches!(error.as_ref(), AdmissionRecoveryError::Store(AdmissionOperationStoreError::Fenced))
            ));
            assert!(!fixture.store.has_operation());
            assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
        }
        let admitted = fixture
            .begin(&fixture.request, ReceiptTenant::LocalSystem)?
            .ok_or("expected durable operation")?;
        let operation = admitted.operation();
        assert_eq!(
            operation.state(),
            AdmissionOperationState::BrokerAttemptRegistered
        );
        assert_eq!(operation, &fixture.store.operation());
        assert_eq!(
            operation.binding().request_id().as_str(),
            fixture.request.request_id
        );
        assert_eq!(
            operation.binding().capability_id().as_str(),
            fixture.verified.id()
        );
        // A genuine operation is still only a selector without independent custody.
        let empty = TestAdmissionEnrollment::empty();
        for usage in [
            AdmissionAuthorityUse::Fresh,
            AdmissionAuthorityUse::Historical,
        ] {
            assert!(matches!(
                crate::admission_operation::OriginalAdmissionAuthorities::resolve(
                    empty.as_ref(),
                    operation.binding(),
                    usage
                ),
                Err(AdmissionOperationStoreError::Fenced)
            ));
            assert!(matches!(
                crate::OriginalToolRecoveries::resolve(empty.as_ref(), operation.binding(), usage),
                Err(AdmissionOperationStoreError::Fenced)
            ));
        }
        crate::OriginalToolRecoveries::resolve(
            fixture.enrollment.as_ref(),
            operation.binding(),
            AdmissionAuthorityUse::Historical,
        )?;
        assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
        Ok(())
    }
}

struct VersionlessPostInvocationHook;

impl crate::post_invocation::PostInvocationHook for VersionlessPostInvocationHook {
    fn name(&self) -> &str {
        "versionless-post-hook"
    }

    fn inspect(
        &self,
        _context: &crate::post_invocation::PostInvocationContext<'_>,
        _response: &serde_json::Value,
    ) -> crate::post_invocation::PostInvocationVerdict {
        crate::post_invocation::PostInvocationVerdict::Allow
    }
}

struct StableRedactingPostInvocationHook {
    replacement: &'static str,
}

impl crate::post_invocation::PostInvocationHook for StableRedactingPostInvocationHook {
    fn name(&self) -> &str {
        "stable-redacting-post-hook"
    }

    fn inspect(
        &self,
        _context: &crate::post_invocation::PostInvocationContext<'_>,
        _response: &serde_json::Value,
    ) -> crate::post_invocation::PostInvocationVerdict {
        crate::post_invocation::PostInvocationVerdict::Redact(serde_json::json!({
            "kind": "value",
            "value": {"replacement": self.replacement}
        }))
    }

    fn durable_identity(
        &self,
    ) -> Result<Option<crate::post_invocation::PostInvocationHookIdentity>, String> {
        crate::post_invocation::PostInvocationHookIdentity::from_canonical_config(
            "stable-redacting-post-hook",
            "1",
            "chio-kernel.tests.stable-redacting-post-hook.v1",
            &self.replacement,
        )
        .map(Some)
    }
}

struct StableStreamRedactingPostInvocationHook;

impl crate::post_invocation::PostInvocationHook for StableStreamRedactingPostInvocationHook {
    fn name(&self) -> &str {
        "stable-stream-redacting-post-hook"
    }

    fn inspect(
        &self,
        _context: &crate::post_invocation::PostInvocationContext<'_>,
        _response: &serde_json::Value,
    ) -> crate::post_invocation::PostInvocationVerdict {
        crate::post_invocation::PostInvocationVerdict::Redact(serde_json::json!({
            "kind": "stream",
            "stream": {
                "complete": true,
                "chunks": [{"part": 1}, {"part": 2}]
            }
        }))
    }

    fn durable_identity(
        &self,
    ) -> Result<Option<crate::post_invocation::PostInvocationHookIdentity>, String> {
        crate::post_invocation::PostInvocationHookIdentity::from_canonical_config(
            "stable-stream-redacting-post-hook",
            "1",
            "chio-kernel.tests.stable-stream-redacting-post-hook.v1",
            &(),
        )
        .map(Some)
    }
}

fn assert_finalization_crash_recovers(
    request_id: &str,
    inject: fn(&TestAdmissionOperationStore),
    expected_error: &str,
    expected_versions: (Option<u64>, Option<u64>),
) {
    let (kernel, request, store, invocations) = durable_admission_fixture(request_id);
    inject(&store);

    let error = kernel
        .evaluate_tool_call_blocking(&request)
        .expect_err("injected finalization crash must fail closed");
    assert_eq!(error.report().code, "CHIO-KERNEL-DURABLE-ADMISSION");
    let KernelError::AdmissionRecovery(retained) = &error else {
        panic!("expected the original typed recovery error");
    };
    let source = std::error::Error::source(&error).expect("native recovery error");
    let cause = source
        .downcast_ref::<Box<crate::admission_operation::AdmissionRecoveryError>>()
        .expect("original boxed recovery error type");
    assert!(std::ptr::eq(cause, retained));
    assert!(std::error::Error::source(cause).is_none());
    assert!(matches!(
        cause.as_ref(),
        crate::admission_operation::AdmissionRecoveryError::Outcome(
            ToolOutcomeStoreError::Unavailable(reason)
        ) if reason == expected_error
    ));
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    assert_eq!(store.outcome_versions(), expected_versions);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    let recovered = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("finalization replay must recover delivery");
    assert_eq!(recovered.verdict, Verdict::Allow);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    let replay = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("completed replay must redeliver the recovered result");
    assert_eq!(replay.verdict, Verdict::Allow);
    assert_eq!(replay.receipt.id, recovered.receipt.id);
    assert_eq!(replay.output, recovered.output);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}

#[path = "durable_admission/clock_ownership.rs"]
mod clock_ownership;
