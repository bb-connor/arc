//! Freshness at the operation store and anchor journal boundaries. These
//! tests exercise real persisted outcomes without granting approval or
//! manufacturing a prepared admission, committed permit or execution.
use super::*;
use crate::approval::ApprovalReservationMember;
use crate::kernel::authorities::{KernelAuthorities, LocalRootSeed};
use crate::kernel::{
    KernelConfig, DEFAULT_MAX_STREAM_DURATION_SECS, DEFAULT_MAX_STREAM_TOTAL_BYTES,
};
use crate::security_admission_operation::{
    AdmissionCleanupAction, AdmissionCleanupActionClaimOutcome,
    AdmissionCleanupActionCreateOutcome, AdmissionCleanupActionKind, AdmissionCleanupActionState,
    AdmissionOperationError, AdmissionOperationStore, InMemoryAdmissionOperationStore,
};
use chio_core::{sha256_hex, Keypair};
use chio_security_types::ports::{ActionId, CanonicalBody, OpaqueReceiptRef, SessionId, TenantId};
use chio_security_types::{
    OperatorCapabilityBinding, ResponseEffectKind, ResponseExecutionBinding, ResponseExecutionMode,
    ResponsePlanInput, ResponseTarget,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn journal_kernel(store: Arc<dyn AdmissionOperationStore>) -> TestResult<ChioKernel> {
    let authorities = KernelAuthorities::derive_local(&LocalRootSeed::new([0x5a; 32]))?;
    let mut kernel = ChioKernel::new_with_clock(
        KernelConfig {
            authorities: Arc::new(authorities),
            verify_only_keys: Default::default(),
            capability_issuers: Default::default(),
            capability_trust_roots: Default::default(),
            max_delegation_depth: 5,
            policy_hash: Hash::from_bytes([32; 32]).to_hex(),
            allow_sampling: false,
            allow_sampling_tool_use: false,
            allow_elicitation: false,
            max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
            max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
            require_web3_evidence: false,
            allow_ephemeral_receipt_log: false,
            allow_ephemeral_revocation_store: false,
            checkpoint_batch_size: 0,
            retention_config: None,
            memory_budget: crate::MemoryBudgetConfig::defaults(),
            deadlines: crate::HotPathDeadlineConfig::default(),
        },
        chio_test_support::clock::clock(),
    )?;
    // Same isolated journal wiring as durable_admission/review_boundaries.
    // The governed runtime stays disabled and has no approval store.
    kernel.admission_operation_store = Some(store);
    Ok(kernel)
}

struct Rows {
    operation: AdmissionOperation,
    anchor: ActiveResponseOperationAnchor,
    approvals: ApprovalSetReservationInput,
}

// Use the response-model plan builder from active_response_proof/cross_binding_tests
// and the reservation input from durable_admission/review_boundaries. The opaque
// digests are storage inputs only. No signed evidence is inferred from them.
fn rows(request_id: &str) -> TestResult<Rows> {
    let identity = ActiveResponseExecutorAuthorityIdentity::new(
        Keypair::from_seed(&[0x67; 32]).public_key(),
        1,
    )?;
    let contribution = CanonicalBody::new(br#"{"posture_rank":3}"#.to_vec())?;
    let plan = chio_response_model::state::build_response_plan(ResponsePlanInput {
        execution: ResponseExecutionBinding::new(ResponseExecutionMode::Live),
        tenant_id: TenantId::new("proof-cross-binding-tenant")?,
        action_id: ActionId::new(request_id)?,
        trigger_finding_id: RecordId::new("proof-cross-binding-finding")?,
        trigger_finding_hash: Digest32::new([31; 32]),
        trigger_finding_receipt_id: OpaqueReceiptRef::new("finding-receipt")?,
        policy_version: RecordId::new("proof-cross-binding-policy")?,
        policy_hash: Digest32::new([32; 32]),
        affected_ids: vec![RecordId::new("proof-cross-binding-session")?],
        effects: vec![ResponseEffectSpec {
            kind: ResponseEffectKind::ThrottleSession,
            target: ResponseTarget::Session {
                session_id: SessionId::new("proof-cross-binding-session")?,
            },
            contribution_hash: Digest32::new(*sha256(contribution.as_bytes()).as_bytes()),
            canonical_contribution: contribution,
            observed_base_version_hash: Digest32::new([20; 32]),
        }],
        ttl_ms: 20_000,
        created_at_unix_ms: 40_000,
        operator_capability: OperatorCapabilityBinding {
            capability_id: RecordId::new("proof-cross-binding-capability")?,
            capability_digest: Digest32::new([30; 32]),
            expires_at_unix_ms: 70_000,
            executor_subject: RecordId::new(identity.subject().id().to_hex())?,
        },
        approval_requirement: ResponseApprovalRequirement::Governed {
            policy_id: RecordId::new("proof-cross-binding-governance")?,
        },
        submitter: RecordId::new("proof-cross-binding-submitter")?,
        reason_hash: Digest32::new([31; 32]),
    })?;
    let approvals = ApprovalSetReservationInput::new(
        sha256_hex(b"original-approval-set"),
        vec![ApprovalReservationMember::new(
            "original-token".into(),
            sha256_hex(b"original-token"),
        )?],
        70,
    )?;
    let anchor = build_active_response_operation_anchor(ActiveResponseOperationAnchorInput {
        response_plan: &plan,
        executor_authority_id: identity.authority_id(),
        executor_authority_generation: identity.generation(),
        authorized_at_unix_ms: 40_001,
        authorization_capability_hash: &digest_hex(&plan.operator_capability.capability_digest),
        governed_intent_hash: &sha256_hex(b"original-governed-intent"),
        policy_decision_hash: &sha256_hex(b"original-policy-decision"),
        approval_set_hash: approvals.approval_set_hash(),
        admission_artifact_fingerprint: Digest32::new([35; 32]),
    })?;
    let policy_hash = digest_hex(&plan.policy_hash);
    let request_binding_hash = derive_active_response_operation_request_binding_hash(
        ActiveResponseOperationSeed {
            plan_hash: &anchor.plan_hash,
            executor_authority_id: &anchor.executor_authority_id,
            executor_authority_generation: anchor.executor_authority_generation,
            authorization_capability_hash: &anchor.authorization_capability_hash,
            governed_intent_hash: &anchor.governed_intent_hash,
            approval_set_hash: approvals.approval_set_hash(),
            admission_artifact_fingerprint: &anchor.admission_artifact_fingerprint,
        },
        &policy_hash,
    )?;
    let operation = AdmissionOperation::prepared(PreparedAdmissionOperation {
        kind: AdmissionOperationKind::GovernedActiveResponse,
        coordinator_authority_id: identity.authority_id().into(),
        request_id: plan.action_id.as_str().into(),
        capability_id: plan.operator_capability.capability_id.as_str().into(),
        authorization_capability_hash: anchor.authorization_capability_hash.clone(),
        request_binding_hash,
        policy_hash,
        broker_attempt_id: None,
        budget_hold_id: None,
        approval_set_hash: Some(approvals.approval_set_hash().into()),
        execution_nonce_id: None,
        coordinator_lease_epoch: ACTIVE_RESPONSE_COORDINATOR_LEASE_EPOCH,
    })?;
    Ok(Rows {
        operation,
        anchor,
        approvals,
    })
}

fn journal(
    kernel: &ChioKernel,
    rows: &Rows,
) -> Result<ActiveResponseOperationAnchor, ActiveResponseOperationAnchorJournalError> {
    kernel.journal_fresh_active_response_operation_anchor(
        &rows.operation,
        rows.anchor.clone(),
        &rows.approvals,
    )
}

fn assert_denied(result: Result<AdmissionOperation, KernelError>) {
    assert!(
        matches!(result, Err(KernelError::GovernedTransactionDenied(_))),
        "{result:?}"
    );
}

#[test]
fn fresh_creation_requires_the_exact_new_governed_operation() -> TestResult {
    let store = InMemoryAdmissionOperationStore::new();
    let first = rows("fresh-created")?.operation;
    let other = rows("fresh-other")?.operation;
    let created = store.create_prepared(first.clone())?;
    assert_denied(require_fresh_creation(created.clone(), &other));
    assert_eq!(require_fresh_creation(created, &first)?, first);
    let existing = store.create_prepared(first.clone())?;
    assert_eq!(
        existing,
        AdmissionOperationCreateOutcome::Existing(first.clone())
    );
    assert_denied(require_fresh_creation(existing, &first));
    assert_eq!(store.load(first.operation_id())?.as_ref(), Some(&first));
    Ok(())
}

#[test]
fn fresh_transition_rejects_identical_conflicts_at_reserve_and_commit() -> TestResult {
    let store = Arc::new(InMemoryAdmissionOperationStore::new());
    let kernel = journal_kernel(store.clone())?;
    let rows = rows("fresh-transitions")?;
    let mut current = require_fresh_creation(
        store.create_prepared(rows.operation.clone())?,
        &rows.operation,
    )?;
    for (state, dispatch) in [
        (
            AdmissionOperationState::ApprovalReserved,
            AdmissionDispatchState::NotStarted,
        ),
        (
            AdmissionOperationState::DispatchCommitted,
            AdmissionDispatchState::Committed,
        ),
    ] {
        let expected =
            current.transition_checked(state, dispatch, current.coordinator_lease_epoch(), None)?;
        let applied = kernel.active_response_cas(&current, state, dispatch, None)?;
        assert_eq!(require_fresh_transition(applied, &expected)?, expected);
        let conflict = kernel.active_response_cas(&current, state, dispatch, None)?;
        assert!(!conflict.applied);
        assert_eq!(conflict.operation, expected);
        assert_denied(require_fresh_transition(conflict, &expected));
        assert_eq!(
            store.load(current.operation_id())?.as_ref(),
            Some(&expected)
        );
        current = expected;
    }
    Ok(())
}

#[test]
fn fresh_transition_refuses_an_applied_row_for_another_request() -> TestResult {
    let store = Arc::new(InMemoryAdmissionOperationStore::new());
    let kernel = journal_kernel(store.clone())?;
    let first = rows("fresh-first")?.operation;
    let other = rows("fresh-other")?.operation;
    let current = require_fresh_creation(store.create_prepared(first.clone())?, &first)?;
    let state = AdmissionOperationState::ApprovalReserved;
    let dispatch = AdmissionDispatchState::NotStarted;
    let expected =
        other.transition_checked(state, dispatch, other.coordinator_lease_epoch(), None)?;
    let applied = kernel.active_response_cas(&current, state, dispatch, None)?;
    assert!(applied.applied);
    assert_eq!(applied.operation.operation_id(), first.operation_id());
    assert_ne!(applied.operation.request_id(), expected.request_id());
    assert_denied(require_fresh_transition(applied, &expected));
    assert!(store.load(other.operation_id())?.is_none());
    Ok(())
}

#[test]
fn fresh_anchor_rejects_a_changed_capability_commitment_before_insert() -> TestResult {
    let store = Arc::new(InMemoryAdmissionOperationStore::new());
    let kernel = journal_kernel(store.clone())?;
    let mut rows = rows("fresh-wrong-capability")?;
    let operation = require_fresh_creation(
        store.create_prepared(rows.operation.clone())?,
        &rows.operation,
    )?;
    rows.anchor.authorization_capability_hash = sha256_hex(b"different-capability");
    assert!(rows.anchor.is_valid());
    assert_ne!(
        rows.anchor.authorization_capability_hash,
        operation.authorization_capability_hash()
    );
    assert!(matches!(
        journal(&kernel, &rows),
        Err(ActiveResponseOperationAnchorJournalError::Kernel(
            KernelError::Internal(_)
        ))
    ));
    assert!(store
        .load_cleanup_actions(operation.operation_id())?
        .is_empty());
    assert_eq!(
        store.load(operation.operation_id())?.as_ref(),
        Some(&operation)
    );
    Ok(())
}

#[test]
fn fresh_anchor_recomputes_request_identity_before_insert() -> TestResult {
    let store = Arc::new(InMemoryAdmissionOperationStore::new());
    let kernel = journal_kernel(store.clone())?;
    let mut rows = rows("fresh-wrong-generation")?;
    let operation = require_fresh_creation(
        store.create_prepared(rows.operation.clone())?,
        &rows.operation,
    )?;
    rows.anchor.executor_authority_generation += 1;
    assert!(rows.anchor.is_valid());
    assert!(journal(&kernel, &rows).is_err());
    assert!(store
        .load_cleanup_actions(operation.operation_id())?
        .is_empty());
    Ok(())
}

#[test]
fn fresh_anchor_requires_original_time_members_deadline_and_pending_journal() -> TestResult {
    let store = Arc::new(InMemoryAdmissionOperationStore::new());
    let kernel = journal_kernel(store.clone())?;
    let rows = rows("fresh-exact-journal")?;
    let operation = require_fresh_creation(
        store.create_prepared(rows.operation.clone())?,
        &rows.operation,
    )?;
    let anchor = journal(&kernel, &rows).map_err(|_| "new journal required")?;
    let check = |anchor, set| kernel.require_fresh_active_response_anchor(&operation, anchor, set);
    let set = &rows.approvals;
    check(&anchor, set)?;
    let mut later = anchor.clone();
    later.authorized_at_unix_ms += 1;
    assert!(later.matches_except_authorized_at(&anchor));
    assert!(check(&later, set).is_err());
    let different_deadline = ApprovalSetReservationInput::new(
        set.approval_set_hash().into(),
        set.members().to_vec(),
        set.proposal_deadline() + 1,
    )?;
    let different_members = ApprovalSetReservationInput::new(
        set.approval_set_hash().into(),
        vec![ApprovalReservationMember::new(
            "other-token".into(),
            sha256_hex(b"other-token"),
        )?],
        set.proposal_deadline(),
    )?;
    assert!(check(&anchor, &different_deadline).is_err());
    assert!(check(&anchor, &different_members).is_err());
    check(&anchor, set)?;
    let actions = store.load_cleanup_actions(operation.operation_id())?;
    let [action] = actions.as_slice() else {
        return Err("one original action required".into());
    };
    assert!(matches!(
        store.claim_cleanup_action(action.action_id(), "other-worker", 40_002, 50_002)?,
        AdmissionCleanupActionClaimOutcome::Claimed(_)
    ));
    assert!(check(&anchor, set).is_err());
    Ok(())
}

#[test]
fn fresh_anchor_is_written_once_and_cannot_be_reacquired_on_kernel_reopen() -> TestResult {
    let store = Arc::new(InMemoryAdmissionOperationStore::new());
    let rows = rows("fresh-anchor")?;
    let kernel = journal_kernel(store.clone())?;
    let operation = require_fresh_creation(
        store.create_prepared(rows.operation.clone())?,
        &rows.operation,
    )?;
    let retained = journal(&kernel, &rows).map_err(|_| "first anchor must be accepted")?;
    assert_eq!(retained, rows.anchor);
    let before = store.load_cleanup_actions(operation.operation_id())?;
    let [action] = before.as_slice() else {
        return Err("one anchor required".into());
    };
    assert_eq!(action.kind(), AdmissionCleanupActionKind::Approval);
    assert_eq!(action.state(), AdmissionCleanupActionState::Pending);
    assert_eq!(action.version(), 0);
    assert_eq!(
        kernel.load_active_response_operation_anchor(&operation)?,
        rows.anchor
    );
    assert!(matches!(
        journal(&kernel, &rows),
        Err(ActiveResponseOperationAnchorJournalError::Conflict)
    ));
    drop(kernel);
    let reopened = journal_kernel(store.clone())?;
    assert_denied(require_fresh_creation(
        store.create_prepared(operation.clone())?,
        &operation,
    ));
    assert!(matches!(
        journal(&reopened, &rows),
        Err(ActiveResponseOperationAnchorJournalError::Conflict)
    ));
    assert_eq!(
        store.load_cleanup_actions(operation.operation_id())?,
        before
    );
    assert_eq!(
        store.load(operation.operation_id())?.as_ref(),
        Some(&operation)
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    LostCreate,
    LostCas(AdmissionOperationState),
    LostAnchor,
    AnchorRace,
    ClaimedBeforeReadback,
    MissingReadback,
    DuplicateReadback,
}

// Keep the real store as the single writer. Suppress selected acknowledgments
// only after its corresponding insert or transition has actually succeeded.
struct FaultStore {
    inner: InMemoryAdmissionOperationStore,
    fault: Fault,
    journal_reads: AtomicUsize,
}

impl FaultStore {
    fn new(fault: Fault) -> Arc<Self> {
        Arc::new(Self {
            inner: InMemoryAdmissionOperationStore::new(),
            fault,
            journal_reads: AtomicUsize::new(0),
        })
    }
}

impl AdmissionOperationStore for FaultStore {
    fn cleanup_journal_delegate(&self) -> Option<&dyn AdmissionOperationStore> {
        Some(&self.inner)
    }

    fn count_unresolved_by_authority(
        &self,
        kind: AdmissionOperationKind,
        authority: &str,
    ) -> Result<u64, AdmissionOperationError> {
        self.inner.count_unresolved_by_authority(kind, authority)
    }

    fn load(&self, id: &str) -> Result<Option<AdmissionOperation>, AdmissionOperationError> {
        self.inner.load(id)
    }

    fn create_prepared(
        &self,
        operation: AdmissionOperation,
    ) -> Result<AdmissionOperationCreateOutcome, AdmissionOperationError> {
        let outcome = self.inner.create_prepared(operation)?;
        if self.fault == Fault::LostCreate
            && matches!(outcome, AdmissionOperationCreateOutcome::Created(_))
        {
            return Err(AdmissionOperationError::Unavailable(
                "lost create acknowledgment".into(),
            ));
        }
        Ok(outcome)
    }

    fn compare_and_swap(
        &self,
        request: AdmissionOperationCompareAndSwap<'_>,
    ) -> Result<AdmissionOperationCasOutcome, AdmissionOperationError> {
        let next_state = request.next_state;
        let outcome = self.inner.compare_and_swap(request)?;
        if self.fault == Fault::LostCas(next_state)
            && matches!(outcome, AdmissionOperationCasOutcome::Applied(_))
        {
            return Err(AdmissionOperationError::Unavailable(
                "lost CAS acknowledgment".into(),
            ));
        }
        Ok(outcome)
    }

    fn create_cleanup_action(
        &self,
        action: AdmissionCleanupAction,
    ) -> Result<AdmissionCleanupActionCreateOutcome, AdmissionOperationError> {
        if self.fault == Fault::AnchorRace {
            // Another writer wins after the empty inventory read.
            assert!(matches!(
                self.inner.create_cleanup_action(action.clone())?,
                AdmissionCleanupActionCreateOutcome::Created(_)
            ));
        }
        let outcome = self.inner.create_cleanup_action(action)?;
        if self.fault == Fault::ClaimedBeforeReadback {
            let AdmissionCleanupActionCreateOutcome::Created(created) = &outcome else {
                return Err(AdmissionOperationError::Invalid(
                    "expected initial insert".into(),
                ));
            };
            assert!(matches!(
                self.inner.claim_cleanup_action(
                    created.action_id(),
                    "competing-worker",
                    40_002,
                    50_002
                )?,
                AdmissionCleanupActionClaimOutcome::Claimed(_)
            ));
        }
        if self.fault == Fault::LostAnchor
            && matches!(outcome, AdmissionCleanupActionCreateOutcome::Created(_))
        {
            return Err(AdmissionOperationError::Unavailable(
                "lost anchor acknowledgment".into(),
            ));
        }
        Ok(outcome)
    }

    fn load_cleanup_actions(
        &self,
        id: &str,
    ) -> Result<Vec<AdmissionCleanupAction>, AdmissionOperationError> {
        self.journal_reads.fetch_add(1, Ordering::SeqCst);
        let mut actions = self.inner.load_cleanup_actions(id)?;
        if !actions.is_empty() {
            match self.fault {
                Fault::MissingReadback => actions.clear(),
                Fault::DuplicateReadback => actions.extend_from_within(..),
                _ => {}
            }
        }
        Ok(actions)
    }
}

#[test]
fn fresh_creation_cannot_claim_the_row_after_a_lost_acknowledgment() -> TestResult {
    let store = FaultStore::new(Fault::LostCreate);
    let operation = rows("fresh-lost-create")?.operation;
    assert!(matches!(
        store.create_prepared(operation.clone()),
        Err(AdmissionOperationError::Unavailable(_))
    ));
    assert_eq!(
        store.load(operation.operation_id())?.as_ref(),
        Some(&operation)
    );
    assert_denied(require_fresh_creation(
        store.create_prepared(operation.clone())?,
        &operation,
    ));
    assert!(store
        .inner
        .load_cleanup_actions(operation.operation_id())?
        .is_empty());
    Ok(())
}

#[test]
fn fresh_transition_refuses_an_exact_readback_after_a_lost_cas_acknowledgment() -> TestResult {
    let operation = rows("fresh-lost-cas")?.operation;
    let steps = [
        (
            AdmissionOperationState::ApprovalReserved,
            AdmissionDispatchState::NotStarted,
        ),
        (
            AdmissionOperationState::DispatchCommitted,
            AdmissionDispatchState::Committed,
        ),
    ];
    for (lost, _) in steps {
        let store = FaultStore::new(Fault::LostCas(lost));
        let kernel = journal_kernel(store.clone())?;
        let mut current =
            require_fresh_creation(store.create_prepared(operation.clone())?, &operation)?;
        for (state, dispatch) in steps {
            let expected = current.transition_checked(
                state,
                dispatch,
                current.coordinator_lease_epoch(),
                None,
            )?;
            let outcome = kernel.active_response_cas(&current, state, dispatch, None)?;
            if state == lost {
                assert!(!outcome.applied);
                assert_eq!(outcome.operation, expected);
                assert_denied(require_fresh_transition(outcome, &expected));
                assert_eq!(
                    store.load(current.operation_id())?.as_ref(),
                    Some(&expected)
                );
                break;
            }
            current = require_fresh_transition(outcome, &expected)?;
        }
    }
    Ok(())
}

#[test]
fn fresh_anchor_rejects_a_race_lost_acknowledgment_or_ambiguous_readback() -> TestResult {
    let rows = rows("fresh-anchor-fault")?;
    for fault in [
        Fault::AnchorRace,
        Fault::LostAnchor,
        Fault::ClaimedBeforeReadback,
        Fault::MissingReadback,
        Fault::DuplicateReadback,
    ] {
        let store = FaultStore::new(fault);
        let kernel = journal_kernel(store.clone())?;
        let operation = require_fresh_creation(
            store.create_prepared(rows.operation.clone())?,
            &rows.operation,
        )?;
        let result = journal(&kernel, &rows);
        if fault == Fault::LostAnchor {
            assert!(matches!(
                result,
                Err(ActiveResponseOperationAnchorJournalError::Kernel(_))
            ));
        } else {
            assert!(
                matches!(
                    result,
                    Err(ActiveResponseOperationAnchorJournalError::Conflict)
                ),
                "{fault:?}"
            );
        }
        let expected_reads = match fault {
            Fault::LostAnchor | Fault::AnchorRace => 1,
            _ => 2,
        };
        assert_eq!(
            store.journal_reads.load(Ordering::SeqCst),
            expected_reads,
            "{fault:?}"
        );
        let retained = store.inner.load_cleanup_actions(operation.operation_id())?;
        let [action] = retained.as_slice() else {
            return Err("must keep exactly one durable action".into());
        };
        assert_eq!(action.kind(), AdmissionCleanupActionKind::Approval);
        let expected_state = if fault == Fault::ClaimedBeforeReadback {
            AdmissionCleanupActionState::Claimed
        } else {
            AdmissionCleanupActionState::Pending
        };
        assert_eq!(action.state(), expected_state);
        assert_eq!(
            store.load(operation.operation_id())?.as_ref(),
            Some(&operation)
        );
    }
    Ok(())
}
