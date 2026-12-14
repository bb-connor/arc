//! The receipt body is opaque here. Signing and verification belong to
//! the terminal adapter. Journal transitions use the real in-memory store.
use super::*;
use crate::approval::{
    ApprovalDecision, ApprovalFilter, ApprovalRequest, ApprovalReservation,
    ApprovalReservationMember, ApprovalStoreError as Error, ApprovalStoreProfile, ResolvedApproval,
};
use crate::kernel::active_response_operation_binding::ActiveResponseOperationAnchor;
use crate::kernel::admission_cleanup::fresh_approval_action;
use crate::security_admission_operation::{
    AdmissionCleanupActionCreateOutcome, AdmissionOperationCasOutcome,
    AdmissionOperationCompareAndSwap, AdmissionOperationCreateOutcome,
    AdmissionOperationError as StoreError, InMemoryAdmissionOperationStore,
    PreparedAdmissionOperation, ReplayReservationState as Reservation,
};
use chio_security_types::ports::Digest32;
use std::sync::atomic::{AtomicBool, Ordering};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Authority {
    row: ApprovalReservation,
    visible: AtomicBool,
}

impl ApprovalStore for Authority {
    fn authority_profile(&self) -> ApprovalStoreProfile {
        ApprovalStoreProfile::SingleNodeDurable
    }
    fn supports_classified_approval_reservations(&self) -> bool {
        true
    }
    fn supports_classified_approval_cancellation(&self) -> bool {
        true
    }
    fn get_approval_reservation(&self, _: &str) -> Result<Option<ApprovalReservation>, Error> {
        Ok(self
            .visible
            .load(Ordering::SeqCst)
            .then(|| self.row.clone()))
    }
    fn store_pending(&self, _: &ApprovalRequest) -> Result<(), Error> {
        panic!("unexpected write")
    }
    fn get_pending(&self, _: &str) -> Result<Option<ApprovalRequest>, Error> {
        panic!("unexpected request lookup")
    }
    fn list_pending(&self, _: &ApprovalFilter) -> Result<Vec<ApprovalRequest>, Error> {
        panic!("unexpected inventory")
    }
    fn resolve(&self, _: &str, _: &ApprovalDecision) -> Result<(), Error> {
        panic!("unexpected resolution")
    }
    fn count_approved(&self, _: &str, _: &str) -> Result<u64, Error> {
        panic!("unexpected count")
    }
    fn is_consumed(&self, _: &str, _: &str) -> Result<bool, Error> {
        panic!("unexpected consumption lookup")
    }
    fn get_resolution(&self, _: &str) -> Result<Option<ResolvedApproval>, Error> {
        panic!("unexpected resolution lookup")
    }
}

fn stage(
    store: &dyn AdmissionOperationStore,
    operation: &AdmissionOperation,
    state: Op,
    receipt: &Action,
) -> TestResult<AdmissionOperation> {
    let transition = AdmissionOperationCompareAndSwap {
        operation_id: operation.operation_id(),
        expected_version: operation.version(),
        coordinator_lease_epoch: operation.coordinator_lease_epoch(),
        next_state: state,
        next_dispatch_state: AdmissionDispatchState::NotStarted,
        next_coordinator_lease_epoch: operation.coordinator_lease_epoch(),
        last_error: Some("denied".into()),
    };
    match store.compare_and_swap_with_cleanup_action(transition, receipt.clone())? {
        AdmissionOperationCasOutcome::Applied(next) => Ok(next),
        _ => Err("expected transition".into()),
    }
}

struct Fixture {
    store: InMemoryAdmissionOperationStore,
    authority: Authority,
    prepared: AdmissionOperation,
    staged: AdmissionOperation,
    approval: Action,
    receipt: Action,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let anchor = ActiveResponseOperationAnchor {
            plan_hash: "01".repeat(32),
            executor_authority_id: "02".repeat(32),
            executor_authority_generation: 7,
            authorized_at_unix_ms: 80,
            authorization_capability_hash: "03".repeat(32),
            governed_intent_hash: "04".repeat(32),
            policy_decision_hash: "07".repeat(32),
            admission_artifact_fingerprint: Digest32::new([7; 32]),
            approval_set_hash: "05".repeat(32),
        };
        let set = ApprovalSetReservationInput::new(
            anchor.approval_set_hash.clone(),
            vec![ApprovalReservationMember::new(
                "member".into(),
                "08".repeat(32),
            )?],
            100,
        )?;
        let prepared = AdmissionOperation::prepared(PreparedAdmissionOperation {
            kind: AdmissionOperationKind::GovernedActiveResponse,
            coordinator_authority_id: anchor.executor_authority_id.clone(),
            request_id: "request".into(),
            capability_id: "operator".into(),
            authorization_capability_hash: anchor.authorization_capability_hash.clone(),
            // Same seed as operation_request_binding_commits_required_artifact.
            request_binding_hash:
                "213a70839831e6fc86fa9c23e10165fbd24424b49c70528bf4fb6f6ff1d4558e".into(),
            policy_hash: "06".repeat(32),
            broker_attempt_id: None,
            budget_hold_id: None,
            approval_set_hash: Some(anchor.approval_set_hash.clone()),
            execution_nonce_id: None,
            coordinator_lease_epoch: 7,
        })?;
        let store = InMemoryAdmissionOperationStore::new();
        assert_eq!(
            store.create_prepared(prepared.clone())?,
            AdmissionOperationCreateOutcome::Created(prepared.clone())
        );
        let approval = fresh_approval_action(&prepared, &anchor, &set)?;
        assert_eq!(
            store.create_cleanup_action(approval.clone())?,
            AdmissionCleanupActionCreateOutcome::Created(approval.clone())
        );
        let receipt = Action::pending(&prepared, Kind::TerminalReceipt, &"receipt")?;
        let staged = stage(&store, &prepared, Op::CompensationPending, &receipt)?;
        let authority = Authority {
            row: ApprovalReservation::from_persisted_parts(
                prepared.operation_id().into(),
                set,
                Reservation::Cancelled,
            )?,
            visible: AtomicBool::new(true),
        };
        Ok(Self {
            store,
            authority,
            prepared,
            staged,
            approval,
            receipt,
        })
    }

    fn load(&self) -> Result<Compensation<'_>, KernelError> {
        Compensation::load(&self.store, Some(&self.authority), &self.staged)
    }
}

fn completed(row: &Action) -> TestResult<Action> {
    Ok(row
        .claim_checked("claim".into(), 1, 3)?
        .acknowledge_checked()?)
}

#[test]
fn exactly_one_bound_approval_and_one_receipt_even_after_ack() -> TestResult {
    let f = Fixture::new()?;
    let done = completed(&f.approval)?;
    let receipt = f.receipt.clone();
    let alien = completed(&Action::pending(&f.staged, Kind::Budget, &"other")?)?;
    let select = |rows| Participants::select(&f.staged, rows);
    for rows in [
        vec![],
        vec![receipt.clone()],
        vec![done.clone()],
        vec![done.clone(), done.clone()],
        vec![receipt.clone(), receipt.clone()],
        vec![receipt.clone(), alien.clone()],
        vec![receipt.clone(), done.clone(), alien],
        vec![receipt.clone(), done.clone(), done.clone()],
        vec![done.clone(), completed(&receipt)?],
    ] {
        assert!(select(rows).is_err());
    }
    let valid = vec![receipt.clone(), done.clone()];
    let reserved = f.prepared.transition_checked(
        Op::ApprovalReserved,
        AdmissionDispatchState::NotStarted,
        7,
        None,
    )?;
    let committed = reserved.transition_checked(
        Op::DispatchCommitted,
        AdmissionDispatchState::Committed,
        7,
        None,
    )?;
    for other in [&f.prepared, &reserved, &committed] {
        assert!(Participants::select(other, valid.clone()).is_err());
    }
    assert_eq!(
        &select(valid)?.approval_set(&f.staged)?,
        f.authority.row.approval_set()
    );
    let terminal = f.staged.transition_checked(
        Op::CompensatedBeforeDispatch,
        AdmissionDispatchState::NotStarted,
        7,
        Some("denied".into()),
    )?;
    assert!(Participants::select(&terminal, vec![f.approval, receipt.clone()]).is_err());
    assert!(Participants::select(&terminal, vec![done, receipt]).is_ok());
    Ok(())
}

#[test]
fn canonical_approval_rejects_substituted_binding_schema_or_payload() -> TestResult {
    let f = Fixture::new()?;
    let original: ActiveResponseApprovalCleanupPayload = parse_cleanup_payload(&f.approval)?;
    for index in 0..4 {
        let mut payload = original.clone();
        match index {
            0 => payload.schema = APPROVAL_CLEANUP_SCHEMA.into(),
            1 => payload.operation_id = "dd".repeat(32),
            2 => payload.dispatch_anchor.plan_hash = "aa".repeat(32),
            _ => payload.dispatch_anchor.executor_authority_generation += 1,
        }
        let other = completed(&Action::pending(&f.staged, Kind::Approval, &payload)?)?;
        let participants = Participants::select(&f.staged, vec![other, f.receipt.clone()])?;
        assert!(participants.approval_set(&f.staged).is_err());
    }
    let mut shifted = original;
    shifted.dispatch_anchor.authorized_at_unix_ms += 1;
    let altered = completed(&Action::pending(&f.staged, Kind::Approval, &shifted)?)?;
    assert!(!retains(&altered, &f.approval));
    assert!(!retains(&altered, &completed(&f.approval)?));
    Ok(())
}

#[test]
fn missing_reserved_committed_or_different_set_refuse_even_after_completion() -> TestResult {
    let mut f = Fixture::new()?;
    let original = f.authority.row.clone();
    let set = original.approval_set();
    let different = ApprovalSetReservationInput::new(
        set.approval_set_hash().into(),
        set.members().to_vec(),
        set.proposal_deadline() + 1,
    )?;
    for after_ack in [false, true] {
        if after_ack {
            assert!(f
                .load()?
                .complete_approval(&f.staged, || Ok(10), |_| Ok(()))?);
        }
        assert!(Compensation::load(&f.store, None, &f.staged).is_err());
        f.authority.visible.store(false, Ordering::SeqCst);
        assert!(f.load().is_err());
        f.authority.visible.store(true, Ordering::SeqCst);
        for (state, id, input) in [
            (
                Reservation::Reserved,
                original.operation_id().to_owned(),
                set,
            ),
            (
                Reservation::Committed,
                original.operation_id().to_owned(),
                set,
            ),
            (Reservation::Cancelled, "cc".repeat(32), set),
            (
                Reservation::Cancelled,
                original.operation_id().to_owned(),
                &different,
            ),
        ] {
            f.authority.row = ApprovalReservation::from_persisted_parts(id, input.clone(), state)?;
            assert!(f.load().is_err());
        }
        f.authority.row = original.clone();
        assert!(f.load().is_ok());
    }
    Ok(())
}

#[test]
fn lost_tombstone_during_callback_keeps_claim_pending_until_expiry() -> TestResult {
    let f = Fixture::new()?;
    let mut work = f.load()?;
    assert!(work
        .complete_approval(
            &f.staged,
            || Ok(10),
            |payload| {
                assert_eq!(payload.operation_id, f.staged.operation_id());
                assert_eq!(&payload.approval_set, f.authority.row.approval_set());
                f.authority.visible.store(false, Ordering::SeqCst);
                Ok(())
            }
        )
        .is_err());
    f.authority.visible.store(true, Ordering::SeqCst);
    let mut retry = f.load()?;
    assert_eq!(retry.rows.approval.state(), State::Claimed);
    assert!(!retry.complete_approval(&f.staged, || Ok(11), |_| panic!("live claim"))?);
    assert!(retry.complete_approval(&f.staged, || Ok(10 + CLEANUP_CLAIM_LEASE_MS), |_| Ok(()))?);
    assert_eq!(retry.rows.approval.state(), State::Completed);
    assert!(retry.complete_approval(
        &f.staged,
        || Err(changed()),
        |_| panic!("already complete")
    )?);
    let terminal = stage(
        &f.store,
        &f.staged,
        Op::CompensatedBeforeDispatch,
        &f.receipt,
    )?;
    assert!(!retry.publication_finished(&terminal)?);
    let Claim::Claimed(claim) =
        f.store
            .claim_cleanup_action(f.receipt.action_id(), "receipt", 20, 30)?
    else {
        return Err("missing receipt claim".into());
    };
    assert!(matches!(
        f.store
            .acknowledge_cleanup_action(claim.action_id(), claim.version(), "receipt")?,
        Ack::Applied(_)
    ));
    assert!(retry.publication_finished(&terminal)?);
    f.authority.visible.store(false, Ordering::SeqCst);
    assert!(retry.publication_finished(&terminal).is_err());
    Ok(())
}

#[derive(Clone, Copy)]
enum Fault {
    UnstoredClaim,
    UnstoredCompletion,
    UnstoredAck,
    LostTombstoneAfterAck,
}

struct Journal<'a>(&'a Fixture, Fault);

impl AdmissionOperationStore for Journal<'_> {
    fn create_prepared(
        &self,
        _: AdmissionOperation,
    ) -> Result<AdmissionOperationCreateOutcome, StoreError> {
        panic!("must not create an operation")
    }
    fn compare_and_swap(
        &self,
        _: AdmissionOperationCompareAndSwap<'_>,
    ) -> Result<AdmissionOperationCasOutcome, StoreError> {
        panic!("must not finalize compensation")
    }
    fn count_unresolved_by_authority(
        &self,
        _: AdmissionOperationKind,
        _: &str,
    ) -> Result<u64, StoreError> {
        panic!("unexpected inventory")
    }
    fn cleanup_journal_delegate(&self) -> Option<&dyn AdmissionOperationStore> {
        Some(&self.0.store)
    }
    fn load(&self, id: &str) -> Result<Option<AdmissionOperation>, StoreError> {
        self.0.store.load(id)
    }
    fn claim_cleanup_action(
        &self,
        id: &str,
        token: &str,
        now: u64,
        end: u64,
    ) -> Result<Claim, StoreError> {
        let expected = self.0.approval.claim_checked(token.to_owned(), now, end)?;
        match self.1 {
            Fault::UnstoredClaim => Ok(Claim::Claimed(expected)),
            Fault::UnstoredCompletion => Ok(Claim::Completed(expected.acknowledge_checked()?)),
            _ => self.0.store.claim_cleanup_action(id, token, now, end),
        }
    }
    fn acknowledge_cleanup_action(
        &self,
        id: &str,
        version: u64,
        token: &str,
    ) -> Result<Ack, StoreError> {
        match self.1 {
            Fault::UnstoredAck => {
                let claim = self.0.approval.claim_checked(
                    token.to_owned(),
                    10,
                    10 + CLEANUP_CLAIM_LEASE_MS,
                )?;
                Ok(Ack::Applied(claim.acknowledge_checked()?))
            }
            Fault::LostTombstoneAfterAck => {
                let result = self
                    .0
                    .store
                    .acknowledge_cleanup_action(id, version, token)?;
                self.0.authority.visible.store(false, Ordering::SeqCst);
                Ok(result)
            }
            _ => panic!("unretained claim cannot be acknowledged"),
        }
    }
}

#[test]
fn claim_and_ack_replies_cannot_replace_durable_readback() -> TestResult {
    for fault in [
        Fault::UnstoredClaim,
        Fault::UnstoredCompletion,
        Fault::UnstoredAck,
        Fault::LostTombstoneAfterAck,
    ] {
        let f = Fixture::new()?;
        let store = Journal(&f, fault);
        let mut work = Compensation::load(&store, Some(&f.authority), &f.staged)?;
        let mut confirmations = 0;
        let outcome = work.complete_approval(
            &f.staged,
            || Ok(10),
            |_| {
                confirmations += 1;
                Ok(())
            },
        );
        assert!(outcome.is_err());
        assert_eq!(
            confirmations,
            usize::from(matches!(
                fault,
                Fault::UnstoredAck | Fault::LostTombstoneAfterAck
            ))
        );
        assert_eq!(
            f.store.load(f.staged.operation_id())?.as_ref(),
            Some(&f.staged)
        );
        let rows = Participants::load(&f.store, &f.staged)?;
        assert_eq!(rows.receipt, f.receipt);
        let expected = match fault {
            Fault::UnstoredClaim | Fault::UnstoredCompletion => State::Pending,
            Fault::UnstoredAck => State::Claimed,
            Fault::LostTombstoneAfterAck => {
                assert!(f.load().is_err());
                State::Completed
            }
        };
        assert_eq!(rows.approval.state(), expected);
    }
    Ok(())
}
