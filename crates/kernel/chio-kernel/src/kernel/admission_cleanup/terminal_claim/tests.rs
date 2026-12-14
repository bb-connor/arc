//! Exercise the real journal transitions without signing or publishing a receipt.
use super::*;
use crate::security_admission_operation::{
    AdmissionCleanupActionCasOutcome as Ack, AdmissionCleanupActionClaimOutcome as Claim,
    AdmissionCleanupActionState as State, AdmissionDispatchState as Dispatch,
    AdmissionOperationCasOutcome as Transition, AdmissionOperationCompareAndSwap as Cas,
    AdmissionOperationCreateOutcome as Creation, AdmissionOperationError as StoreError,
    AdmissionOperationKind as Kind, AdmissionOperationState as Op, InMemoryAdmissionOperationStore,
    PreparedAdmissionOperation,
};
use std::cell::Cell;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const START: u64 = 1_700_000_000_000;
const DEADLINE: u64 = START + CLEANUP_CLAIM_LEASE_MS;

fn transition(op: &AdmissionOperation, state: Op, dispatch: Dispatch) -> Cas<'_> {
    Cas {
        operation_id: op.operation_id(),
        expected_version: op.version(),
        coordinator_lease_epoch: op.coordinator_lease_epoch(),
        next_state: state,
        next_dispatch_state: dispatch,
        next_coordinator_lease_epoch: op.coordinator_lease_epoch(),
        last_error: None,
    }
}

fn applied(result: Transition) -> TestResult<AdmissionOperation> {
    match result {
        Transition::Applied(op) => Ok(op),
        _ => Err("expected an applied operation".into()),
    }
}

struct Fixture {
    store: InMemoryAdmissionOperationStore,
    committed: AdmissionOperation,
    terminal: AdmissionOperation,
    expected: AdmissionCleanupAction,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let store = InMemoryAdmissionOperationStore::new();
        let prepared = AdmissionOperation::prepared(PreparedAdmissionOperation {
            kind: Kind::GovernedActiveResponse,
            coordinator_authority_id: "executor".into(),
            request_id: "request".into(),
            capability_id: "operator".into(),
            authorization_capability_hash: "11".repeat(32),
            request_binding_hash: "22".repeat(32),
            policy_hash: "33".repeat(32),
            broker_attempt_id: None,
            budget_hold_id: None,
            approval_set_hash: Some("44".repeat(32)),
            execution_nonce_id: None,
            coordinator_lease_epoch: 7,
        })?;
        assert_eq!(
            store.create_prepared(prepared.clone())?,
            Creation::Created(prepared.clone())
        );
        let reserved = applied(store.compare_and_swap(transition(
            &prepared,
            Op::ApprovalReserved,
            Dispatch::NotStarted,
        ))?)?;
        let committed = applied(store.compare_and_swap(transition(
            &reserved,
            Op::DispatchCommitted,
            Dispatch::Committed,
        ))?)?;
        let expected = AdmissionCleanupAction::pending(
            &committed,
            AdmissionCleanupActionKind::TerminalReceipt,
            &"receipt",
        )?;
        let terminal = applied(store.compare_and_swap_with_cleanup_action(
            transition(&committed, Op::Completed, Dispatch::EffectCompleted),
            expected.clone(),
        )?)?;
        Ok(Self {
            store,
            committed,
            terminal,
            expected,
        })
    }

    fn work(&self) -> TerminalOutbox<'_> {
        TerminalOutbox {
            store: &self.store,
            operation: &self.terminal,
            expected: &self.expected,
        }
    }
}

fn never() -> Result<(), KernelError> {
    panic!("unexpected receipt preparation")
}

fn never_publish(
    _: &AdmissionCleanupAction,
    _: &mut dyn FnMut() -> Result<(), KernelError>,
) -> Result<(), KernelError> {
    panic!("unexpected receipt publication")
}

#[test]
fn owns_the_original_lease_before_publication_and_completes_once() -> TestResult {
    let case = Fixture::new()?;
    let work = case.work();
    let prepared = Cell::new(false);
    let published = Cell::new(false);
    let clock = Cell::new(START);
    assert!(work.run(
        || Ok(clock.get()),
        || {
            assert!(!prepared.replace(true));
            assert_eq!(work.read()?.state(), State::Claimed);
            clock.set(DEADLINE - 1);
            Ok(())
        },
        |expected_ack, check_live| {
            assert!(prepared.get());
            let retained = work.read()?;
            let token = retained.claim_token().ok_or_else(changed)?;
            assert_eq!(
                retained,
                case.expected
                    .claim_checked(token.to_owned(), START, DEADLINE)?
            );
            assert_eq!(expected_ack, &retained.acknowledge_checked()?);
            assert!(!work.run(|| Ok(clock.get()), never, never_publish)?);
            check_live()?;
            assert!(!published.replace(true));
            Ok(())
        }
    )?);
    assert!(published.get());
    let completed = work.read()?;
    assert_eq!(completed.state(), State::Completed);
    assert_eq!(completed.version(), 2);
    assert!(work.run(|| Err(changed()), never, never_publish)?);
    assert_eq!(work.read()?, completed);
    Ok(())
}

#[test]
fn failed_publication_stays_claimed_until_exact_expiry() -> TestResult {
    let case = Fixture::new()?;
    let work = case.work();
    assert!(work
        .run(|| Ok(START), || Ok(()), |_, _| Err(changed()))
        .is_err());
    let held = work.read()?;
    assert_eq!(held.state(), State::Claimed);
    assert!(!work.run(|| Ok(DEADLINE - 1), never, never_publish)?);
    assert_eq!(work.read()?, held);
    assert!(work.run(
        || Ok(DEADLINE),
        || Ok(()),
        |expected_ack, check_live| {
            check_live()?;
            let next = work.read()?;
            assert_eq!(expected_ack, &next.acknowledge_checked()?);
            assert_ne!(next.claim_token(), held.claim_token());
            assert_eq!(next.version(), held.version() + 1);
            Ok(())
        }
    )?);
    assert_eq!(work.read()?.version(), 3);
    Ok(())
}

#[test]
fn failed_preparation_leaves_the_original_lease_without_publishing() -> TestResult {
    let case = Fixture::new()?;
    let work = case.work();
    let result = work.run(
        || Ok(START),
        || Err(KernelError::Internal("preparation failed".into())),
        never_publish,
    );
    assert!(matches!(result, Err(KernelError::Internal(reason)) if reason == "preparation failed"));
    let held = work.read()?;
    assert_eq!(held.state(), State::Claimed);
    assert_eq!(held.claim_deadline_unix_ms(), Some(DEADLINE));
    assert!(!work.run(|| Ok(DEADLINE - 1), never, never_publish)?);
    assert_eq!(work.read()?, held);
    Ok(())
}

#[test]
fn preparation_cannot_publish_after_expiry_regression_or_clock_failure() -> TestResult {
    for after_prepare in [Some(DEADLINE), Some(DEADLINE + 1), Some(START + 1), None] {
        let case = Fixture::new()?;
        let work = case.work();
        let clock = Cell::new(Some(START));
        let prepared = Cell::new(false);
        let result = work.run(
            // The regression stays above the start time. It must be
            // compared with the last observation just before preparation.
            || clock.replace(Some(START + 2)).ok_or_else(changed),
            || {
                prepared.set(true);
                clock.set(after_prepare);
                Ok(())
            },
            never_publish,
        );
        assert!(prepared.get());
        assert!(result.is_err(), "{after_prepare:?}");
        let held = work.read()?;
        assert_eq!(held.state(), State::Claimed);
        assert_eq!(held.version(), 1);
        assert_eq!(held.claim_deadline_unix_ms(), Some(DEADLINE));
    }
    Ok(())
}

#[test]
fn writes_require_a_live_lease_after_store_callbacks() -> TestResult {
    for after_store in [Some(DEADLINE), Some(DEADLINE + 1), Some(START + 3), None] {
        let case = Fixture::new()?;
        let work = case.work();
        let clock = Cell::new(Some(START));
        let mut entered = false;
        let result = work.run(
            || clock.get().ok_or_else(changed),
            || Ok(()),
            |_, check_live| {
                clock.set(Some(START + 4));
                check_live()?;
                entered = true;
                clock.set(after_store);
                check_live()?;
                panic!("stored receipt after invalid lease sample {after_store:?}")
            },
        );
        assert!(entered);
        assert!(result.is_err());
        assert_eq!(work.read()?.state(), State::Claimed);
    }
    Ok(())
}

#[test]
fn failed_publication_check_cannot_be_recovered_by_a_later_clock_sample() -> TestResult {
    let case = Fixture::new()?;
    let work = case.work();
    let clock = Cell::new(START);
    let result = work.run(
        || Ok(clock.get()),
        || Ok(()),
        |_, check_live| {
            clock.set(DEADLINE);
            assert!(check_live().is_err());
            // A caller swallowing the first failure must not get a fresh
            // lease or an ACK when the clock moves back into the window.
            clock.set(START + 1);
            assert!(check_live().is_err());
            Ok(())
        },
    );
    assert!(result.is_err());
    assert_eq!(work.read()?.state(), State::Claimed);
    Ok(())
}

#[test]
fn acknowledgement_time_must_follow_the_last_publication_check() -> TestResult {
    let case = Fixture::new()?;
    let work = case.work();
    let clock = Cell::new(START);
    let result = work.run(
        || Ok(clock.get()),
        || Ok(()),
        |_, check_live| {
            clock.set(START + 10);
            check_live()?;
            clock.set(START + 9);
            Ok(())
        },
    );
    assert!(result.is_err());
    assert_eq!(work.read()?.state(), State::Claimed);
    Ok(())
}

#[test]
fn stale_or_unavailable_time_cannot_publish_or_acknowledge() -> TestResult {
    for samples in [
        [START, DEADLINE, DEADLINE, DEADLINE],
        [START, START - 1, START, START],
        [START, 0, START, START],
        [START, START + 1, START + 2, START + 1],
        [START, START + 1, START + 2, DEADLINE],
        [START, START + 1, START + 2, 0],
    ] {
        let case = Fixture::new()?;
        let prepared = Cell::new(false);
        let published = Cell::new(false);
        let [_, before, _, _] = samples;
        let mut readings = samples.into_iter();
        let result = case.work().run(
            || {
                readings
                    .next()
                    .filter(|time| *time != 0)
                    .ok_or_else(changed)
            },
            || {
                prepared.set(true);
                Ok(())
            },
            |_, _| {
                published.set(true);
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(prepared.get(), (START..DEADLINE).contains(&before));
        assert_eq!(published.get(), prepared.get());
        assert_eq!(case.work().read()?.state(), State::Claimed);
    }
    let case = Fixture::new()?;
    assert!(case
        .work()
        .run(|| Ok(u64::MAX), never, never_publish)
        .is_err());
    assert_eq!(case.work().read()?, case.expected);
    Ok(())
}

#[test]
fn changed_operation_and_payload_never_obtain_a_lease() -> TestResult {
    let case = Fixture::new()?;
    let different =
        case.committed
            .transition_checked(Op::Completed, Dispatch::EffectCompleted, 8, None)?;
    for operation in [&case.committed, &different] {
        let work = TerminalOutbox {
            operation,
            ..case.work()
        };
        assert!(work.run(|| Ok(START), never, never_publish).is_err());
    }
    let substituted = AdmissionCleanupAction::pending(
        &case.committed,
        AdmissionCleanupActionKind::TerminalReceipt,
        &"other",
    )?;
    let work = TerminalOutbox {
        expected: &substituted,
        ..case.work()
    };
    assert!(work.run(|| Ok(START), never, never_publish).is_err());
    assert_eq!(case.work().read()?, case.expected);
    Ok(())
}

// Force races at the journal boundary, leaving the underlying transitions real.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Race {
    Duplicate,
    WrongToken,
    WrongDeadline,
    ExtraVersion,
    UnstoredClaim,
    UnstoredCompletion,
    Busy,
    Completed,
    AckNotStored,
    AckNotSent,
    AckReplyLost,
    WrongAck,
    LeaseTaken,
}

struct RacingStore<'a>(&'a Fixture, Race);

impl AdmissionOperationStore for RacingStore<'_> {
    fn create_prepared(&self, op: AdmissionOperation) -> Result<Creation, StoreError> {
        self.0.store.create_prepared(op)
    }

    fn load(&self, id: &str) -> Result<Option<AdmissionOperation>, StoreError> {
        self.0.store.load(id)
    }

    fn count_unresolved_by_authority(&self, kind: Kind, id: &str) -> Result<u64, StoreError> {
        self.0.store.count_unresolved_by_authority(kind, id)
    }

    fn compare_and_swap(&self, cas: Cas<'_>) -> Result<Transition, StoreError> {
        self.0.store.compare_and_swap(cas)
    }

    fn load_cleanup_actions(&self, id: &str) -> Result<Vec<AdmissionCleanupAction>, StoreError> {
        let mut rows = self.0.store.load_cleanup_actions(id)?;
        if self.1 == Race::Duplicate {
            rows.push(self.0.expected.clone());
        }
        Ok(rows)
    }

    fn claim_cleanup_action(
        &self,
        id: &str,
        token: &str,
        now: u64,
        end: u64,
    ) -> Result<Claim, StoreError> {
        let store = &self.0.store;
        match self.1 {
            Race::WrongToken => return store.claim_cleanup_action(id, "other", now, end),
            Race::WrongDeadline => return store.claim_cleanup_action(id, token, now, end + 1),
            Race::ExtraVersion => {
                store.claim_cleanup_action(id, "other", now - 1, now)?;
            }
            Race::UnstoredClaim | Race::UnstoredCompletion => {
                let row = self.0.expected.claim_checked(token.into(), now, end)?;
                return Ok(if self.1 == Race::UnstoredClaim {
                    Claim::Claimed(row)
                } else {
                    Claim::Completed(row.acknowledge_checked()?)
                });
            }
            Race::Busy | Race::Completed => {
                store.claim_cleanup_action(id, "other", now, end)?;
                if self.1 == Race::Completed {
                    store.acknowledge_cleanup_action(id, 1, "other")?;
                }
            }
            _ => {}
        }
        store.claim_cleanup_action(id, token, now, end)
    }

    fn acknowledge_cleanup_action(
        &self,
        id: &str,
        version: u64,
        token: &str,
    ) -> Result<Ack, StoreError> {
        assert_ne!(self.1, Race::LeaseTaken, "lost lease must stop before ACK");
        let lost = || StoreError::Unavailable("lost acknowledgement".into());
        if self.1 == Race::AckNotSent {
            return Err(lost());
        }
        let current = self
            .0
            .store
            .load_cleanup_actions(self.0.terminal.operation_id())?
            .pop()
            .ok_or_else(lost)?;
        if self.1 == Race::AckNotStored {
            return Ok(Ack::Applied(current.acknowledge_checked()?));
        }
        let result = self
            .0
            .store
            .acknowledge_cleanup_action(id, version, token)?;
        match self.1 {
            Race::AckReplyLost => Err(lost()),
            Race::WrongAck => Ok(Ack::Applied(current)),
            _ => Ok(result),
        }
    }
}

#[test]
fn refuses_substitution_and_confirms_the_winning_claim() -> TestResult {
    for race in [
        Race::Duplicate,
        Race::WrongToken,
        Race::WrongDeadline,
        Race::ExtraVersion,
        Race::UnstoredClaim,
        Race::UnstoredCompletion,
        Race::Busy,
        Race::Completed,
    ] {
        let case = Fixture::new()?;
        let store = RacingStore(&case, race);
        let work = TerminalOutbox {
            store: &store,
            ..case.work()
        };
        let result = work.run(|| Ok(START), never, never_publish);
        match race {
            Race::Busy => assert!(!result?),
            Race::Completed => assert!(result?),
            _ => assert!(result.is_err(), "{race:?}"),
        }
    }
    Ok(())
}

#[test]
fn preparation_cannot_publish_under_a_replacement_lease() -> TestResult {
    let case = Fixture::new()?;
    let store = RacingStore(&case, Race::LeaseTaken);
    let work = TerminalOutbox {
        store: &store,
        ..case.work()
    };
    // Keep the local clock live to isolate the journal ownership check.
    let result = work.run(
        || Ok(START),
        || {
            assert!(matches!(
                case.store.claim_cleanup_action(
                    case.expected.action_id(),
                    "successor",
                    DEADLINE,
                    DEADLINE + 1,
                )?,
                Claim::Claimed(_)
            ));
            Ok(())
        },
        never_publish,
    );
    assert!(result.is_err());
    assert_eq!(work.read()?.claim_token(), Some("successor"));
    Ok(())
}

#[test]
fn publication_cannot_acknowledge_a_replacement_lease() -> TestResult {
    // Exercise both a store callback before append and a delivery callback
    // after append. Neither can transfer ownership to a new worker.
    for before_append in [true, false] {
        let case = Fixture::new()?;
        let store = RacingStore(&case, Race::LeaseTaken);
        let work = TerminalOutbox {
            store: &store,
            ..case.work()
        };
        let result = work.run(
            || Ok(START),
            || Ok(()),
            |_, check_live| {
                case.store.claim_cleanup_action(
                    case.expected.action_id(),
                    "successor",
                    DEADLINE,
                    DEADLINE + 1,
                )?;
                if before_append {
                    check_live()?;
                    panic!("appended under a successor's claim");
                }
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(work.read()?.claim_token(), Some("successor"));
    }
    Ok(())
}

#[test]
fn exact_ack_and_readback_are_required_even_after_a_successful_publish() -> TestResult {
    for race in [
        Race::AckNotStored,
        Race::AckNotSent,
        Race::AckReplyLost,
        Race::WrongAck,
    ] {
        let case = Fixture::new()?;
        let store = RacingStore(&case, race);
        let work = TerminalOutbox {
            store: &store,
            ..case.work()
        };
        let published = Cell::new(false);
        let result = work.run(
            || Ok(START),
            || Ok(()),
            |expected_ack, check_live| {
                assert_eq!(&work.read()?.acknowledge_checked()?, expected_ack);
                check_live()?;
                published.set(true);
                Ok(())
            },
        );
        assert!(published.get());
        if race == Race::AckReplyLost {
            assert!(result?);
        } else {
            assert!(result.is_err(), "{race:?}");
        }
        let stored = matches!(race, Race::AckReplyLost | Race::WrongAck);
        assert_eq!(work.run(|| Ok(START + 1), never, never_publish)?, stored);
    }
    Ok(())
}
