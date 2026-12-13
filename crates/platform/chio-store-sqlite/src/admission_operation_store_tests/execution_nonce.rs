use super::*;
use chio_core::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core::crypto::{PublicKey, Signer};
use chio_kernel::admission_operation::{
    AdmissionExecutionNonceReservationV1, RetainedToolAdmissionRequestV1,
};
use chio_kernel::execution_nonce::{mint_execution_nonce, ExecutionNonceConfig};
use chio_kernel::{KernelAuthoritySnapshot, ThresholdApprovalReplayReservationV1};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[path = "execution_nonce/caller_dispatch_context.rs"]
mod caller_dispatch_context;
#[path = "execution_nonce/caller_share_index.rs"]
mod caller_share_index;
#[path = "execution_nonce/caller_share_isolation.rs"]
mod caller_share_isolation;
#[path = "execution_nonce/caller_share_work.rs"]
mod caller_share_work;
#[path = "execution_nonce/domain.rs"]
mod domain;
#[path = "execution_nonce/issuance.rs"]
mod issuance;
#[path = "execution_nonce/lifecycle.rs"]
mod lifecycle;
#[cfg(unix)]
#[path = "execution_nonce/native_preflight.rs"]
mod native_preflight;
#[path = "execution_nonce/preflight.rs"]
mod preflight;
#[cfg(unix)]
#[path = "execution_nonce/supplemental_selector.rs"]
mod supplemental_selector;

struct NonceFixture {
    fixture: Fixture,
    operation: AdmissionOperationV1,
    original: RetainedToolAdmissionRequestV1,
    originals: Arc<AnchoredOriginals>,
    subject: PublicKey,
    reservation: AdmissionExecutionNonceReservationV1,
}

fn nonce_fixture() -> TestResult<NonceFixture> {
    nonce_fixture_with_budget(false)
}

fn nonce_fixture_with_budget(real_budget: bool) -> TestResult<NonceFixture> {
    advance_nonce_fixture(prepared_nonce_fixture(None)?, real_budget, None, true)
}

fn prepared_nonce_fixture(approval_seconds: Option<u64>) -> TestResult<NonceFixture> {
    own_prepared(unowned_prepared_nonce_fixture(approval_seconds)?)
}

fn own_prepared(mut fixture: NonceFixture) -> TestResult<NonceFixture> {
    fixture.operation = preflight::own_and_clean(
        &fixture.fixture,
        &fixture.operation,
        &fixture.originals.snapshot,
    )?;
    Ok(fixture)
}

pub(super) fn nonce_original(
    fixture: &Fixture,
    originals: &AnchoredOriginals,
    subject: &PublicKey,
    request_id: &str,
    requirements: AdmissionParticipantRequirements,
) -> TestResult<(AdmissionOperationV1, RetainedToolAdmissionRequestV1)> {
    let issuer = originals.snapshot.authorities().capability();
    let issuer_key = issuer.public_key()?;
    assert_ne!(subject.id(), originals.snapshot.dispatch_id());
    let capability = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "original-capability".into(),
            issuer: issuer_key.id(),
            subject: subject.id(),
            scope: serde_json::from_value(serde_json::json!({"grants": [{
                "server_id": "server", "tool_name": "tool", "operations": ["invoke"]
            }]}))?,
            issued_at: now_ms() / 1000,
            expires_at: now_ms() / 1000 + 300,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        issuer,
    )?;
    assert!(capability.verify_signature(&issuer_key)?);
    retained_request::original_with_capability(
        &fixture.fence,
        request_id,
        requirements,
        None,
        &originals.signer,
        &subject.id(),
        capability,
    )
}

fn nonce_requirements(approval_seconds: Option<u64>) -> AdmissionParticipantRequirements {
    AdmissionParticipantRequirements {
        broker_attempt: true,
        budget_capture: true,
        execution_nonce: true,
        approval: approval_seconds.is_some(),
        ..AdmissionParticipantRequirements::NONE
    }
}

fn unowned_prepared_nonce_fixture(approval_seconds: Option<u64>) -> TestResult<NonceFixture> {
    let (fixture, originals) = anchored_fixture()?;
    let subject = Keypair::generate().public_key();
    let (operation, original) = nonce_original(
        &fixture,
        &originals,
        &subject,
        "original-request",
        nonce_requirements(approval_seconds),
    )?;
    unowned_prepared_nonce_fixture_in(fixture, originals, subject, operation, original)
}

fn unowned_prepared_nonce_fixture_in(
    fixture: Fixture,
    originals: Arc<AnchoredOriginals>,
    subject: PublicKey,
    operation: AdmissionOperationV1,
    original: RetainedToolAdmissionRequestV1,
) -> TestResult<NonceFixture> {
    original.validate_binding(operation.binding())?;
    originals.enroll(&operation)?;
    begin_enrolled_nonce_fixture(fixture, originals, subject, operation, original)
}

fn begin_enrolled_nonce_fixture(
    fixture: Fixture,
    originals: Arc<AnchoredOriginals>,
    subject: PublicKey,
    operation: AdmissionOperationV1,
    original: RetainedToolAdmissionRequestV1,
) -> TestResult<NonceFixture> {
    fixture.store.begin_with_retained_tool_request(
        &operation,
        &original,
        &fixture.fence,
        now_ms(),
    )?;
    let reservation = AdmissionExecutionNonceReservationV1::mint_for_operation(
        &operation,
        &original,
        &originals.snapshot,
        &ExecutionNonceConfig::default(),
        now_ms(),
    )?;
    Ok(NonceFixture {
        fixture,
        operation,
        original,
        originals,
        subject,
        reservation,
    })
}

fn advance_nonce_fixture(
    fixture: NonceFixture,
    real_budget: bool,
    approval: Option<&ThresholdApprovalReplayReservationV1>,
    issue: bool,
) -> TestResult<NonceFixture> {
    advance_nonce_fixture_with_transport(fixture, real_budget, approval, issue, None)
}

fn advance_nonce_fixture_with_transport(
    fixture: NonceFixture,
    real_budget: bool,
    approval: Option<&ThresholdApprovalReplayReservationV1>,
    issue: bool,
    transport_id: Option<&str>,
) -> TestResult<NonceFixture> {
    advance_nonce_fixture_with_budget_ids(
        fixture,
        real_budget,
        approval,
        issue,
        transport_id,
        ("nonce-hold", "nonce-authorize"),
    )
}

fn advance_nonce_fixture_with_budget_ids(
    fixture: NonceFixture,
    real_budget: bool,
    approval: Option<&ThresholdApprovalReplayReservationV1>,
    issue: bool,
    transport_id: Option<&str>,
    (hold_id, event_id): (&str, &str),
) -> TestResult<NonceFixture> {
    let NonceFixture {
        fixture,
        mut operation,
        original,
        originals,
        subject,
        reservation,
    } = fixture;
    if issue {
        let command = nonce_command(
            &fixture.store,
            &fixture.fence,
            &operation,
            &originals.snapshot,
            vec![AdmissionAttachment::ExecutionNonceIssuanceDigest(
                AdmissionDigest::try_new("issuance", sha256_hex(reservation.canonical_bytes()))?,
            )],
            AdmissionOperationState::Prepared,
        )?;
        operation = fixture
            .store
            .issue_execution_nonce_and_commit_admission(&command, &reservation, now_ms())?
            .into_operation();
    }
    let mut attempt = provider_attempt(&operation, "nonce-attempt");
    if let Some(transport_id) = transport_id {
        attempt.transport_id = transport_id.into();
    }
    for (state, attachment) in [
        (
            AdmissionOperationState::BrokerAttemptRegistered,
            AdmissionAttachment::BrokerAttempt(attempt),
        ),
        (
            AdmissionOperationState::BudgetAuthorized,
            AdmissionAttachment::BudgetHoldId(identifier("hold", hold_id)),
        ),
    ] {
        let command = nonce_command(
            &fixture.store,
            &fixture.fence,
            &operation,
            &originals.snapshot,
            vec![attachment],
            state,
        )?;
        operation = if real_budget && state == AdmissionOperationState::BudgetAuthorized {
            fixture
                .store
                .authorize_budget_and_commit_admission(
                    &operation,
                    command.recovery_lease(),
                    lifecycle::budget_request_with_ids(&fixture, &operation, hold_id, event_id),
                    None,
                    None,
                    &fixture.fence,
                    now_ms(),
                )?
                .1
        } else {
            fixture
                .store
                .compare_and_swap(&command, now_ms())?
                .into_operation()
        };
    }
    if let Some(approval) = approval {
        operation = lifecycle::reserve_approvals(
            &fixture,
            &operation,
            &original,
            &originals.snapshot,
            &subject,
            approval,
        )?;
    }
    Ok(NonceFixture {
        fixture,
        operation,
        original,
        originals,
        subject,
        reservation,
    })
}

fn nonce_command(
    store: &SqliteAdmissionOperationStore,
    fence: &StoreMutationFence,
    operation: &AdmissionOperationV1,
    snapshot: &KernelAuthoritySnapshot,
    attachments: Vec<AdmissionAttachment>,
    state: AdmissionOperationState,
) -> TestResult<AdmissionOperationCommand> {
    let now = now_ms();
    let lease = store.claim_recovery(
        operation.binding().operation_id(),
        operation.version(),
        &execution_nonce_coordinator_id(snapshot.dispatch_key())?,
        now,
        now + 60_000,
        fence,
    )?;
    Ok(AdmissionOperationCommand::new(
        operation.binding().operation_id().clone(),
        operation.version(),
        lease,
        attachments,
        Some(state),
        None,
        None,
    )?)
}

fn reserve_command(fixture: &NonceFixture) -> TestResult<AdmissionOperationCommand> {
    nonce_command(
        &fixture.fixture.store,
        &fixture.fixture.fence,
        &fixture.operation,
        &fixture.originals.snapshot,
        vec![AdmissionAttachment::ExecutionNonceId(
            fixture.reservation.nonce_id().clone(),
        )],
        AdmissionOperationState::ReadyToDispatch,
    )
}

#[test]
fn durable_nonce_reservation_is_atomic_fenced_and_replays_after_restart() -> TestResult {
    let mut fixture = nonce_fixture()?;
    let command = reserve_command(&fixture)?;
    fixture.operation = fixture
        .fixture
        .store
        .reserve_execution_nonce_and_commit_admission(&command, &fixture.reservation, now_ms())?
        .into_operation();
    assert_eq!(
        fixture.operation.state(),
        AdmissionOperationState::ReadyToDispatch
    );
    let replay = reserve_command(&fixture)?;
    assert!(matches!(
        fixture
            .fixture
            .store
            .reserve_execution_nonce_and_commit_admission(
                &replay,
                &fixture.reservation,
                now_ms(),
            )?,
        AdmissionCommandResult::Idempotent(_)
    ));
    let operation_id = fixture.operation.binding().operation_id().clone();
    let expected = fixture.reservation.canonical_bytes().to_vec();
    let Fixture {
        _temp,
        database,
        lock_root,
        authority,
        store,
        fence,
        _clock,
    } = fixture.fixture;
    drop(store);
    drop(authority);
    fixture.originals.fresh.store(false, Ordering::SeqCst);
    let reopened = SqliteAuthorityStore::open_serving_with_original_authorities(
        &database,
        &lock_root,
        chio_test_support::clock::clock(),
        fixture.originals,
    )?;
    let store = reopened.admission_operation_store();
    assert!(matches!(
        store.load_execution_nonce_reservation(&operation_id, &fence, now_ms()),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    let retained = store
        .load_execution_nonce_reservation(&operation_id, &reopened.mutation_fence(), now_ms())?
        .ok_or("lost reservation")?;
    assert_eq!(retained.canonical_bytes(), expected);
    assert_eq!(
        format!("{retained:?}"),
        "AdmissionExecutionNonceReservationV1 { .. }"
    );
    let count: i64 = Connection::open(database)?.query_row(
        "SELECT COUNT(*) FROM admission_execution_nonce_reservations",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 1);
    Ok(())
}

#[test]
fn durable_nonce_reservation_rolls_back_on_operation_or_record_write_failure() -> TestResult {
    for (table, mutation) in [
        ("admission_operations", "UPDATE"),
        ("admission_operation_commits", "INSERT"),
        ("admission_execution_nonce_reservations", "INSERT"),
    ] {
        let fixture = nonce_fixture()?;
        let command = reserve_command(&fixture)?;
        let connection = Connection::open(&fixture.fixture.database)?;
        let before: i64 = connection.query_row(
            "SELECT COUNT(*) FROM admission_operation_commits",
            [],
            |row| row.get(0),
        )?;
        fixture.fixture.store.connection()?.execute_batch(&format!("CREATE TRIGGER fail_nonce BEFORE {mutation} ON {table} BEGIN SELECT RAISE(ABORT, 'injected nonce failure'); END;"))?;
        let error = fixture
            .fixture
            .store
            .reserve_execution_nonce_and_commit_admission(&command, &fixture.reservation, now_ms())
            .expect_err("injected cutpoint succeeded");
        assert!(
            error.to_string().contains("injected nonce failure"),
            "{error}"
        );
        assert_eq!(
            fixture
                .fixture
                .store
                .load_by_operation_id(fixture.operation.binding().operation_id())?,
            Some(fixture.operation.clone())
        );
        let after: i64 = connection.query_row(
            "SELECT COUNT(*) FROM admission_operation_commits",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(before, after);
        assert!(fixture
            .fixture
            .store
            .load_execution_nonce_reservation(
                fixture.operation.binding().operation_id(),
                &fixture.fixture.fence,
                now_ms()
            )?
            .is_none());
    }
    Ok(())
}

#[test]
fn durable_nonce_generic_cas_cannot_invent_or_advance_a_reservation() -> TestResult {
    let mut fixture = nonce_fixture()?;
    let command = reserve_command(&fixture)?;
    let error = fixture
        .fixture
        .store
        .compare_and_swap(&command, now_ms())
        .expect_err("raw nonce attachment accepted");
    assert!(error.to_string().contains("atomic participant"), "{error}");
    fixture.operation = fixture
        .fixture
        .store
        .reserve_execution_nonce_and_commit_admission(&command, &fixture.reservation, now_ms())?
        .into_operation();
    let command = nonce_command(
        &fixture.fixture.store,
        &fixture.fixture.fence,
        &fixture.operation,
        &fixture.originals.snapshot,
        vec![],
        AdmissionOperationState::CapturePending,
    )?;
    let error = fixture
        .fixture
        .store
        .compare_and_swap(&command, now_ms())
        .expect_err("capture advanced without committing its nonce");
    assert!(error.to_string().contains("atomic participant"), "{error}");
    Ok(())
}

#[test]
fn durable_nonce_reservation_rechecks_issuer_and_expiry_before_mutation() -> TestResult {
    let fixture = nonce_fixture()?;
    let command = reserve_command(&fixture)?;
    let wrong_snapshot = terminal_receipts::original_snapshot(
        &fixture.originals.signer,
        Arc::new(Keypair::generate()),
    )?;
    let mut wire: serde_json::Value =
        serde_json::from_slice(fixture.reservation.canonical_bytes())?;
    let mut signed: chio_kernel::execution_nonce::SignedExecutionNonce =
        serde_json::from_value(wire["signed_nonce"].clone())?;
    domain::sign_for(&fixture.operation, &mut signed, &wrong_snapshot)?;
    let wrong_issuer = AdmissionExecutionNonceReservationV1::verify(
        &fixture.operation,
        &fixture.original,
        &signed,
        &wrong_snapshot,
        now_ms(),
    )?;
    let error = fixture
        .fixture
        .store
        .reserve_execution_nonce_and_commit_admission(&command, &wrong_issuer, now_ms())
        .expect_err("different trusted key replaced the coordinator");
    assert!(
        error
            .to_string()
            .contains("execution nonce reservation binding is invalid"),
        "{error}"
    );
    wire["issuer"] = serde_json::to_value(wrong_snapshot.dispatch_key())?;
    assert!(AdmissionExecutionNonceReservationV1::from_canonical_bytes(
        &canonical_json_bytes(&wire)?,
        &fixture.operation,
        &fixture.original,
        &fixture.originals.snapshot,
        now_ms()
    )
    .is_err());
    let expires = wire["signed_nonce"]["nonce"]["expires_at"]
        .as_u64()
        .ok_or("missing expiry")?
        * 1000;
    let error = fixture
        .fixture
        .store
        .reserve_execution_nonce_and_commit_admission(&command, &fixture.reservation, expires)
        .expect_err("expired nonce reached durable reservation");
    assert!(
        error.to_string().contains("execution nonce expired"),
        "{error}"
    );
    assert!(fixture
        .fixture
        .store
        .load_execution_nonce_reservation(
            fixture.operation.binding().operation_id(),
            &fixture.fixture.fence,
            now_ms()
        )?
        .is_none());
    Ok(())
}

#[test]
fn durable_nonce_tampering_removal_and_oversized_storage_fail_reads_and_restart() -> TestResult {
    for (trigger, mutation, expected) in [
        ("admission_execution_nonce_reservations_no_delete",
          "DELETE FROM admission_execution_nonce_reservations;", "no durable reservation"),
        ("admission_execution_nonce_reservations_immutable",
          "UPDATE admission_execution_nonce_reservations SET reserved_at_unix_ms = reserved_at_unix_ms + 1;", "exact admission commit"),
        ("admission_execution_nonce_reservations_immutable",
          "PRAGMA ignore_check_constraints = ON;
          UPDATE admission_execution_nonce_reservations SET reservation_json = zeroblob(16385);
          PRAGMA ignore_check_constraints = OFF;", "storage bound"),
    ] {
        let fixture = nonce_fixture()?;
        let command = reserve_command(&fixture)?;
        fixture.fixture.store.reserve_execution_nonce_and_commit_admission(
            &command, &fixture.reservation, now_ms())?;
        let connection = fixture.fixture.store.connection()?;
        let restore: String = connection.query_row(
            "SELECT sql FROM sqlite_schema WHERE type = 'trigger' AND name = ?1",
            [trigger],
            |row| row.get(0),
        )?;
        connection.execute_batch(&format!("DROP TRIGGER {trigger};"))?;
        connection.execute_batch(mutation)?;
        connection.execute_batch(&restore)?;
        drop(connection);
        let error = fixture.fixture.store.load_by_operation_id(fixture.operation.binding().operation_id())
            .expect_err("corrupted nonce reservation was accepted");
        assert!(error.to_string().contains(expected), "{error}");
        let Fixture { _temp, database, lock_root, authority, store, .. } = fixture.fixture;
        drop(store);
        drop(authority);
        let error = match SqliteAuthorityStore::open_serving_with_original_authorities(
            &database, &lock_root, chio_test_support::clock::clock(), fixture.originals,
        ) {
            Ok(_) => return Err("corrupt nonce reservation reopened".into()),
            Err(error) => error,
        };
        assert!(error.to_string().contains(expected), "{error}");
    }
    Ok(())
}

#[test]
fn durable_nonce_identity_cannot_be_updated_or_deleted() -> TestResult {
    let fixture = nonce_fixture()?;
    let command = reserve_command(&fixture)?;
    fixture
        .fixture
        .store
        .reserve_execution_nonce_and_commit_admission(&command, &fixture.reservation, now_ms())?;
    let connection = fixture.fixture.store.connection()?;
    for statement in [
        "DELETE FROM admission_execution_nonce_reservations",
        "UPDATE admission_execution_nonce_reservations SET nonce_id = 'replacement'",
    ] {
        assert!(connection.execute(statement, []).is_err());
    }
    Ok(())
}

#[test]
fn durable_nonce_expired_reservation_remains_available_only_as_history() -> TestResult {
    let mut fixture = nonce_fixture()?;
    let command = reserve_command(&fixture)?;
    fixture.operation = fixture
        .fixture
        .store
        .reserve_execution_nonce_and_commit_admission(&command, &fixture.reservation, now_ms())?
        .into_operation();
    let replay = reserve_command(&fixture)?;
    let wire: serde_json::Value = serde_json::from_slice(fixture.reservation.canonical_bytes())?;
    let expires = wire["signed_nonce"]["nonce"]["expires_at"]
        .as_u64()
        .ok_or("missing expiry")?
        * 1000;
    let historical = fixture
        .fixture
        .store
        .load_execution_nonce_reservation(
            fixture.operation.binding().operation_id(),
            &fixture.fixture.fence,
            expires,
        )?
        .ok_or("expired history disappeared")?;
    assert_eq!(
        historical.canonical_bytes(),
        fixture.reservation.canonical_bytes()
    );
    assert!(AdmissionExecutionNonceReservationV1::from_canonical_bytes(
        historical.canonical_bytes(),
        &fixture.operation,
        &fixture.original,
        &fixture.originals.snapshot,
        expires
    )
    .is_err());
    let error = fixture
        .fixture
        .store
        .reserve_execution_nonce_and_commit_admission(&replay, &historical, expires)
        .expect_err("expired history authorized a reservation replay");
    assert!(
        error.to_string().contains("execution nonce expired"),
        "{error}"
    );
    Ok(())
}

#[test]
fn durable_nonce_decoder_rejects_unbound_noncanonical_and_future_artifacts() -> TestResult {
    let fixture = nonce_fixture()?;
    let mut noncanonical = fixture.reservation.canonical_bytes().to_vec();
    noncanonical.push(b' ');
    let error = AdmissionExecutionNonceReservationV1::from_canonical_bytes(
        &noncanonical,
        &fixture.operation,
        &fixture.original,
        &fixture.originals.snapshot,
        now_ms(),
    )
    .expect_err("noncanonical nonce record accepted");
    assert!(error.to_string().contains("canonical JSON"), "{error}");
    let mut wire: serde_json::Value =
        serde_json::from_slice(fixture.reservation.canonical_bytes())?;
    wire["signed_nonce"]["nonce"]["issued_at"] = serde_json::json!(now_ms() / 1000 + 10);
    let error = AdmissionExecutionNonceReservationV1::from_canonical_bytes(
        &canonical_json_bytes(&wire)?,
        &fixture.operation,
        &fixture.original,
        &fixture.originals.snapshot,
        now_ms(),
    )
    .expect_err("future issuance interval accepted");
    assert!(error.to_string().contains("issuance interval"), "{error}");
    wire["operation_id"] = serde_json::json!("a".repeat(64));
    let error = AdmissionExecutionNonceReservationV1::from_canonical_bytes(
        &canonical_json_bytes(&wire)?,
        &fixture.operation,
        &fixture.original,
        &fixture.originals.snapshot,
        now_ms(),
    )
    .expect_err("wrong operation accepted");
    assert!(error.to_string().contains("binding is invalid"), "{error}");
    Ok(())
}

#[test]
fn durable_nonce_contenders_in_distinct_namespaces_share_one_replay_identity() -> TestResult {
    issuance::contenders_share_one_identity()
}

#[path = "execution_nonce/issuer_encoding.rs"]
mod issuer_encoding;
