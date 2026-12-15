use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use chio_core::crypto::{sha256_hex, Keypair};
use chio_core::economic_continuity::{
    verify_economic_state_batch_advance, verify_economic_state_view,
    EconomicAdmissionHandoffStateV1, EconomicAdmissionHandoffV1, EconomicContentV1,
    EconomicEffectSlotV1, EconomicEffectStateV1, EconomicEffectTargetV1, EconomicEffectTerminalV1,
    EconomicRequestBindingV1, EconomicResourceHeadV1, EconomicResourceKeyV1,
    EconomicStateAnchorError, EconomicStateAnchorPins, EconomicStateAnchorViewV1,
    EconomicStateBatchV1, EconomicStateTransitionV1, EconomicTerminalResultV1,
    EconomicTransitionAuthorizationV1, EconomicTransitionProofVerifier,
    VerifiedEconomicStateBatchAdvance, VerifiedEconomicStateView, CHIO_ECONOMIC_EFFECT_SLOT_SCHEMA,
    CHIO_ECONOMIC_RESOURCE_HEAD_SCHEMA, CHIO_ECONOMIC_STATE_ANCHOR_VIEW_SCHEMA,
    CHIO_ECONOMIC_STATE_BATCH_SCHEMA,
};
use chio_kernel::admission_operation::{
    execution_nonce_coordinator_id, qualified_lease, AdmissionAttachment, AdmissionAuthorityUse,
    AdmissionBeginResult, AdmissionDigest, AdmissionIdentifier, AdmissionIncident,
    AdmissionOperationBindingInputV1, AdmissionOperationBindingV1, AdmissionOperationCommand,
    AdmissionOperationKind, AdmissionOperationState, AdmissionOperationStore,
    AdmissionOperationStoreError, AdmissionOperationV1, AdmissionParticipantRequirements,
    AdmissionProjectionContext, AdmissionRecoveryLease, AdmissionRequestBindingV1,
    AdmissionTerminalProjection, AdmissionTerminalReplay, AuthenticatedRequestNamespace,
    ClaimedTransition, OriginalAdmissionAuthorities, OriginalAdmissionAuthority,
    ProviderAttemptBindingV1, QualifiedAdmissionOperationStoreExt, QualifiedAdmissionTransitionExt,
    RecoveryClaimRequest, SideEffectClass, SignedAdmissionTerminalProjectionV1,
    UntrustedAdmissionRecoveryClaim,
};
use chio_kernel::budget_store::{
    BudgetAdmissionBinding, BudgetAuthorizeHoldDecision, BudgetAuthorizeHoldRequest,
    BudgetCaptureInvocationRequest, BudgetEventAuthority, BudgetInvocationCaptureDecision,
    BudgetReconcileHoldRequest,
};
use chio_kernel::payment::{
    PaymentJournalRecord, PaymentJournalState, PaymentJournalTransition, PaymentRailMode,
};
use chio_kernel::receipt_store::{
    AnchoredAdmissionProjectionStore, ReceiptStore, ReceiptStoreError,
};
use chio_kernel::{AdmissionPaymentSettlementBegin, BudgetStore, CanonicalRevocationSet};
use chio_test_support::clock::ClockScope;
use rusqlite::types::Value;
use rusqlite::{params, Connection};
use tempfile::TempDir;

use super::*;

#[path = "admission_operation_store_tests/terminal_receipts.rs"]
mod terminal_receipts;
pub(crate) use terminal_receipts::refusal_receipt;

#[path = "admission_operation_store_tests/anchored_terminal.rs"]
mod anchored_terminal;
#[path = "admission_operation_store_tests/authority_clock.rs"]
mod authority_clock;
#[path = "admission_operation_store_tests/budget_atomicity.rs"]
mod budget_atomicity;
#[cfg(unix)]
#[path = "admission_operation_store_tests/budget_selector_corruption.rs"]
mod budget_selector_corruption;
#[path = "admission_operation_store_tests/credit_authorization.rs"]
mod credit_authorization;
#[path = "admission_operation_store_tests/credit_exposure.rs"]
mod credit_exposure;
#[path = "admission_operation_store_tests/dpop_replay.rs"]
mod dpop_replay;
#[path = "admission_operation_store_tests/execution_nonce.rs"]
mod execution_nonce;
#[path = "admission_operation_store_tests/factor_assignment.rs"]
mod factor_assignment;
#[path = "admission_operation_store_tests/governed_approval_replay.rs"]
mod governed_approval_replay;
#[path = "admission_operation_store_tests/injected_clock.rs"]
mod injected_clock;
#[path = "admission_operation_store_tests/integrity.rs"]
mod integrity;
#[path = "admission_operation_store_tests/obligation.rs"]
mod obligation;
#[path = "admission_operation_store_tests/observation_clock.rs"]
mod observation_clock;
#[path = "admission_operation_store_tests/recovery.rs"]
mod recovery;
#[path = "admission_operation_store_tests/retained_request.rs"]
mod retained_request;
#[path = "admission_operation_store_tests/runtime_source.rs"]
mod runtime_source;
#[path = "admission_operation_store_tests/schema.rs"]
mod schema;
#[path = "admission_operation_store_tests/security_participant_migration.rs"]
pub(super) mod security_participant_migration;
#[path = "admission_operation_store_tests/security_participant_state.rs"]
pub(super) mod security_participant_state;
#[path = "admission_operation_store_tests/stop_epoch.rs"]
mod stop_epoch;
#[path = "admission_operation_store_tests/terminal_reader_bounds.rs"]
mod terminal_reader_bounds;
#[path = "admission_operation_store_tests/threshold_approval.rs"]
mod threshold_approval;
use crate::{
    admission_terminal_projection_effect_result, EconomicStateCacheError, EconomicStateStageStatus,
    SqliteAuthorityStore, SqliteServingOwnerError,
};

type AnchoredTestResult<T = ()> = Result<T, Box<dyn Error>>;

struct Fixture {
    _temp: TempDir,
    database: PathBuf,
    lock_root: PathBuf,
    authority: SqliteAuthorityStore,
    store: SqliteAdmissionOperationStore,
    fence: StoreMutationFence,
    _clock: Option<ClockScope>,
}

/// Enrol only independently prepared operations, before begin. The provider
/// cannot learn an original selection by loading a database row or envelope.
struct AnchoredOriginals {
    thresholds: threshold_approval::ThresholdOriginals,
    signer: Keypair,
    dispatch: Arc<Keypair>,
    snapshot: Arc<chio_kernel::KernelAuthoritySnapshot>,
    bindings: Mutex<Vec<AdmissionOperationBindingV1>>,
    fresh: AtomicBool,
}

impl OriginalAdmissionAuthorities for AnchoredOriginals {
    fn resolve_threshold(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<
        chio_kernel::admission_operation::OriginalThresholdAuthority,
        AdmissionOperationStoreError,
    > {
        self.resolve(binding, usage)?;
        self.thresholds.resolve(binding, usage)
    }

    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalAdmissionAuthority, AdmissionOperationStoreError> {
        if usage == AdmissionAuthorityUse::Fresh && !self.fresh.load(Ordering::SeqCst) {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        let bindings = self
            .bindings
            .lock()
            .map_err(|_| AdmissionOperationStoreError::Fenced)?;
        let original = bindings
            .iter()
            .find(|original| *original == binding)
            .ok_or(AdmissionOperationStoreError::Fenced)?;
        OriginalAdmissionAuthority::for_test(original, self.snapshot.clone(), usage)
    }
}

impl AnchoredOriginals {
    fn enroll(&self, prepared: &AdmissionOperationV1) -> AnchoredTestResult<()> {
        let mut bindings = self
            .bindings
            .lock()
            .map_err(|_| "test custody is unavailable")?;
        if bindings
            .iter()
            .any(|binding| binding.operation_id() == prepared.binding().operation_id())
        {
            return Err("duplicate original operation".into());
        }
        bindings.push(prepared.binding().clone());
        Ok(())
    }

    fn finalizing_operation(
        &self,
        fixture: &Fixture,
        request_id: &str,
        capability_id: &str,
        begun_at: u64,
    ) -> AnchoredTestResult<AdmissionOperationV1> {
        let operation = prepared_operation(
            &fixture.fence,
            AdmissionOperationKind::ToolDispatch,
            request_id,
            capability_id,
        );
        self.enroll(&operation)?;
        let claimant = execution_nonce_coordinator_id(self.snapshot.dispatch_key())?;
        Ok(finalize_prepared_tool_operation(
            fixture,
            operation,
            begun_at,
            claimant.as_str(),
        ))
    }

    fn unknown_projection(
        &self,
        fixture: &Fixture,
        operation: &AdmissionOperationV1,
        incident_id: &str,
        incident_digest: char,
        at: u64,
    ) -> AnchoredTestResult<AdmissionTerminalProjection> {
        let authority = self.resolve(operation.binding(), AdmissionAuthorityUse::Fresh)?;
        let claimant = execution_nonce_coordinator_id(authority.dispatch_key())?;
        let lease = claim(fixture, operation, claimant.as_str(), at);
        anchored_terminal::original_unknown_projection(
            operation,
            &lease,
            incident_id,
            incident_digest,
            at,
            &self.signer,
            &authority,
        )
    }
}

fn anchored_fixture() -> AnchoredTestResult<(Fixture, Arc<AnchoredOriginals>)> {
    let signer = Keypair::generate();
    let dispatch = Arc::new(Keypair::generate());
    let originals = Arc::new(AnchoredOriginals {
        thresholds: Default::default(),
        snapshot: terminal_receipts::original_snapshot(&signer, dispatch.clone())?,
        signer,
        dispatch,
        bindings: Mutex::default(),
        fresh: AtomicBool::new(true),
    });
    let clock = fixed_clock();
    let temp = tempfile::tempdir()?;
    secure_directory(temp.path());
    let database = temp.path().join("authority.db");
    let lock_root = temp.path().join("locks");
    create_lock_root(&lock_root);
    SqliteAuthorityStore::provision_with_original_authorities(
        &database,
        &lock_root,
        originals.as_ref(),
    )?;
    let authority = SqliteAuthorityStore::open_serving_with_original_authorities(
        &database,
        &lock_root,
        chio_test_support::clock::clock(),
        originals.clone(),
    )?;
    let fence = authority.mutation_fence();
    let store = authority.admission_operation_store();
    Ok((
        Fixture {
            _temp: temp,
            database,
            lock_root,
            authority,
            store,
            fence,
            _clock: Some(clock),
        },
        originals,
    ))
}

fn fixture() -> Fixture {
    open_fixture(Some(fixed_clock()))
}

fn fixture_real_time() -> Fixture {
    open_fixture(None)
}

fn fixed_clock() -> ClockScope {
    chio_test_support::clock::scope_unix_secs(chio_test_support::clock::unix_seconds())
}

fn open_fixture(clock: Option<ClockScope>) -> Fixture {
    let temp = tempfile::tempdir().expect("tempdir");
    secure_directory(temp.path());
    let database = temp.path().join("authority.db");
    let lock_root = temp.path().join("locks");
    create_lock_root(&lock_root);
    SqliteAuthorityStore::provision(&database, &lock_root).expect("provision authority");
    let authority =
        crate::test_authority::open_serving(&database, &lock_root).expect("open authority");
    let fence = authority.mutation_fence();
    let store = authority.admission_operation_store();
    Fixture {
        _temp: temp,
        database,
        lock_root,
        authority,
        store,
        fence,
        _clock: clock,
    }
}

/// Tightens a fixture directory to owner-only access. Both `tempfile::tempdir` and
/// `fs::create_dir` inherit the process umask, and `validate_secure_directory`
/// refuses anything group or world writable.
fn secure_directory(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("secure directory");
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn create_lock_root(lock_root: &std::path::Path) {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(lock_root).expect("create lock root");
}

fn identifier(field: &'static str, value: &str) -> AdmissionIdentifier {
    AdmissionIdentifier::try_new(field, value).expect("valid identifier")
}

fn digest(field: &'static str, byte: char) -> AdmissionDigest {
    AdmissionDigest::try_new(field, byte.to_string().repeat(64)).expect("valid digest")
}

fn prepared_operation(
    fence: &StoreMutationFence,
    kind: AdmissionOperationKind,
    request_id: &str,
    capability_id: &str,
) -> AdmissionOperationV1 {
    let namespace = AuthenticatedRequestNamespace::for_local_system(identifier(
        "coordinator_authority_id",
        "local-test-authority",
    ))
    .expect("namespace");
    let participant_requirements = match kind {
        AdmissionOperationKind::ToolDispatch => AdmissionParticipantRequirements {
            broker_attempt: true,
            budget_capture: true,
            ..AdmissionParticipantRequirements::NONE
        },
        AdmissionOperationKind::GovernedActiveResponse => AdmissionParticipantRequirements {
            approval: true,
            ..AdmissionParticipantRequirements::NONE
        },
        AdmissionOperationKind::GovernedEconomicMutation => AdmissionParticipantRequirements::NONE,
    };
    let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
        kind,
        namespace,
        request_id: identifier("request_id", request_id),
        capability_id: identifier("capability_id", capability_id),
        authorization_capability_hash: digest("authorization_capability_hash", 'a'),
        request_binding: AdmissionRequestBindingV1::new_with_action_parameter_hash(
            digest("immutable_request_hash", 'b'),
            AdmissionDigest::try_new("action_parameter_hash", sha256_hex(b"{}"))
                .expect("action parameter hash"),
            participant_requirements,
        )
        .expect("request binding"),
        policy_hash: digest("policy_hash", 'c'),
        effect_class: SideEffectClass::SideEffecting,
    })
    .expect("binding");
    AdmissionOperationV1::prepare(binding, fence.owner_epoch).expect("prepared operation")
}

fn prepared_payment_operation(
    fence: &StoreMutationFence,
    request_id: &str,
    capability_id: &str,
) -> AdmissionOperationV1 {
    let namespace = AuthenticatedRequestNamespace::for_local_system(identifier(
        "coordinator_authority_id",
        "local-test-authority",
    ))
    .expect("namespace");
    let requirements = AdmissionParticipantRequirements {
        broker_attempt: true,
        budget_capture: true,
        payment: true,
        ..AdmissionParticipantRequirements::NONE
    };
    let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
        kind: AdmissionOperationKind::ToolDispatch,
        namespace,
        request_id: identifier("request_id", request_id),
        capability_id: identifier("capability_id", capability_id),
        authorization_capability_hash: digest("authorization_capability_hash", 'a'),
        request_binding: AdmissionRequestBindingV1::new_with_action_parameter_hash(
            digest("immutable_request_hash", 'b'),
            AdmissionDigest::try_new("action_parameter_hash", sha256_hex(b"{}"))
                .expect("action parameter hash"),
            requirements,
        )
        .expect("request binding"),
        policy_hash: digest("policy_hash", 'c'),
        effect_class: SideEffectClass::Monetary,
    })
    .expect("binding");
    AdmissionOperationV1::prepare(binding, fence.owner_epoch).expect("prepared operation")
}

fn provider_attempt(
    operation: &AdmissionOperationV1,
    attempt_id: &str,
) -> ProviderAttemptBindingV1 {
    ProviderAttemptBindingV1 {
        operation_id: operation.binding().operation_id().as_str().to_owned(),
        attempt_id: attempt_id.to_owned(),
        transport_id: "transport-test".to_owned(),
        transport_key_epoch: 1,
    }
}

fn now_ms() -> u64 {
    if let Some(fixed) = chio_test_support::clock::scoped_unix_secs() {
        return fixed.checked_mul(1_000).expect("fixed millisecond clock");
    }
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("millisecond clock")
}

fn claim(
    fixture: &Fixture,
    operation: &AdmissionOperationV1,
    claimant: &str,
    now: u64,
) -> AdmissionRecoveryLease {
    fixture
        .store
        .claim_recovery(
            operation.binding().operation_id(),
            operation.version(),
            &identifier("claimant_id", claimant),
            now,
            now + 10_000,
            &fixture.fence,
        )
        .expect("claim recovery")
}

fn command(
    operation: &AdmissionOperationV1,
    lease: AdmissionRecoveryLease,
    attachments: Vec<AdmissionAttachment>,
    next_state: AdmissionOperationState,
    terminal_replay: Option<AdmissionTerminalReplay>,
) -> AdmissionOperationCommand {
    AdmissionOperationCommand::new(
        operation.binding().operation_id().clone(),
        operation.version(),
        lease,
        attachments,
        Some(next_state),
        terminal_replay,
        None,
    )
    .expect("command")
}

fn finalize_prepared_tool_operation(
    fixture: &Fixture,
    mut operation: AdmissionOperationV1,
    begun_at: u64,
    claimant: &str,
) -> AdmissionOperationV1 {
    fixture
        .store
        .begin(&operation, &fixture.fence, begun_at)
        .expect("begin durable operation");
    let transitions = [
        (
            AdmissionOperationState::BrokerAttemptRegistered,
            vec![AdmissionAttachment::BrokerAttempt(provider_attempt(
                &operation,
                "projection-attempt",
            ))],
        ),
        (
            AdmissionOperationState::BudgetAuthorized,
            vec![AdmissionAttachment::BudgetHoldId(identifier(
                "budget_hold_id",
                "projection-hold",
            ))],
        ),
        (AdmissionOperationState::ReadyToDispatch, Vec::new()),
        (AdmissionOperationState::CapturePending, Vec::new()),
        (AdmissionOperationState::DispatchCommitted, Vec::new()),
        (
            AdmissionOperationState::Finalizing,
            vec![AdmissionAttachment::ToolOutcomeId(digest(
                "tool_outcome_id",
                'f',
            ))],
        ),
    ];
    for (index, (next_state, attachments)) in transitions.into_iter().enumerate() {
        let at = begun_at + 1 + u64::try_from(index).expect("transition index") * 2;
        let recovery = claim(fixture, &operation, claimant, at);
        operation = fixture
            .store
            .compare_and_swap(
                &command(&operation, recovery, attachments, next_state, None),
                at + 1,
            )
            .expect("advance durable operation")
            .into_operation();
    }
    operation
}

#[test]
fn participant_replay_rejects_a_superseded_same_fence_recovery_lease() -> AnchoredTestResult {
    let fixture = fixture();
    let operation = prepared_operation(
        &fixture.fence,
        AdmissionOperationKind::GovernedEconomicMutation,
        "superseded-participant-replay",
        "superseded-participant-capability",
    );
    let begun_at = now_ms();
    fixture.store.begin(&operation, &fixture.fence, begun_at)?;
    let first = claim(&fixture, &operation, "first-participant", begun_at + 1);
    let takeover_at = first.expires_at_unix_ms() + 1;
    let second = fixture.store.claim_recovery(
        operation.binding().operation_id(),
        operation.version(),
        &identifier("claimant_id", "second-participant"),
        takeover_at,
        takeover_at + 5_000,
        &fixture.fence,
    )?;
    let mut connection = fixture.store.connection()?;
    let transaction = fixture
        .store
        .begin_write(&mut connection, Some(&fixture.fence))?;

    assert!(matches!(
        verify_participant_recovery_tx(
            &transaction,
            &fixture.store.serving_owner,
            &operation,
            &first,
            takeover_at + 1,
        ),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    verify_participant_recovery_tx(
        &transaction,
        &fixture.store.serving_owner,
        &operation,
        &second,
        takeover_at + 1,
    )?;
    transaction.rollback()?;
    Ok(())
}

fn economic_digest(label: &str) -> String {
    sha256_hex(label.as_bytes())
}

fn admission_commit_rows(connection: &Connection) -> rusqlite::Result<Vec<[Value; 13]>> {
    let mut statement = connection.prepare(
        r#"
        SELECT commit_sequence, operation_id, operation_version, mutation_kind,
               operation_digest, recovery_claim_digest, participant_digest,
               previous_chain_digest, chain_digest,
               store_uuid, store_lease_id, store_owner_epoch, recorded_at_unix_ms
        FROM admission_operation_commits
        ORDER BY commit_sequence
        "#,
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok([
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
                row.get(8)?,
                row.get(9)?,
                row.get(10)?,
                row.get(11)?,
                row.get(12)?,
            ])
        })?
        .collect();
    rows
}

#[test]
fn begin_replays_exactly_conflicts_before_mutation_and_retains_rows() {
    let fixture = fixture();
    let operation = prepared_operation(
        &fixture.fence,
        AdmissionOperationKind::ToolDispatch,
        "request-replay",
        "capability-a",
    );
    let begun_at = now_ms();
    assert!(matches!(
        fixture.store.begin(&operation, &fixture.fence, begun_at),
        Ok(AdmissionBeginResult::Created(_))
    ));
    assert!(matches!(
        fixture.store.begin(&operation, &fixture.fence, begun_at),
        Ok(AdmissionBeginResult::ExactReplay {
            terminal_replay: None,
            ..
        })
    ));

    let conflicting = prepared_operation(
        &fixture.fence,
        AdmissionOperationKind::ToolDispatch,
        "request-replay",
        "capability-b",
    );
    assert!(matches!(
        fixture.store.begin(&conflicting, &fixture.fence, begun_at),
        Ok(AdmissionBeginResult::Conflict { .. })
    ));

    assert_eq!(
        fixture
            .store
            .load_terminal_replay(&operation.replay_key())
            .expect("terminal replay"),
        None
    );

    let connection = fixture.store.connection().expect("connection");
    assert!(connection
        .execute(
            "DELETE FROM admission_operations WHERE operation_id = ?1",
            [operation.binding().operation_id().as_str()],
        )
        .is_err());
}

#[test]
fn fresh_operation_epoch_must_match_the_active_serving_owner() {
    let fixture = fixture();
    let mut different_owner = fixture.fence.clone();
    different_owner.owner_epoch += 1;
    let operation = prepared_operation(
        &different_owner,
        AdmissionOperationKind::ToolDispatch,
        "request-wrong-coordinator-epoch",
        "capability-wrong-coordinator-epoch",
    );

    assert!(matches!(
        fixture.store.begin(&operation, &fixture.fence, now_ms()),
        Err(AdmissionOperationStoreError::Fenced)
    ));
}

#[test]
fn legal_transitions_round_trip_through_versioned_cas() {
    struct Case {
        kind: AdmissionOperationKind,
        state: AdmissionOperationState,
        attachments: Vec<AdmissionAttachment>,
    }

    let fixture = fixture();
    let cases = [
        Case {
            kind: AdmissionOperationKind::ToolDispatch,
            state: AdmissionOperationState::BrokerAttemptRegistered,
            attachments: Vec::new(),
        },
        Case {
            kind: AdmissionOperationKind::GovernedActiveResponse,
            state: AdmissionOperationState::ApprovalReserved,
            // The singular approval family uses one digest in both slots.
            attachments: vec![
                AdmissionAttachment::ThresholdProposalHash(digest("threshold_proposal_hash", 'e')),
                AdmissionAttachment::ApprovalSetHash(digest("approval_set_hash", 'e')),
            ],
        },
        Case {
            kind: AdmissionOperationKind::GovernedEconomicMutation,
            state: AdmissionOperationState::MutationReady,
            attachments: Vec::new(),
        },
    ];
    let base_time = now_ms();
    let operations = cases
        .into_iter()
        .enumerate()
        .map(|(index, case)| {
            let operation = prepared_operation(
                &fixture.fence,
                case.kind,
                &format!("request-transition-{index}"),
                &format!("capability-transition-{index}"),
            );
            fixture
                .store
                .begin(&operation, &fixture.fence, base_time)
                .expect("begin");
            (index, case, operation)
        })
        .collect::<Vec<_>>();
    for (index, case, operation) in operations {
        let now = base_time + 1 + u64::try_from(index).expect("index") * 10;
        let lease = claim(&fixture, &operation, &format!("worker-{index}"), now);
        let attachments = if case.state == AdmissionOperationState::BrokerAttemptRegistered {
            vec![AdmissionAttachment::BrokerAttempt(provider_attempt(
                &operation,
                "attempt-table",
            ))]
        } else {
            case.attachments
        };
        let updated = fixture
            .store
            .compare_and_swap(
                &command(&operation, lease, attachments, case.state, None),
                now + 1,
            )
            .expect("CAS")
            .into_operation();
        let loaded = fixture
            .store
            .load_by_operation_id(operation.binding().operation_id())
            .expect("load")
            .expect("operation");
        assert_eq!(updated, loaded);
        assert_eq!(loaded.state(), case.state);
        assert_eq!(loaded.version(), 2);
    }
}

#[test]
fn terminal_projection_is_atomic_replayable_and_retained() -> AnchoredTestResult {
    let (fixture, originals) = anchored_fixture()?;
    let begun_at = now_ms();
    let first = originals.finalizing_operation(
        &fixture,
        "request-projection-first",
        "capability-projection-first",
        begun_at,
    )?;
    let first_projection = originals.unknown_projection(
        &fixture,
        &first,
        "projection-shared-incident",
        'c',
        begun_at + 20,
    )?;
    let committed = fixture
        .store
        .commit_terminal_projection(&first_projection)?;
    assert_eq!(
        committed.state,
        AdmissionOperationState::OutcomeUnknownAfterDispatch
    );
    assert_eq!(
        fixture
            .store
            .commit_terminal_projection(&first_projection)
            .expect("replay identical projection"),
        committed
    );
    assert_eq!(
        fixture
            .store
            .load_terminal_replay(&first.replay_key())
            .expect("load terminal replay"),
        Some(committed.replay.clone())
    );

    let second = originals.finalizing_operation(
        &fixture,
        "request-projection-second",
        "capability-projection-second",
        begun_at + 30,
    )?;
    let conflicting = originals.unknown_projection(
        &fixture,
        &second,
        "projection-shared-incident",
        'd',
        begun_at + 50,
    )?;
    let connection = Connection::open(&fixture.database)?;
    let before = crate::tests::authority_snapshot(&connection)?;
    let anchor = fixture.authority.anchor_generation()?;
    assert!(fixture
        .store
        .commit_terminal_projection(&conflicting)
        .is_err());
    assert_eq!(crate::tests::authority_snapshot(&connection)?, before);
    assert_eq!(fixture.authority.anchor_generation()?, anchor);
    drop(connection);
    assert_eq!(
        fixture
            .store
            .load_by_operation_id(second.binding().operation_id())
            .expect("load operation after rollback"),
        Some(second.clone())
    );

    let AdmissionTerminalProjection::OutcomeUnknownAfterDispatch { receipt, .. } = &conflicting
    else {
        return Err("expected an unknown terminal projection".into());
    };
    let retry = AdmissionTerminalProjection::OutcomeUnknownAfterDispatch {
        receipt: receipt.clone(),
        context: conflicting.context().clone(),
        incident: Box::new(
            AdmissionIncident::from_verified(
                &second,
                conflicting.context(),
                AdmissionOperationState::OutcomeUnknownAfterDispatch,
                identifier("incident_id", "projection-second-incident"),
                digest("incident_digest", 'd'),
            )
            .expect("bind retry incident"),
        ),
    };
    fixture
        .store
        .commit_terminal_projection(&retry)
        .expect("retry clean terminal projection");

    let replay_key = first.replay_key();
    let Fixture {
        _temp,
        database,
        lock_root,
        authority,
        store,
        ..
    } = fixture;
    drop(store);
    drop(authority);
    originals.fresh.store(false, Ordering::SeqCst);
    let reopened = SqliteAuthorityStore::open_serving_with_original_authorities(
        &database,
        &lock_root,
        chio_test_support::clock::clock(),
        originals,
    )?;
    assert_eq!(
        reopened
            .admission_operation_store()
            .load_terminal_replay(&replay_key)?,
        Some(committed.replay)
    );
    drop(reopened);
    drop(_temp);
    Ok(())
}

#[test]
fn terminal_receipt_read_requires_exact_history_fence_and_retained_authority() -> AnchoredTestResult
{
    use chio_kernel::QualifiedAdmissionProjectionStore;

    let (fixture, originals) = anchored_fixture()?;
    let at = now_ms();
    let source = originals.finalizing_operation(
        &fixture,
        "receipt-history-request",
        "receipt-history-capability",
        at,
    )?;
    let projection = originals.unknown_projection(
        &fixture,
        &source,
        "receipt-history-incident",
        'b',
        at + 20,
    )?;
    let AdmissionTerminalProjection::OutcomeUnknownAfterDispatch { receipt, .. } = &projection
    else {
        return Err("expected receipt evidence".into());
    };
    let expected = receipt.receipt();
    let committed = fixture.store.commit_terminal_projection(&projection)?;
    let terminal = fixture
        .store
        .load_by_operation_id(source.binding().operation_id())?
        .ok_or("missing terminal operation")?;
    let connection = Connection::open(&fixture.database)?;
    let snapshot = crate::tests::authority_snapshot(&connection)?;
    let generation = fixture.authority.anchor_generation()?;
    originals.fresh.store(false, Ordering::SeqCst);
    let load = |operation: &AdmissionOperationV1, fence: &StoreMutationFence| {
        fixture.store.load_terminal_receipt_bytes(operation, fence)
    };
    assert!(matches!(
        load(&source, &fixture.fence),
        Err(ReceiptStoreError::Conflict(_))
    ));
    let mut stale = fixture.fence.clone();
    stale.owner_epoch += 1;
    assert!(matches!(
        load(&terminal, &stale),
        Err(ReceiptStoreError::Fenced)
    ));
    let expected_bytes = chio_core::canonical_json_bytes(expected)?;
    assert_eq!(load(&terminal, &fixture.fence)?, expected_bytes);
    let retained = fixture
        .store
        .load_chio_receipt(&expected.id)?
        .ok_or("missing retained receipt")?;
    assert_eq!(chio_core::canonical_json_bytes(&retained)?, expected_bytes);
    assert_eq!(
        fixture.store.commit_terminal_projection(&projection)?,
        committed
    );
    originals
        .bindings
        .lock()
        .map_err(|_| "custody lock")?
        .clear();
    assert!(matches!(
        load(&terminal, &fixture.fence),
        Err(ReceiptStoreError::Fenced)
    ));
    assert!(matches!(
        fixture.store.load_chio_receipt(&expected.id),
        Err(ReceiptStoreError::Fenced)
    ));
    assert!(matches!(
        fixture.store.list_terminal_receipts_after(None, 1),
        Err(ReceiptStoreError::Fenced)
    ));
    assert_eq!(crate::tests::authority_snapshot(&connection)?, snapshot);
    assert_eq!(fixture.authority.anchor_generation()?, generation);
    Ok(())
}

#[test]
fn signed_projection_replay_cannot_start_a_new_effect_with_historical_authority(
) -> AnchoredTestResult {
    let (fixture, originals) = anchored_fixture()?;
    let at = now_ms();
    let source = originals.finalizing_operation(
        &fixture,
        "receipt-replay-request",
        "receipt-replay-capability",
        at,
    )?;
    let authority = originals.resolve(source.binding(), AdmissionAuthorityUse::Fresh)?;
    let projection =
        originals.unknown_projection(&fixture, &source, "receipt-replay-incident", 'd', at + 20)?;
    let envelope = SignedAdmissionTerminalProjectionV1::from_verified(
        &source,
        &projection,
        &fixture.store.admission_projection_capabilities(),
        &originals.snapshot.authorities().receipt()?,
        &authority,
    )?;
    let connection = Connection::open(&fixture.database)?;
    let before = crate::tests::authority_snapshot(&connection)?;
    let initial = fixture.authority.anchor_generation()?;
    originals.fresh.store(false, Ordering::SeqCst);
    assert!(matches!(
        fixture.store.commit_signed_terminal_projection(&envelope),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    assert_eq!(crate::tests::authority_snapshot(&connection)?, before);
    assert_eq!(fixture.authority.anchor_generation()?, initial);
    originals.fresh.store(true, Ordering::SeqCst);
    let terminal = fixture.store.commit_signed_terminal_projection(&envelope)?;
    let retained = crate::tests::authority_snapshot(&connection)?;
    let generation = fixture.authority.anchor_generation()?;
    originals.fresh.store(false, Ordering::SeqCst);
    assert_eq!(
        fixture.store.commit_signed_terminal_projection(&envelope)?,
        terminal
    );
    originals
        .bindings
        .lock()
        .map_err(|_| "custody lock")?
        .clear();
    assert!(matches!(
        fixture.store.commit_signed_terminal_projection(&envelope),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    assert_eq!(crate::tests::authority_snapshot(&connection)?, retained);
    assert_eq!(fixture.authority.anchor_generation()?, generation);
    Ok(())
}

#[test]
fn signed_terminal_projection_is_bound_to_the_durable_kernel_claimant() -> Result<(), Box<dyn Error>>
{
    let (fixture, originals) = anchored_fixture()?;
    let begun_at = now_ms();
    let operation = originals.finalizing_operation(
        &fixture,
        "request-signed-projection",
        "capability-signed-projection",
        begun_at,
    )?;
    let authority = originals.resolve(operation.binding(), AdmissionAuthorityUse::Fresh)?;
    let projection = originals.unknown_projection(
        &fixture,
        &operation,
        "signed-projection-incident",
        'e',
        begun_at + 20_000,
    )?;
    let envelope = SignedAdmissionTerminalProjectionV1::from_verified(
        &operation,
        &projection,
        &fixture.store.admission_projection_capabilities(),
        &originals.snapshot.authorities().receipt()?,
        &authority,
    )?;
    let signed_bytes = envelope
        .verify(&authority, AdmissionAuthorityUse::Fresh)?
        .projection_json()
        .to_vec();
    let interleaved = prepared_operation(
        &fixture.fence,
        AdmissionOperationKind::ToolDispatch,
        "request-interleaved-projection",
        "capability-interleaved-projection",
    );
    fixture
        .store
        .begin(&interleaved, &fixture.fence, begun_at + 21_000)
        .expect("later independent decision arrives before this signed projection");
    let committed = fixture
        .store
        .commit_signed_terminal_projection(&envelope)
        .expect("commit signed terminal projection");
    assert_eq!(
        committed.state,
        AdmissionOperationState::OutcomeUnknownAfterDispatch
    );
    assert_eq!(
        fixture
            .store
            .commit_signed_terminal_projection(&envelope)
            .expect("exact signed replay"),
        committed
    );
    let retained_bytes: Vec<u8> = fixture.store.connection().expect("connection")
        .query_row("SELECT projection_json FROM admission_operation_terminal_projections WHERE operation_id = ?1",
            [operation.binding().operation_id().as_str()], |row| row.get(0))
        .expect("retained signed projection");
    assert_eq!(
        retained_bytes, signed_bytes,
        "authority must not restamp signed evidence"
    );

    let second_begun_at = begun_at + 30_000;
    let second = originals.finalizing_operation(
        &fixture,
        "request-signer-substitution",
        "capability-signer-substitution",
        second_begun_at,
    )?;
    let authorized = originals.resolve(second.binding(), AdmissionAuthorityUse::Fresh)?;
    let authorized_claimant = execution_nonce_coordinator_id(authorized.dispatch_key())?;
    let attacker = Keypair::generate();
    let foreign = terminal_receipts::original_snapshot(&attacker, originals.dispatch.clone())?;
    let foreign_authority = OriginalAdmissionAuthority::for_test(
        second.binding(),
        foreign.clone(),
        AdmissionAuthorityUse::Fresh,
    )?;
    let second_lease = claim(
        &fixture,
        &second,
        authorized_claimant.as_str(),
        second_begun_at + 20_000,
    );
    let second_projection = anchored_terminal::original_unknown_projection(
        &second,
        &second_lease,
        "signer-substitution-incident",
        'd',
        second_begun_at + 20_000,
        &attacker,
        &foreign_authority,
    )?;
    let substituted = SignedAdmissionTerminalProjectionV1::from_verified(
        &second,
        &second_projection,
        &fixture.store.admission_projection_capabilities(),
        &foreign.authorities().receipt()?,
        &foreign_authority,
    )?;
    assert_eq!(foreign_authority.dispatch_key(), authorized.dispatch_key());
    assert_ne!(foreign_authority.receipt_key(), authorized.receipt_key());
    substituted.verify(&foreign_authority, AdmissionAuthorityUse::Fresh)?;
    assert!(matches!(
        substituted.verify(&authorized, AdmissionAuthorityUse::Fresh),
        Err(AdmissionOperationError::TerminalProjectionBindingMismatch)
    ));
    let connection = Connection::open(&fixture.database)?;
    let before = crate::tests::authority_snapshot(&connection)?;
    let anchor = fixture.authority.anchor_generation()?;
    assert!(matches!(
        fixture
            .store
            .commit_signed_terminal_projection(&substituted),
        Err(AdmissionOperationStoreError::Operation(
            AdmissionOperationError::TerminalProjectionBindingMismatch
        ))
    ));
    assert_eq!(crate::tests::authority_snapshot(&connection)?, before);
    assert_eq!(fixture.authority.anchor_generation()?, anchor);
    assert_eq!(
        fixture
            .store
            .load_by_operation_id(second.binding().operation_id())
            .expect("load after signer rejection"),
        Some(second)
    );
    Ok(())
}

#[path = "admission_operation_store_tests/connection_recovery.rs"]
#[cfg(unix)]
mod connection_recovery;

#[path = "admission_operation_store_tests/authorization_consumption.rs"]
mod authorization_consumption;
