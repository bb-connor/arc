use super::*;
use chio_core::crypto::PublicKey;
use chio_test_support::prelude::TestResultOk;

#[path = "real_adapter/kernel_review.rs"]
mod kernel_review;
#[path = "real_adapter/reservation_ownership.rs"]
mod reservation_ownership;
use crate::security::event_consumer::tests::*;

use kernel_fixture::{
    build_kernel, ActiveResponseArtifacts, ExecutorAuthorityDecorator, FindingAuthorityDecorator,
    FixtureAlerts, FixtureEffects, KernelInputs, KernelOptions, KernelStores, RecordingExecutor,
    RequirementResolverDecorator,
};

type RealAdapterDurableExecutor = DurableActiveResponseExecutor<
    SqliteSecurityStateStore,
    FixtureEffects,
    NativeSecurityReceiptSink,
    FixtureAlerts,
>;

#[derive(Clone)]
struct RealAdapterPaths {
    admission_operations: PathBuf,
    approvals: PathBuf,
    budgets: PathBuf,
    responses: PathBuf,
    receipts: PathBuf,
}

impl RealAdapterPaths {
    fn in_directory(directory: &Path) -> Self {
        Self {
            admission_operations: directory.join("real-adapter-operations.sqlite3"),
            approvals: directory.join("real-adapter-approvals.sqlite3"),
            budgets: directory.join("real-adapter-budgets.sqlite3"),
            responses: directory.join("real-adapter-responses.sqlite3"),
            receipts: directory.join("real-adapter-receipts.sqlite3"),
        }
    }
}

struct RealAdapterRuntime {
    kernel: Arc<ChioKernel>,
    coordinator: Arc<KernelAttestedFindingResponseCoordinator>,
    admission_operations: Arc<SqliteSecurityAdmissionOperationStore>,
    approvals: Arc<SqliteApprovalStore>,
    effects: Arc<FixtureEffects>,
    executor: Arc<RecordingExecutor>,
}

type OperationStoreDecorator<'a> =
    &'a dyn Fn(Arc<SqliteSecurityAdmissionOperationStore>) -> Arc<dyn AdmissionOperationStore>;
type ApprovalStoreDecorator<'a> = &'a dyn Fn(Arc<SqliteApprovalStore>) -> Arc<dyn ApprovalStore>;

struct RealAdapterFixtureOptions<'a> {
    operations: Option<OperationStoreDecorator<'a>>,
    approvals: Option<ApprovalStoreDecorator<'a>>,
    finding_authority: Option<FindingAuthorityDecorator<'a>>,
    requirement_resolver: Option<RequirementResolverDecorator<'a>>,
    executor_authority: Option<ExecutorAuthorityDecorator<'a>>,
    publish_runtime: bool,
}

impl Default for RealAdapterFixtureOptions<'_> {
    fn default() -> Self {
        Self {
            operations: None,
            approvals: None,
            finding_authority: None,
            requirement_resolver: None,
            executor_authority: None,
            publish_runtime: true,
        }
    }
}

struct RealAdapterFixture {
    _directory: tempfile::TempDir,
    paths: RealAdapterPaths,
    operator_authority: Keypair,
    executor_signer: Keypair,
    threshold_policy_authority: PublicKey,
    operator_scope: ChioScope,
    threshold_requirement: ThresholdApprovalRequirement,
    finding: AuthoritativeCorrelatedFindingEvidence,
    plan: ReservedAttestedFindingResponsePlan,
    artifacts: AttestedFindingAdmissionArtifacts,
    native_request: Option<chio_kernel::ActiveResponseAdmissionRequest>,
    governed_request: Option<GovernedApprovalRequest>,
    clock: Arc<FixedClock>,
    runtime: RealAdapterRuntime,
}

impl RealAdapterFixture {
    fn native_request(&self) -> &chio_kernel::ActiveResponseAdmissionRequest {
        self.native_request
            .as_ref()
            .unwrap_or_else(|| panic!("live request required"))
    }
    fn governed_request(&self) -> GovernedApprovalRequest {
        self.governed_request
            .clone()
            .unwrap_or_else(|| panic!("governed live request required"))
    }
}

/// The Receipt keys real-adapter receipt stores trust: the executor's and
/// the dry-run simulator's.
fn real_adapter_receipt_trust() -> chio_kernel::receipt_store::ReceiptTrustSource {
    crate::test_keys::receipt_trust(&[
        Keypair::from_seed(&kernel_fixture::EXECUTOR_SEED).public_key(),
        crate::test_keys::public_key(response_dry_run::DRY_RUN_RECEIPT_SEED),
    ])
    .test_expect("test key fixture")
}

fn real_adapter_receipt_authority(
    executor: &ActiveResponseExecutorAuthorityIdentity,
    backend: &Keypair,
) -> Result<Arc<crate::security::SecurityReceiptAuthority>, chio_core::Error> {
    use chio_core::crypto::{AuthorityRole, RoleSigner};

    let signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(backend.clone()));
    crate::security::SecurityReceiptAuthority::new(Arc::new(signer), executor.subject().clone())
        .map(Arc::new)
}

#[test]
fn native_receipts_require_the_installed_executor_key() -> Result<(), chio_core::Error> {
    let executor = kernel_fixture::executor_identity()
        .unwrap_or_else(|error| panic!("real adapter executor identity: {error}"));
    let backend = Keypair::from_seed(&kernel_fixture::EXECUTOR_SEED);
    let authority = real_adapter_receipt_authority(&executor, &backend)?;
    assert_eq!(executor.generation(), 1);
    assert_eq!(authority.pinned().id(), executor.subject().id());
    assert_eq!(authority.pinned().as_bytes(), executor.subject().as_bytes());

    let unregistered = Keypair::from_seed(&[0x87; 32]);
    assert!(matches!(
        real_adapter_receipt_authority(&executor, &unregistered),
        Err(chio_core::Error::SignerKeyMismatch)
    ));
    Ok(())
}

fn build_real_adapter_runtime(
    paths: &RealAdapterPaths,
    operator_authority: &Keypair,
    executor_signer: &Keypair,
    threshold_policy_authority: &PublicKey,
    operator_scope: &ChioScope,
    threshold_requirement: &ThresholdApprovalRequirement,
    finding: &AuthoritativeCorrelatedFindingEvidence,
    response_plan: &chio_security_types::ResponsePlan,
    clock: Arc<FixedClock>,
    fail_before_effect_once: bool,
) -> RealAdapterRuntime {
    build_real_adapter_runtime_with_options(
        paths,
        operator_authority,
        executor_signer,
        threshold_policy_authority,
        operator_scope,
        threshold_requirement,
        finding,
        response_plan,
        clock,
        fail_before_effect_once,
        &RealAdapterFixtureOptions::default(),
    )
}

fn build_real_adapter_runtime_with_options(
    paths: &RealAdapterPaths,
    operator_authority: &Keypair,
    executor_signer: &Keypair,
    threshold_policy_authority: &PublicKey,
    operator_scope: &ChioScope,
    threshold_requirement: &ThresholdApprovalRequirement,
    finding: &AuthoritativeCorrelatedFindingEvidence,
    response_plan: &chio_security_types::ResponsePlan,
    clock: Arc<FixedClock>,
    fail_before_effect_once: bool,
    options: &RealAdapterFixtureOptions<'_>,
) -> RealAdapterRuntime {
    let admission_operations = Arc::new(
        SqliteSecurityAdmissionOperationStore::open(&paths.admission_operations)
            .unwrap_or_else(|error| panic!("open real adapter operation store: {error}")),
    );
    let approvals = Arc::new(
        SqliteApprovalStore::open(&paths.approvals)
            .unwrap_or_else(|error| panic!("open real adapter approval store: {error}")),
    );
    let budgets = Arc::new(
        SqliteBudgetStore::open(&paths.budgets)
            .unwrap_or_else(|error| panic!("open real adapter budget store: {error}")),
    );
    let responses = Arc::new(
        SqliteSecurityStateStore::open_with_trusted_clock(
            &paths.responses,
            chio_test_support::clock::clock(),
        )
        .unwrap_or_else(|error| panic!("open real adapter response store: {error}")),
    );
    let receipt_store = Arc::new(
        SqliteReceiptStore::open(&paths.receipts, real_adapter_receipt_trust())
            .unwrap_or_else(|error| panic!("open real adapter receipt store: {error}")),
    );
    let receipt_index: Arc<dyn chio_kernel::IndexedSecurityEvidenceStore> = receipt_store;
    let executor_identity = kernel_fixture::executor_identity()
        .unwrap_or_else(|error| panic!("real adapter executor identity: {error}"));
    let receipt_authority = real_adapter_receipt_authority(&executor_identity, executor_signer)
        .unwrap_or_else(|error| panic!("real adapter receipt enrollment: {error}"));
    let receipts = Arc::new(NativeSecurityReceiptSink::new(
        receipt_index,
        receipt_authority,
    ));
    let effects = Arc::new(FixtureEffects::default());
    let durable_executor: RealAdapterDurableExecutor = DurableActiveResponseExecutor::new(
        executor_identity.clone(),
        LeaseOwnerId::new("real-adapter-executor")
            .unwrap_or_else(|error| panic!("real adapter lease owner: {error}")),
        responses,
        Arc::clone(&effects),
        receipts,
        Arc::new(FixtureAlerts),
        Arc::clone(&clock) as Arc<dyn Clock>,
        30_000,
    )
    .unwrap_or_else(|error| panic!("construct real adapter executor: {error}"));
    let executor = Arc::new(RecordingExecutor::new(
        Arc::new(durable_executor),
        admission_operations.clone(),
        approvals.clone(),
        fail_before_effect_once,
    ));

    let approval_store: Arc<dyn ApprovalStore> = options.approvals.map_or_else(
        || approvals.clone() as Arc<dyn ApprovalStore>,
        |decorate| decorate(approvals.clone()),
    );
    let operation_store: Arc<dyn AdmissionOperationStore> = options.operations.map_or_else(
        || admission_operations.clone() as Arc<dyn AdmissionOperationStore>,
        |decorate| decorate(admission_operations.clone()),
    );
    let kernel = build_kernel(
        &KernelInputs {
            response_plan,
            threshold_requirement,
            finding,
            operator_authority: operator_authority.public_key(),
            operator_scope,
            threshold_policy_authority: threshold_policy_authority.clone(),
        },
        KernelStores {
            admission_operations: operation_store,
            approvals: approval_store,
            budgets,
            executor: executor.clone(),
        },
        &KernelOptions {
            finding_authority: options.finding_authority,
            requirement_resolver: options.requirement_resolver,
            executor_authority: options.executor_authority,
            publish_runtime: options.publish_runtime,
        },
    )
    .unwrap_or_else(|error| panic!("build real adapter kernel: {error}"));
    let coordinator = Arc::new(KernelAttestedFindingResponseCoordinator::new_unbound(
        executor_identity,
        Arc::clone(&clock) as Arc<dyn Clock>,
        crate::security::ActiveResponseExecutionProfile::Live,
    ));
    if options.publish_runtime {
        coordinator
            .bind_kernel(Arc::clone(&kernel))
            .unwrap_or_else(|error| panic!("bind real adapter kernel: {error}"));
    }
    RealAdapterRuntime {
        kernel,
        coordinator,
        admission_operations,
        approvals,
        effects,
        executor,
    }
}

fn real_adapter_fixture() -> RealAdapterFixture {
    real_adapter_fixture_for_mode(chio_security_types::ResponseExecutionMode::Live, true)
}

fn real_adapter_fixture_for_mode(
    mode: chio_security_types::ResponseExecutionMode,
    governed: bool,
) -> RealAdapterFixture {
    real_adapter_fixture_with_options(mode, governed, RealAdapterFixtureOptions::default())
}

fn real_adapter_fixture_with_options(
    mode: chio_security_types::ResponseExecutionMode,
    governed: bool,
    options: RealAdapterFixtureOptions<'_>,
) -> RealAdapterFixture {
    let directory = chio_test_support::private_tempdir()
        .unwrap_or_else(|error| panic!("create real adapter directory: {error}"));
    let paths = RealAdapterPaths::in_directory(directory.path());
    let ActiveResponseArtifacts {
        operator_authority,
        executor_signer,
        threshold_policy_authority,
        finding,
        batch_id,
        binding,
        capability,
        response_plan,
        governed_intent,
        submission_proof,
        threshold_requirement,
        threshold_proposal,
        approval_tokens,
        artifact_ref,
        native_request,
        execution_now_unix_ms,
        ..
    } = ActiveResponseArtifacts::build(mode, governed)
        .unwrap_or_else(|error| panic!("real adapter artifacts: {error}"));
    let operator_scope = capability.scope.clone();
    let artifacts = AttestedFindingAdmissionArtifacts::new(
        artifact_ref.clone(),
        capability,
        governed_intent,
        submission_proof,
        threshold_proposal,
        approval_tokens,
    );
    let artifact_digest = artifacts
        .canonical_digest(&response_plan)
        .unwrap_or_else(|error| panic!("real adapter artifact digest: {error}"));
    let plan = ReservedAttestedFindingResponsePlan::test_from_publication(
        finding.clone(),
        &chio_security_types::ports::AttestedFindingResponsePlanBody {
            schema_version:
                chio_security_types::ports::ATTESTED_FINDING_RESPONSE_PLAN_SCHEMA_VERSION,
            batch_id,
            ordinal: 0,
            binding,
            response_plan,
            admission_artifact_ref: artifact_ref,
        },
        Some(artifact_digest),
    )
    .unwrap_or_else(|error| panic!("reserved test plan: {error}"));
    let governed_request = if governed {
        native_request.as_ref().map(|request| {
            governed_approval_request_from_native(request)
                .unwrap_or_else(|error| panic!("real adapter portable projection: {error}"))
        })
    } else {
        None
    };
    let clock = Arc::new(FixedClock(execution_now_unix_ms));
    let runtime = build_real_adapter_runtime_with_options(
        &paths,
        &operator_authority,
        &executor_signer,
        &threshold_policy_authority,
        &operator_scope,
        &threshold_requirement,
        &finding,
        plan.response_plan(),
        Arc::clone(&clock),
        true,
        &options,
    );
    RealAdapterFixture {
        _directory: directory,
        paths,
        operator_authority,
        executor_signer,
        threshold_policy_authority,
        operator_scope,
        threshold_requirement,
        finding,
        plan,
        artifacts,
        native_request,
        governed_request,
        clock,
        runtime,
    }
}

fn real_adapter_prepared_operation_id(prepared: &PreparedAttestedFindingResponse) -> String {
    let PreparedAttestedFindingResponse::Kernel(prepared) = prepared else {
        panic!("real adapter preparation must retain a kernel admission");
    };
    let PreparedActiveResponseAdmission::Governed(reservation) = &prepared.test_prepared() else {
        panic!("real adapter preparation must be governed");
    };
    reservation.operation_id().to_string()
}

fn real_adapter_table_count(path: &Path, table: &str) -> u64 {
    let connection = Connection::open(path)
        .unwrap_or_else(|error| panic!("open real adapter database: {error}"));
    let count: i64 = connection
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap_or_else(|error| panic!("count real adapter {table}: {error}"));
    checked_sqlite_count(count, table)
}

fn real_adapter_mutation_snapshot(paths: &RealAdapterPaths) -> [u64; 5] {
    [
        real_adapter_table_count(&paths.admission_operations, "admission_operations"),
        real_adapter_table_count(&paths.approvals, "chio_hitl_operation_reservations"),
        real_adapter_table_count(&paths.approvals, "chio_hitl_operation_reservation_tokens"),
        real_adapter_table_count(&paths.budgets, "budget_authorization_holds"),
        real_adapter_table_count(&paths.budgets, "budget_hold_quota_members"),
    ]
}

fn real_adapter_budget_and_replay_snapshot(paths: &RealAdapterPaths) -> [u64; 9] {
    [
        real_adapter_table_count(&paths.approvals, "chio_hitl_operation_reservations"),
        real_adapter_table_count(&paths.approvals, "chio_hitl_operation_reservation_tokens"),
        real_adapter_table_count(&paths.approvals, "chio_hitl_consumed_tokens"),
        real_adapter_table_count(&paths.budgets, "budget_authorization_holds"),
        real_adapter_table_count(&paths.budgets, "budget_hold_authorization_artifacts"),
        real_adapter_table_count(&paths.budgets, "budget_mutation_events"),
        real_adapter_table_count(&paths.budgets, "budget_invocation_quotas"),
        real_adapter_table_count(&paths.budgets, "budget_event_authorization_artifacts"),
        real_adapter_table_count(&paths.budgets, "budget_hold_quota_members"),
    ]
}

#[path = "real_adapter/execution_mode.rs"]
mod execution_mode;

#[path = "real_adapter/dispatch_rejections.rs"]
mod dispatch_rejections;
#[path = "real_adapter/response_dry_run.rs"]
mod response_dry_run;
#[cfg(unix)]
#[path = "real_adapter/response_process_recovery.rs"]
mod response_process_recovery;

#[path = "real_adapter/committed_admission_without_dispatch_survives_cold_recovery.rs"]
mod committed_admission_without_dispatch_survives_cold_recovery;
