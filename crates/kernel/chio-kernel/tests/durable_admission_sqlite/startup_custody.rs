//! Startup recovery of participant custody that a lost owner reserved before
//! dispatch.
//!
//! Each test admits through the kernel against a real SQLite authority until
//! a participant claim is reserved. The owner is then lost before dispatch,
//! its recovery lease expires, and a kernel restarted on the same database
//! with the same authorities and retained originals must compensate the
//! operation before dispatch and release the claim exactly once.
//!
//! A panic cannot model this loss. Unwinding through delivery preparation
//! drops the armed `PostAdmissionDropGuard`, which releases every claim and
//! commits `CompensatedBeforeDispatch` in process. The lost owner is instead
//! parked in delivery preparation, the last pre-dispatch callback, and its
//! evaluation is leaked on a worker thread, so none of its cleanup runs.
use super::*;
use std::future::Future;
use std::path::PathBuf;
use std::task::Poll;

use chio_core::capability::attenuation::scope_hash;
use chio_core::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
    GovernedTransactionIntent,
};
use chio_core_types::crypto::{
    AuthorityRole, PublicKey, RoleSigner, Signer, SigningMessage, SigningOutcome,
};
use chio_kernel::admission_operation::dpop_claim::{
    DpopReplayClaimDisposition, DpopReplayClaimHistoryV1,
};
use chio_kernel::admission_operation::governed_approval_claim::{
    GovernedApprovalAuthorityBindingV1, GovernedApprovalClaimDisposition,
};
use chio_kernel::admission_operation::runtime_participant::{
    RuntimeParticipantAuthorityBindingV1, RuntimeParticipantDisposition,
};
use chio_kernel::admission_operation::{
    AdmissionDigest, AdmissionIdentifier, AdmissionOperationId, AdmissionOperationStoreError,
    AdmissionOperationV1, RuntimeSourcePort, RuntimeSourceQualificationV1,
};
use chio_kernel::dpop::authority::DpopReplayAuthority;
use chio_kernel::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, RuntimeAdmissionContext,
    RuntimeAdmissionDecision, RuntimeAdmissionHook, RuntimeParticipantClaimAuthority,
    ToolDispatchContext,
};
use chio_store_sqlite::SqliteAdmissionOperationStore;

const APPROVAL_TENANT: &str = "startup-custody-tenant";
/// Past the 60 s recovery lease of the lost owner, inside the 300 s capability.
const RESTART_AFTER_SECS: u64 = 120;

/// What the only tool server observed.
#[derive(Default)]
struct Probe {
    prepared: AtomicBool,
    invocations: AtomicU64,
    /// Refuse preparation and take the Receipt signer offline, instead of
    /// parking the evaluation.
    refusal_outage: Option<Arc<AtomicBool>>,
}

struct ProbeServer(Arc<Probe>);

#[async_trait::async_trait]
impl ToolServerConnection for ProbeServer {
    fn server_id(&self) -> &str {
        dpop_replay::SERVER
    }

    fn tool_names(&self) -> Vec<String> {
        vec![dpop_replay::TOOL.to_owned()]
    }

    async fn prepare_delivery(&self, _context: &ToolDispatchContext) -> Result<(), KernelError> {
        self.0.prepared.store(true, Ordering::SeqCst);
        match &self.0.refusal_outage {
            Some(outage) => {
                outage.store(true, Ordering::SeqCst);
                Err(KernelError::ToolServerError(
                    "delivery preparation refused".to_owned(),
                ))
            }
            None => std::future::pending().await,
        }
    }

    async fn invoke(
        &self,
        _tool_name: &str,
        arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        self.0.invocations.fetch_add(1, Ordering::SeqCst);
        Ok(serde_json::json!({"echo": arguments}))
    }
}

/// The original ML-DSA Receipt key behind a switch that refuses to sign.
struct OutageSigner {
    key: Keypair,
    outage: Arc<AtomicBool>,
}

impl Signer for OutageSigner {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        Ok(self.key.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        if self.outage.load(Ordering::SeqCst) {
            return Err(chio_core_types::Error::InvalidSignature(
                "injected Receipt signer outage".to_owned(),
            ));
        }
        <Keypair as Signer>::sign(&self.key, message)
    }
}

/// Kernel roles whose Receipt slot can go offline. Every kernel of the test
/// shares this exact set.
fn authorities_with_receipt_outage(
    outage: Arc<AtomicBool>,
) -> Result<Arc<KernelAuthorities>, Box<dyn Error>> {
    let slot = |role, key: Keypair| RoleSigner::new(role, Arc::new(key));
    Ok(Arc::new(KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(
                AuthorityRole::Receipt,
                Arc::new(OutageSigner {
                    key: Keypair::generate(),
                    outage,
                }),
            ),
            dispatch: slot(AuthorityRole::Dispatch, Keypair::generate()),
            capability: slot(AuthorityRole::Capability, Keypair::generate()),
            checkpoint: Some(slot(AuthorityRole::Checkpoint, Keypair::generate())),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )?))
}

/// The runtime source the operator qualifies once for this store.
#[derive(Default)]
struct FixedSource(std::sync::Mutex<Option<RuntimeSourceQualificationV1>>);

impl RuntimeSourcePort for FixedSource {
    fn qualify(
        &self,
        source_id: &AdmissionIdentifier,
        runtime_authority_id: &AdmissionIdentifier,
        destination_authority_id: &AdmissionIdentifier,
    ) -> Result<RuntimeSourceQualificationV1, AdmissionOperationStoreError> {
        let qualification = RuntimeSourceQualificationV1::new(
            source_id.clone(),
            runtime_authority_id.clone(),
            destination_authority_id.clone(),
            1,
            2,
            1,
        )?;
        *self.0.lock().map_err(|_| {
            AdmissionOperationStoreError::Unavailable("runtime source lock".into())
        })? = Some(qualification.clone());
        Ok(qualification)
    }

    fn verify_exact(
        &self,
        expected: &RuntimeSourceQualificationV1,
    ) -> Result<(), AdmissionOperationStoreError> {
        let qualified = self
            .0
            .lock()
            .map_err(|_| AdmissionOperationStoreError::Unavailable("runtime source lock".into()))?;
        if qualified.as_ref() != Some(expected) {
            return Err(AdmissionOperationStoreError::Invariant(
                "runtime source qualification differs".into(),
            ));
        }
        Ok(())
    }
}

/// Claims an empty, fixed plan through the kernel's call-scoped authority.
struct ClaimingRuntime {
    binding: RuntimeParticipantAuthorityBindingV1,
    plan: AdmissionDigest,
}

impl RuntimeAdmissionHook for ClaimingRuntime {
    fn name(&self) -> &str {
        "startup-custody-runtime"
    }

    fn runtime_participant_binding(&self) -> Option<&RuntimeParticipantAuthorityBindingV1> {
        Some(&self.binding)
    }

    fn requires_dispatch_revalidation(&self) -> bool {
        true
    }

    fn evaluate_operation_owned(
        &self,
        _context: &RuntimeAdmissionContext<'_>,
        authority: &RuntimeParticipantClaimAuthority<'_>,
    ) -> Result<RuntimeAdmissionDecision, KernelError> {
        authority.claim(self.plan.clone(), Vec::new())?;
        Ok(RuntimeAdmissionDecision::allow(None))
    }

    fn evaluate(
        &self,
        _context: &RuntimeAdmissionContext<'_>,
    ) -> Result<RuntimeAdmissionDecision, KernelError> {
        Err(KernelError::DurableAdmission(
            "startup custody admits only operation-owned runtime claims".to_owned(),
        ))
    }
}

struct Approver {
    pinned: PublicKey,
    signer: RoleSigner,
}

/// The one participant whose custody a test follows across the restart.
enum Participant {
    Dpop(DpopReplayAuthority),
    Approval {
        binding: GovernedApprovalAuthorityBindingV1,
        approver: Approver,
    },
    Runtime(Arc<ClaimingRuntime>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Custody {
    Reserved,
    Released,
    Retained,
}

impl Participant {
    fn dpop(authority: &SqliteAuthorityStore) -> Result<Self, Box<dyn Error>> {
        Ok(Self::Dpop(dpop_replay::activate_domain(
            &authority.admission_operation_store(),
            &authority.mutation_fence(),
        )?))
    }

    fn approval(authority: &SqliteAuthorityStore) -> Result<Self, Box<dyn Error>> {
        let binding = GovernedApprovalAuthorityBindingV1::new(
            AdmissionIdentifier::try_new("approval_authority_id", "startup-approval-authority")?,
            AdmissionIdentifier::try_new("expectation_id", "startup-approval-generation")?,
        );
        let installed = authority
            .admission_operation_store()
            .install_governed_approval_authority(
                &binding,
                8,
                &authority.mutation_fence(),
                chio_test_support::clock::unix_millis(),
            )?;
        assert_eq!(installed.binding(), &binding);
        let key = Arc::new(Keypair::generate());
        Ok(Self::Approval {
            binding,
            approver: Approver {
                pinned: key.public_key(),
                signer: RoleSigner::new(AuthorityRole::Subject, key),
            },
        })
    }

    fn runtime(authority: &SqliteAuthorityStore) -> Result<Self, Box<dyn Error>> {
        let runtime_id =
            AdmissionIdentifier::try_new("runtime_authority_id", "startup-runtime-authority")?;
        let installed = authority
            .admission_operation_store()
            .install_runtime_source(
                &AdmissionIdentifier::try_new("source_id", "startup-runtime-source")?,
                &runtime_id,
                &FixedSource::default(),
                &authority.mutation_fence(),
                chio_test_support::clock::unix_millis(),
            )?;
        Ok(Self::Runtime(Arc::new(ClaimingRuntime {
            binding: RuntimeParticipantAuthorityBindingV1::new(
                runtime_id,
                installed.qualification_id().clone(),
            ),
            plan: AdmissionDigest::try_new(
                "plan_digest",
                sha256_hex(b"startup-custody-runtime-plan"),
            )?,
        })))
    }

    /// Every owner of the store selects the same participant authority.
    fn configure(&self, kernel: &mut ChioKernel) -> Result<(), Box<dyn Error>> {
        match self {
            Self::Dpop(domain) => kernel.set_operation_owned_dpop_authority(domain.clone())?,
            Self::Approval { binding, approver } => {
                kernel.set_governed_approval_policy(
                    APPROVAL_TENANT.to_owned(),
                    vec![approver.pinned.clone()],
                )?;
                kernel.set_operation_owned_governed_approval_authority(binding.clone())?;
            }
            Self::Runtime(hook) => kernel.set_runtime_admission_hook(hook.clone()),
        }
        Ok(())
    }

    /// A fresh capability and the request that makes this participant claim.
    /// The policy scope every owner pins as its Capability trust root.
    fn scope(&self) -> ChioScope {
        let grant = match self {
            Self::Dpop(_) => dpop_replay::grant(),
            Self::Approval { .. } => ToolGrant {
                constraints: vec![Constraint::GovernedIntentRequired],
                dpop_required: None,
                ..dpop_replay::grant()
            },
            Self::Runtime(_) => ToolGrant {
                dpop_required: None,
                ..dpop_replay::grant()
            },
        };
        ChioScope {
            grants: vec![grant],
            ..ChioScope::default()
        }
    }

    fn request(
        &self,
        kernel: &ChioKernel,
        request_id: &str,
    ) -> Result<ToolCallRequest, Box<dyn Error>> {
        let agent = Keypair::generate();
        let capability = kernel.issue_capability(&agent.public_key(), self.scope(), 300)?;
        match self {
            Self::Dpop(domain) => {
                let proof = dpop_replay::sign_proof(domain, &capability, &agent, request_id)?;
                Ok(dpop_replay::tool_request(
                    &capability,
                    request_id,
                    Some(proof),
                ))
            }
            Self::Approval { approver, .. } => {
                let mut request = dpop_replay::tool_request(&capability, request_id, None);
                let mut intent = GovernedTransactionIntent {
                    id: request_id.to_owned(),
                    server_id: dpop_replay::SERVER.to_owned(),
                    tool_name: dpop_replay::TOOL.to_owned(),
                    purpose: "startup custody recovery".to_owned(),
                    max_amount: None,
                    commerce: None,
                    metered_billing: None,
                    runtime_attestation: None,
                    call_chain: None,
                    autonomy: None,
                    context: None,
                    body: Default::default(),
                };
                chio_kernel::approval::ToolApprovalContext::bind(
                    &mut intent,
                    &capability,
                    &request.arguments,
                    request_id,
                    kernel.policy_hash(),
                    APPROVAL_TENANT,
                )?;
                let now = chio_test_support::clock::unix_seconds();
                request.approval_token = Some(GovernedApprovalToken::sign(
                    GovernedApprovalTokenBody {
                        id: format!("approval-{request_id}"),
                        approver: approver.pinned.id(),
                        subject: agent.public_key().id(),
                        governed_intent_hash: intent.binding_hash()?,
                        request_id: request_id.to_owned(),
                        threshold_proposal_hash: None,
                        issued_at: now - 1,
                        expires_at: now + 120,
                        decision: GovernedApprovalDecision::Approved,
                    },
                    &approver.signer,
                )?);
                request.governed_intent = Some(intent);
                Ok(request)
            }
            Self::Runtime(_) => Ok(dpop_replay::tool_request(&capability, request_id, None)),
        }
    }

    /// This participant's claim history of `operation`, oldest first.
    fn custody(
        &self,
        owner: &Owner,
        operation: &AdmissionOperationId,
    ) -> Result<Vec<Custody>, Box<dyn Error>> {
        let now = chio_test_support::clock::unix_millis();
        let missing = "participant history of the original operation";
        Ok(match self {
            Self::Dpop(_) => dpop_history(owner, operation)?
                .iter()
                .map(|claim| match claim.disposition {
                    DpopReplayClaimDisposition::ReservedBeforeDispatch => Custody::Reserved,
                    DpopReplayClaimDisposition::ReleasedBeforeDispatch => Custody::Released,
                    _ => Custody::Retained,
                })
                .collect(),
            Self::Approval { .. } => owner
                .operations
                .load_governed_approval_claim_history(operation, &owner.fence, now)?
                .ok_or(missing)?
                .1
                .iter()
                .map(|claim| match claim.disposition {
                    GovernedApprovalClaimDisposition::ReservedBeforeDispatch => Custody::Reserved,
                    GovernedApprovalClaimDisposition::ReleasedBeforeDispatch => Custody::Released,
                    _ => Custody::Retained,
                })
                .collect(),
            Self::Runtime(_) => owner
                .operations
                .load_runtime_participant_history(operation, &owner.fence, now)?
                .ok_or(missing)?
                .1
                .iter()
                .map(|claim| match claim.disposition {
                    RuntimeParticipantDisposition::ReservedBeforeDispatch => Custody::Reserved,
                    RuntimeParticipantDisposition::ReleasedBeforeDispatch => Custody::Released,
                    _ => Custody::Retained,
                })
                .collect(),
        })
    }
}

fn dpop_history(
    owner: &Owner,
    operation: &AdmissionOperationId,
) -> Result<Vec<DpopReplayClaimHistoryV1>, Box<dyn Error>> {
    Ok(owner
        .operations
        .load_dpop_replay_claim_history(
            operation,
            &owner.fence,
            chio_test_support::clock::unix_millis(),
        )?
        .ok_or("DPoP history of the original operation")?
        .1)
}

/// One SQLite authority that outlives its serving owners.
struct Restartable {
    _temp: tempfile::TempDir,
    database: PathBuf,
    locks: PathBuf,
    authorities: Arc<KernelAuthorities>,
    origins: Arc<RetainedTestOrigins>,
    probe: Arc<Probe>,
}

/// One serving owner and its kernel. The kernel drops before the authority.
struct Owner {
    kernel: ChioKernel,
    operations: Arc<SqliteAdmissionOperationStore>,
    fence: StoreMutationFence,
    _authority: SqliteAuthorityStore,
}

impl Restartable {
    fn new(authorities: Arc<KernelAuthorities>, probe: Probe) -> Result<Self, Box<dyn Error>> {
        let temp = tempfile::tempdir()?;
        secure_directory(temp.path())?;
        let database = temp.path().join("authority.db");
        let locks = temp.path().join("locks");
        create_private_directory(&locks)?;
        SqliteAuthorityStore::provision(&database, &locks)?;
        Ok(Self {
            _temp: temp,
            database,
            locks,
            authorities,
            origins: RetainedTestOrigins::new(),
            probe: Arc::new(probe),
        })
    }

    /// Open the next serving owner, which fences every earlier one.
    fn serve(&self) -> Result<SqliteAuthorityStore, Box<dyn Error>> {
        Ok(SqliteAuthorityStore::open_serving_with_clock(
            &self.database,
            &self.locks,
            chio_test_support::clock::clock(),
        )?)
    }

    /// A kernel with the same authorities, retained originals and participant
    /// selection as every other owner of this store.
    fn owner(
        &self,
        authority: SqliteAuthorityStore,
        participant: &Participant,
    ) -> Result<Owner, Box<dyn Error>> {
        let fence = authority.mutation_fence();
        let operations = Arc::new(authority.admission_operation_store());
        let mut config = caller_kernel_config(self.authorities.clone());
        let issuer = self
            .authorities
            .key_id(AuthorityRole::Capability)
            .ok_or("configured Capability slot")?;
        config
            .capability_trust_roots
            .insert(issuer, scope_hash(&participant.scope())?);
        let mut kernel = ChioKernel::new_with_clock(config, chio_test_support::clock::clock())?;
        kernel.set_durable_admission_store(
            operations.clone(),
            Arc::new(authority.tool_outcome_store()),
            fence.clone(),
            self.origins.clone(),
            self.origins.clone(),
        )?;
        kernel.set_budget_store_handle(Arc::new(authority.budget_store()));
        participant.configure(&mut kernel)?;
        kernel.register_tool_server(Box::new(ProbeServer(self.probe.clone())));
        Ok(Owner {
            kernel,
            operations,
            fence,
            _authority: authority,
        })
    }

    /// Restart past the lost owner's recovery lease on the same database.
    fn restart(
        &self,
        lost: &StoreMutationFence,
        participant: &Participant,
    ) -> Result<Owner, Box<dyn Error>> {
        let owner = self.owner(self.serve()?, participant)?;
        assert_eq!(owner.fence.store_uuid, lost.store_uuid);
        assert!(owner.fence.owner_epoch > lost.owner_epoch);
        Ok(owner)
    }
}

impl Owner {
    fn operation(&self, request_id: &str) -> Result<AdmissionOperationV1, Box<dyn Error>> {
        let (operation, retained) = self
            .operations
            .load_unambiguous_retained_tool_request(
                &AdmissionIdentifier::try_new("request_id", request_id)?,
                &self.fence,
                chio_test_support::clock::unix_millis(),
            )?
            .ok_or("retained original operation")?;
        assert_eq!(retained.request_for_revalidation().request_id, request_id);
        Ok(operation)
    }
}

/// Lose the owner while its evaluation waits in delivery preparation. The
/// evaluation is leaked on its own thread, so no drop guard, credential
/// rollback or thread-local scope of the lost owner ever runs.
fn lose_owner_before_dispatch(
    kernel: &ChioKernel,
    request: &ToolCallRequest,
    probe: &Probe,
) -> Result<(), Box<dyn Error>> {
    let parked = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let mut evaluation = Box::pin(kernel.evaluate_tool_call(request));
                let parked =
                    futures::executor::block_on(std::future::poll_fn(|cx| {
                        match evaluation.as_mut().poll(cx) {
                            Poll::Ready(result) => Poll::Ready(Err(format!(
                                "evaluation finished before delivery preparation: {result:?}"
                            ))),
                            Poll::Pending if probe.prepared.load(Ordering::SeqCst) => {
                                Poll::Ready(Ok(()))
                            }
                            Poll::Pending => Poll::Pending,
                        }
                    }));
                std::mem::forget(evaluation);
                parked
            })
            .join()
    });
    match parked {
        Ok(parked) => Ok(parked?),
        Err(_) => Err("lost owner thread panicked".into()),
    }
}

/// Admit until `participant` holds a reserved claim, lose that owner before
/// dispatch, let its lease expire and recover through a restarted kernel.
fn recover_lost_owner(
    request_id: &str,
    participant: impl FnOnce(&SqliteAuthorityStore) -> Result<Participant, Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let fixture = Restartable::new(role_authorities(Keypair::generate())?, Probe::default())?;
    let authority = fixture.serve()?;
    let participant = participant(&authority)?;
    let owner = fixture.owner(authority, &participant)?;
    let request = participant.request(&owner.kernel, request_id)?;
    lose_owner_before_dispatch(&owner.kernel, &request, &fixture.probe)?;

    let lost = owner.operation(request_id)?;
    let operation_id = lost.binding().operation_id().clone();
    assert!(!lost.state().is_terminal(), "{:?}", lost.state());
    assert_eq!(
        participant.custody(&owner, &operation_id)?,
        [Custody::Reserved]
    );
    let lost_fence = owner.fence.clone();
    drop(owner);

    let _expired = chio_test_support::clock::scope_unix_secs(
        chio_test_support::clock::unix_seconds() + RESTART_AFTER_SECS,
    );
    let owner = fixture.restart(&lost_fence, &participant)?;
    assert_eq!(owner.kernel.reconcile_durable_admission_startup()?, 1);
    assert_eq!(owner.kernel.reconcile_recoverable_admissions()?, 0);

    let recovered = owner.operation(request_id)?;
    assert_eq!(recovered.binding().operation_id(), &operation_id);
    assert_eq!(
        recovered.state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!(
        participant.custody(&owner, &operation_id)?,
        [Custody::Released]
    );
    assert_eq!(fixture.probe.invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn sqlite_startup_releases_dpop_custody_of_a_lost_owner() -> Result<(), Box<dyn Error>> {
    recover_lost_owner("startup-custody-dpop", Participant::dpop)
}

#[test]
fn sqlite_startup_releases_governed_approval_custody_of_a_lost_owner() -> Result<(), Box<dyn Error>>
{
    recover_lost_owner("startup-custody-approval", Participant::approval)
}

#[test]
fn sqlite_startup_releases_runtime_participant_custody_of_a_lost_owner(
) -> Result<(), Box<dyn Error>> {
    recover_lost_owner("startup-custody-runtime", Participant::runtime)
}

/// The owner commits its DPoP release, then cannot sign the refusal that
/// commits `CompensatedBeforeDispatch`. The next owner must read the release
/// back and compensate without a second release.
#[test]
fn sqlite_startup_reads_back_a_committed_dpop_release_without_releasing_again(
) -> Result<(), Box<dyn Error>> {
    let outage = Arc::new(AtomicBool::new(false));
    let fixture = Restartable::new(
        authorities_with_receipt_outage(outage.clone())?,
        Probe {
            refusal_outage: Some(outage.clone()),
            ..Probe::default()
        },
    )?;
    let authority = fixture.serve()?;
    let participant = Participant::dpop(&authority)?;
    let owner = fixture.owner(authority, &participant)?;
    let request = participant.request(&owner.kernel, "startup-custody-dpop-cutpoint")?;

    let refused = owner.kernel.evaluate_tool_call_blocking(&request);
    assert!(
        !refused
            .as_ref()
            .is_ok_and(|response| response.verdict == Verdict::Allow),
        "{refused:?}"
    );
    assert!(fixture.probe.prepared.load(Ordering::SeqCst));
    let lost = owner.operation(&request.request_id)?;
    let operation_id = lost.binding().operation_id().clone();
    assert!(!lost.state().is_terminal(), "{:?}", lost.state());
    let released = dpop_history(&owner, &operation_id)?;
    assert_eq!(released.len(), 1);
    assert_eq!(
        released[0].disposition,
        DpopReplayClaimDisposition::ReleasedBeforeDispatch
    );
    let lost_fence = owner.fence.clone();
    drop(owner);
    outage.store(false, Ordering::SeqCst);

    let _expired = chio_test_support::clock::scope_unix_secs(
        chio_test_support::clock::unix_seconds() + RESTART_AFTER_SECS,
    );
    let owner = fixture.restart(&lost_fence, &participant)?;
    assert_eq!(owner.kernel.reconcile_durable_admission_startup()?, 1);
    assert_eq!(owner.kernel.reconcile_recoverable_admissions()?, 0);

    let recovered = owner.operation(&request.request_id)?;
    assert_eq!(
        recovered.state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    // The same single episode, reference and intent: no claim was taken or
    // released after the read-back.
    assert_eq!(dpop_history(&owner, &operation_id)?, released);
    assert_eq!(fixture.probe.invocations.load(Ordering::SeqCst), 0);
    Ok(())
}
