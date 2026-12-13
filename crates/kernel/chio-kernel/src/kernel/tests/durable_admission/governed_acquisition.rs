//! Adversarial coordinator callbacks, not SQLite authority or commit qualification.
use super::*;
use crate::admission_operation::governed_approval_claim::*;
use crate::admission_operation::{AdmissionDigest, AdmissionRecoveryLease, LOCAL_SYSTEM_TENANT_ID};
use crate::kernel::admission_coordinator::TestAdmissionEnrollment;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::evaluation::EvaluationAuthority;
use crate::kernel::receipt_identity::ReceiptTenant;
use chio_core_types::crypto::AuthorityRole;
use chio_kernel_core::VerifiedCapability;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Default, Debug)]
enum Mode {
    #[default]
    Normal,
    NoOp,
    LostAck,
    Panic,
    WrongReference,
    WrongSuccessor,
    HistoryPanic,
}

#[derive(Default)]
pub(super) struct TestApproval(Mutex<State>);
#[derive(Default)]
struct State {
    install: Option<GovernedApprovalAuthorityInstallV1>,
    history: Vec<GovernedApprovalClaimHistoryV1>,
    mode: Mode,
    history_panics: usize,
    release_noop: bool,
}

impl TestApproval {
    pub(super) fn authority(
        &self,
        binding: &GovernedApprovalAuthorityBindingV1,
    ) -> Result<GovernedApprovalAuthorityInstallV1, AdmissionOperationStoreError> {
        let state = self.0.lock().expect("approval state");
        let install = state.install.as_ref().ok_or_else(|| {
            AdmissionOperationStoreError::Unavailable("test approval authority unsupported".into())
        })?;
        if binding.approval_authority_id() != install.binding().approval_authority_id() {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        Ok(install.clone())
    }

    pub(super) fn claim(
        &self,
        store: &TestAdmissionOperationStore,
        original: &AdmissionOperationV1,
        lease: &AdmissionRecoveryLease,
        intent: &GovernedApprovalClaimIntentV1,
        now: u64,
    ) -> Result<
        (AdmissionOperationV1, GovernedApprovalClaimReferenceV1),
        AdmissionOperationStoreError,
    > {
        let mode = self.0.lock().expect("state").mode;
        let reference = GovernedApprovalClaimReferenceV1::new(
            original.binding().operation_id().clone(),
            intent.episode_id().clone(),
            digest('c'),
        );
        if matches!(mode, Mode::NoOp) {
            return Ok((original.clone(), reference));
        }
        let command = AdmissionOperationCommand::new(
            original.binding().operation_id().clone(),
            original.version(),
            lease.clone(),
            vec![AdmissionAttachment::GovernedApprovalLedgerDigest(digest(
                'a',
            ))],
            Some(original.state()),
            None,
            None,
        )?;
        let updated = original.apply_command(&command, now)?.into_operation();
        store.state.lock().expect("operation").operation = Some(updated.clone());
        {
            let mut state = self.0.lock().expect("state");
            state.history.push(GovernedApprovalClaimHistoryV1 {
                reference: reference.clone(),
                intent: intent.clone(),
                disposition: GovernedApprovalClaimDisposition::ReservedBeforeDispatch,
            });
            if matches!(mode, Mode::HistoryPanic) {
                state.history_panics = 1;
            }
        }
        match mode {
            Mode::LostAck => Err(AdmissionOperationStoreError::OutcomeUnknown(
                "lost approval claim acknowledgement".into(),
            )),
            Mode::Panic => panic!("approval committed then callback panicked"),
            Mode::WrongReference => Ok((
                updated,
                GovernedApprovalClaimReferenceV1::new(
                    reference.operation_id().clone(),
                    reference.episode_id().clone(),
                    digest('f'),
                ),
            )),
            Mode::WrongSuccessor => Ok((original.clone(), reference)),
            _ => Ok((updated, reference)),
        }
    }

    pub(super) fn history(
        &self,
        operation: Option<AdmissionOperationV1>,
    ) -> Result<
        Option<(AdmissionOperationV1, Vec<GovernedApprovalClaimHistoryV1>)>,
        AdmissionOperationStoreError,
    > {
        let mut state = self.0.lock().expect("state");
        if state.history_panics > 0 {
            state.history_panics -= 1;
            drop(state);
            panic!("approval history readback panicked");
        }
        Ok(operation.map(|operation| (operation, state.history.clone())))
    }

    pub(super) fn release(
        &self,
        reference: &GovernedApprovalClaimReferenceV1,
    ) -> Result<(), AdmissionOperationStoreError> {
        let mut state = self.0.lock().expect("state");
        if state.release_noop {
            return Ok(());
        }
        let claim = state
            .history
            .iter_mut()
            .find(|claim| &claim.reference == reference)
            .ok_or(AdmissionOperationStoreError::NotFound)?;
        claim.disposition = GovernedApprovalClaimDisposition::ReleasedBeforeDispatch;
        Ok(())
    }
}

fn digest(c: char) -> AdmissionDigest {
    AdmissionDigest::try_new("test", c.to_string().repeat(64)).expect("digest")
}
fn id(value: &str) -> AdmissionIdentifier {
    AdmissionIdentifier::try_new("test", value).expect("identifier")
}

fn test_binding() -> GovernedApprovalAuthorityBindingV1 {
    GovernedApprovalAuthorityBindingV1::new(id("test-authority"), id("test-generation"))
}

fn install(
    binding: GovernedApprovalAuthorityBindingV1,
    destination: String,
) -> GovernedApprovalAuthorityInstallV1 {
    GovernedApprovalAuthorityInstallV1::new(binding, destination, 8, 0).expect("test install")
}

struct GovernedFixture {
    kernel: ChioKernel,
    request: ToolCallRequest,
    store: Arc<TestAdmissionOperationStore>,
    calls: Arc<AtomicU64>,
    snapshot: Arc<KernelAuthoritySnapshot>,
    verified: VerifiedCapability,
    enrollment: Arc<TestAdmissionEnrollment>,
    policy: ChioScope,
    origin: DurableFixtureOrigin,
    reviewer: PublicKey,
}

// The plain fixture already enrolled a different request. Start with an
// empty registry and keep both issuance and the review policy independent
// of anything that the coordinator or the store will return.
fn pending_fixture(mode: Mode) -> Result<GovernedFixture, Box<dyn std::error::Error>> {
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
    let origin = DurableFixtureOrigin {
        subject: make_keypair().public_key(),
        authorities: config.authorities.clone(),
        roots: config.capability_trust_roots.clone(),
        policy_hash: config.policy_hash.clone(),
    };
    let mut kernel = make_kernel(config);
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
    let calls = Arc::new(AtomicU64::new(0));
    super::recovery::checking_server(&mut kernel, &store, &calls);
    let binding = test_binding();
    let destination = store.fence.lock().expect("fence").store_uuid.clone();
    *store.approval_recovery.0.lock().expect("state") = State {
        install: Some(install(binding.clone(), destination)),
        mode,
        ..Default::default()
    };
    kernel.set_operation_owned_governed_approval_authority(binding)?;
    let reviewer = make_keypair();
    kernel
        .set_governed_approval_policy(LOCAL_SYSTEM_TENANT_ID.into(), vec![reviewer.public_key()])?;
    let capability = kernel.issue_capability(&origin.subject, policy.clone(), 300)?;
    let mut request = make_request_with_arguments(
        "prepared-approval-owner",
        &capability,
        "mutate",
        "durable-server",
        serde_json::json!({"record":"ledger-7","value":"settled"}),
    );
    let verified = kernel.verify_capability_full_pre_admit(
        &snapshot,
        &request.capability,
        None,
        kernel.read_authority_time()?.as_secs(),
    )?;
    let mut intent = GovernedTransactionIntent {
        id: request.request_id.clone(),
        server_id: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        purpose: "test claim custody".into(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: None,
        autonomy: None,
        context: None,
        body: Default::default(),
    };
    assert_eq!(request.capability.subject, origin.subject.id());
    crate::approval::ToolApprovalContext::bind(
        &mut intent,
        &request.capability,
        &request.arguments,
        &request.request_id,
        &origin.policy_hash,
        LOCAL_SYSTEM_TENANT_ID,
    )?;
    request.approval_token = Some(make_governed_approval_token(
        &reviewer,
        &origin.subject,
        &intent,
        &request.request_id,
    ));
    request.governed_intent = Some(intent);
    Ok(GovernedFixture {
        kernel,
        request,
        store,
        calls,
        snapshot,
        verified,
        enrollment,
        policy,
        origin,
        reviewer: reviewer.public_key(),
    })
}

impl GovernedFixture {
    fn enroll(&self, request: &ToolCallRequest, reviewer: &PublicKey) -> Result<(), KernelError> {
        self.enrollment.enroll_governed_local(
            &self.kernel,
            self.snapshot.clone(),
            &self.policy,
            request,
            &self.verified,
            (&self.origin.subject, reviewer),
        )
    }

    fn approval_state(&self) -> std::sync::MutexGuard<'_, State> {
        self.store.approval_recovery.0.lock().expect("state")
    }

    fn pre_budget(&self, admission: &mut DurableToolAdmission) -> RuntimeAdmissionDecision {
        let now = self.kernel.read_authority_time().expect("authority time");
        self.kernel.run_pre_budget_admission(
            &self.snapshot,
            &self.request,
            None,
            None,
            now.as_secs(),
            now.get(),
            0,
            false,
            Some(admission),
        )
    }

    fn begin(&self) -> DurableToolAdmission {
        let request = &self.request;
        let matching = resolve_required_matching_grants(
            &request.capability,
            &request.tool_name,
            &request.server_id,
            &request.arguments,
            request.model_metadata.as_ref(),
        )
        .expect("grants");
        self.kernel
            .begin_durable_tool_admission(
                &self.snapshot,
                &self.verified,
                ReceiptTenant::LocalSystem,
                request,
                &matching,
                current_unix_timestamp_ms(),
            )
            .expect("begin")
            .expect("durable")
    }
}

fn fixture(mode: Mode) -> GovernedFixture {
    let fixture = pending_fixture(mode).expect("prepare governed request");
    fixture
        .enroll(&fixture.request, &fixture.reviewer)
        .expect("enroll the complete approved call");
    fixture
}

#[test]
fn governed_enrollment_requires_the_original_review_before_first_begin(
) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = pending_fixture(Mode::Normal)?;
    let request = &fixture.request;
    assert!(fixture
        .enrollment
        .enroll_local(
            &fixture.kernel,
            fixture.snapshot.clone(),
            &fixture.policy,
            request,
            &fixture.verified,
            &fixture.origin.subject,
        )
        .is_err());
    let foreign = make_keypair();
    assert!(fixture.enroll(request, &foreign.public_key()).is_err());
    let mut changed = request.clone();
    changed.approval_token = None;
    assert!(fixture.enroll(&changed, &fixture.reviewer).is_err());
    changed.approval_token = Some(make_governed_approval_token(
        &foreign,
        &fixture.origin.subject,
        request.governed_intent.as_ref().ok_or("governed intent")?,
        &request.request_id,
    ));
    assert!(matches!(
        fixture.enroll(&changed, &fixture.reviewer),
        Err(KernelError::GovernedTransactionDenied(reason))
            if reason.contains("approval signer is not in configured roster")
    ));
    fixture.enroll(request, &fixture.reviewer)?;
    assert!(fixture.enroll(request, &fixture.reviewer).is_err());
    assert!(!fixture.store.has_operation());
    let admission = fixture.begin();
    let binding = admission.operation().binding();
    assert!(binding.participant_requirements().approval);
    let retained = admission
        .original_retained_request()
        .ok_or("retained request")?;
    assert_eq!(
        retained.authority_profile().approval(),
        Some(&test_binding())
    );
    assert!(retained.request_for_revalidation().approval_token.is_none());
    crate::OriginalToolRecoveries::resolve(
        fixture.enrollment.as_ref(),
        binding,
        crate::admission_operation::AdmissionAuthorityUse::Fresh,
    )?;
    assert!(fixture.approval_state().history.is_empty());
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn retired_governed_reviewer_cannot_claim_an_enrolled_approval() {
    let mut fixture = fixture(Mode::Normal);
    let mut admission = fixture.begin();
    let original = admission.operation().clone();
    fixture
        .kernel
        .set_governed_approval_policy(
            LOCAL_SYSTEM_TENANT_ID.into(),
            vec![make_keypair().public_key()],
        )
        .expect("replace reviewer");
    let decision = fixture.pre_budget(&mut admission);
    assert!(!decision.allowed);
    assert!(decision
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("approval signer is not in configured roster")));
    assert_eq!(admission.operation(), &original);
    assert_eq!(fixture.store.operation(), original);
    assert!(fixture.approval_state().history.is_empty());
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn approval_claim_failures_preserve_the_confirmed_operation_for_cleanup() {
    for mode in [
        Mode::Normal,
        Mode::NoOp,
        Mode::LostAck,
        Mode::Panic,
        Mode::WrongReference,
        Mode::WrongSuccessor,
        Mode::HistoryPanic,
    ] {
        let fixture = fixture(mode);
        let mut admission = fixture.begin();
        let original = admission.operation().clone();
        let decision = fixture.pre_budget(&mut admission);
        assert_eq!(
            decision.allowed,
            matches!(mode, Mode::Normal),
            "{mode:?}: {:?}",
            decision.reason
        );
        assert_eq!(
            admission.operation(),
            &fixture.store.operation(),
            "{mode:?}"
        );
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
        if matches!(mode, Mode::NoOp) {
            assert_eq!(admission.operation(), &original);
        } else {
            assert!(admission.operation().version() > original.version());
            {
                let state = fixture.approval_state();
                assert_eq!(state.history.len(), 1);
                let claim = &state.history[0].intent;
                assert_eq!(claim.grant_index(), 0);
                assert_eq!(
                    claim.credential().approver_id.as_str(),
                    fixture.reviewer.id().to_hex()
                );
                assert_eq!(
                    claim.credential().subject_id.as_str(),
                    fixture.origin.subject.id().to_hex()
                );
                assert_eq!(
                    claim.credential().token_digest.as_str(),
                    fixture
                        .request
                        .approval_token
                        .as_ref()
                        .expect("approval")
                        .artifact_digest()
                        .expect("digest")
                );
            }
            fixture
                .kernel
                .release_operation_owned_approval_before_dispatch(Some(admission.operation()))
                .expect("exact cleanup");
            assert_eq!(
                fixture.approval_state().history[0].disposition,
                GovernedApprovalClaimDisposition::ReleasedBeforeDispatch
            );
        }
    }
}

#[test]
fn approval_reservation_requires_the_original_prepared_request_and_grant() {
    let fixture = fixture(Mode::Normal);
    let mut admission = fixture.begin();
    assert!(fixture.pre_budget(&mut admission).allowed);
    for substitute in ["arguments", "grant"] {
        let mut changed = fixture.request.clone();
        if substitute == "arguments" {
            changed.arguments = serde_json::json!({"replacement": true});
        }
        let result = fixture.kernel.reserve_admitted_dispatch_credentials(
            &fixture.snapshot,
            &changed,
            false,
            current_unix_timestamp(),
            Some(&admission),
            usize::from(substitute == "grant"),
        );
        assert!(result.is_err(), "{substitute}");
        assert_eq!(
            fixture.approval_state().history[0].disposition,
            GovernedApprovalClaimDisposition::ReservedBeforeDispatch
        );
    }
    let reservation = fixture
        .kernel
        .reserve_admitted_dispatch_credentials(
            &fixture.snapshot,
            &fixture.request,
            false,
            current_unix_timestamp(),
            Some(&admission),
            0,
        )
        .expect("exact prepared owner");
    drop(reservation);
    assert_eq!(
        fixture.approval_state().history[0].disposition,
        GovernedApprovalClaimDisposition::ReleasedBeforeDispatch
    );
}

#[test]
fn approval_cleanup_requires_a_confirmed_exact_release() {
    let fixture = fixture(Mode::Normal);
    let mut admission = fixture.begin();
    assert!(fixture.pre_budget(&mut admission).allowed);
    fixture.approval_state().release_noop = true;
    assert!(fixture
        .kernel
        .release_operation_owned_approval_before_dispatch(Some(admission.operation()))
        .is_err());
    assert_eq!(
        fixture.approval_state().history[0].disposition,
        GovernedApprovalClaimDisposition::ReservedBeforeDispatch
    );
    fixture.approval_state().release_noop = false;
    fixture
        .kernel
        .release_operation_owned_approval_before_dispatch(Some(admission.operation()))
        .expect("retry confirms release");
}

#[test]
fn foreign_prepared_kernel_cannot_claim_another_kernels_operation() {
    let fixture = fixture(Mode::Normal);
    let mut admission = fixture.begin();
    let mut other_config = make_config();
    other_config.authorities = fixture.origin.authorities.clone();
    other_config.capability_trust_roots = fixture.origin.roots.clone();
    other_config.policy_hash = fixture.origin.policy_hash.clone();
    let mut other = ChioKernel::new_with_clock(other_config, chio_test_support::clock::clock())
        .expect("second kernel with the original fixture authorities");
    assert!(other
        .set_governed_approval_policy(
            LOCAL_SYSTEM_TENANT_ID.into(),
            vec![fixture.reviewer.clone()]
        )
        .is_ok());
    let other_snapshot = other.authority_snapshot();
    let prepared = other
        .prepare_dispatch_credentials(
            &other_snapshot,
            &fixture.request,
            &fixture.request.capability,
            false,
            current_unix_timestamp(),
            false,
        )
        .expect("same signer and explicit approval policy validate on other kernel");
    let original = admission.operation().clone();
    assert!(matches!(
        fixture.kernel.claim_prepared_governed_approval(
            prepared, &mut admission, 0, current_unix_timestamp_ms(),
        ),
        Err(KernelError::DurableAdmission(reason)) if reason == "prepared credentials belong to a different kernel"
    ));
    assert_eq!(admission.operation(), &original);
    assert!(fixture.approval_state().history.is_empty());
}

#[test]
fn dropping_an_old_reservation_cannot_release_its_successor_episode() {
    let fixture = fixture(Mode::Normal);
    let mut admission = fixture.begin();
    assert!(fixture.pre_budget(&mut admission).allowed);
    let first = fixture
        .kernel
        .reserve_admitted_dispatch_credentials(
            &fixture.snapshot,
            &fixture.request,
            false,
            current_unix_timestamp(),
            Some(&admission),
            0,
        )
        .expect("first owner");
    fixture
        .kernel
        .release_operation_owned_approval_before_dispatch(Some(admission.operation()))
        .expect("first release");
    assert!(fixture.pre_budget(&mut admission).allowed);
    drop(first);
    let state = fixture.approval_state();
    assert_eq!(state.history.len(), 2);
    assert_eq!(
        state.history[0].disposition,
        GovernedApprovalClaimDisposition::ReleasedBeforeDispatch
    );
    assert_eq!(
        state.history[1].disposition,
        GovernedApprovalClaimDisposition::ReservedBeforeDispatch
    );
}

#[test]
fn nested_flow_uses_operation_owned_approval_acquisition() {
    let fixture = fixture(Mode::Normal);
    let session = fixture
        .kernel
        .open_session("approval-parent".into(), vec![])
        .expect("session");
    fixture
        .kernel
        .activate_session(&session)
        .expect("active session");
    let parent = make_operation_context(&session, "parent-request", "approval-parent");
    fixture
        .kernel
        .begin_session_request(&parent, OperationKind::ToolCall, true)
        .expect("parent");
    let response = fixture
        .kernel
        .evaluate_tool_call_with_nested_flow_client(
            EvaluationAuthority {
                snapshot: &fixture.snapshot,
                tenant: ReceiptTenant::LocalSystem,
            },
            &parent,
            &fixture.request,
            &mut NoopNestedFlowClient,
            None,
        )
        .expect("nested evaluation");
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.approval_state().history.len(), 1);
}

fn is_unavailable(result: Result<(), KernelError>) -> bool {
    matches!(
        result,
        Err(KernelError::AdmissionRecovery(ref error)) if matches!(
            **error,
            crate::admission_operation::AdmissionRecoveryError::Store(
                AdmissionOperationStoreError::Unavailable(_)
            )
        )
    )
}

fn is_binding_mismatch(result: Result<(), KernelError>) -> bool {
    matches!(
        result,
        Err(KernelError::DurableAdmission(ref reason))
            if reason == "approval authority install differs from its configured binding"
    )
}

#[test]
fn approval_authority_configuration_requires_the_exact_installed_binding() {
    let (mut kernel, _, store, _) = durable_admission_fixture("approval-authority-binding");
    assert!(is_unavailable(
        kernel.set_operation_owned_governed_approval_authority(test_binding())
    ));
    let destination = store.fence.lock().expect("fence").store_uuid.clone();
    let cases = [
        install(
            GovernedApprovalAuthorityBindingV1::new(id("test-authority"), id("other-generation")),
            destination.clone(),
        ),
        install(test_binding(), format!("{destination}-foreign")),
    ];
    for case in cases {
        store.approval_recovery.0.lock().expect("state").install = Some(case.clone());
        assert!(
            is_binding_mismatch(
                kernel.set_operation_owned_governed_approval_authority(test_binding())
            ),
            "{case:?}"
        );
        assert!(matches!(
            kernel.verify_configured_governed_approval_authority(),
            Err(KernelError::DurableAdmission(ref reason))
                if reason == "operation-owned approval authority is not configured"
        ));
    }
    store.approval_recovery.0.lock().expect("state").install =
        Some(install(test_binding(), destination));
    kernel
        .set_operation_owned_governed_approval_authority(test_binding())
        .expect("exact install");
    kernel
        .verify_configured_governed_approval_authority()
        .expect("exact install verifies");
    store.approval_recovery.0.lock().expect("state").install = None;
    assert!(is_unavailable(
        kernel.verify_configured_governed_approval_authority()
    ));
}
