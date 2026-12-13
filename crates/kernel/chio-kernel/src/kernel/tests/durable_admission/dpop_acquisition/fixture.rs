use super::*;
use crate::admission_operation::DurableAdmissionMode;
use crate::kernel::admission_coordinator::TestAdmissionEnrollment;
use chio_core_types::crypto::{AuthorityRole, KeySet, RoleSigner};

enum Profile {
    Mutating(Mode),
    ReadOnly { selected: bool },
}

pub(super) fn fixture(mode: Mode) -> DurableFixtureParts {
    fixture_with_agent(mode, &make_keypair())
}

pub(super) fn fixture_with_agent(mode: Mode, agent: &Keypair) -> DurableFixtureParts {
    enrolled_fixture(Profile::Mutating(mode), agent, mutating_server)
}

fn mutating_server(
    store: Arc<TestAdmissionOperationStore>,
    invocations: Arc<AtomicU64>,
) -> Box<dyn ToolServerConnection> {
    Box::new(DurableAdmissionCheckingServer {
        id: "durable-server".into(),
        tools: vec!["mutate".into()],
        invocations,
        store,
    })
}

pub(in crate::kernel::tests::durable_admission) fn read_only_profile_fixture(
    selected: bool,
    server: impl FnOnce(
        Arc<TestAdmissionOperationStore>,
        Arc<AtomicU64>,
    ) -> Box<dyn ToolServerConnection>,
) -> DurableFixtureParts {
    enrolled_fixture(Profile::ReadOnly { selected }, &make_keypair(), server)
}

fn enrolled_fixture(
    profile: Profile,
    agent: &Keypair,
    server: impl FnOnce(
        Arc<TestAdmissionOperationStore>,
        Arc<AtomicU64>,
    ) -> Box<dyn ToolServerConnection>,
) -> DurableFixtureParts {
    let PendingFixture {
        parts,
        policy,
        enroll,
    } = prepare_fixture(profile, agent, server);
    let (kernel, request, _, _) = &parts;
    enroll(kernel, &policy, request).expect("exact DPoP fixture enrollment");
    parts
}

// Keep the original issuance policy and the installed one-shot provider together.
struct PendingFixture<E> {
    parts: DurableFixtureParts,
    policy: ChioScope,
    enroll: E,
}

fn prepare_fixture(
    profile: Profile,
    agent: &Keypair,
    server: impl FnOnce(
        Arc<TestAdmissionOperationStore>,
        Arc<AtomicU64>,
    ) -> Box<dyn ToolServerConnection>,
) -> PendingFixture<impl Fn(&ChioKernel, &ChioScope, &ToolCallRequest) -> Result<(), KernelError>> {
    let (mode, selected) = match profile {
        Profile::Mutating(mode) => (mode, true),
        Profile::ReadOnly { selected } => (Mode::Normal, selected),
    };
    let (authority, policy_hash, request_id, ttl, arguments) = if selected {
        (
            fixture_authority(),
            sha256_hex(b"dpop-admission-test-policy"),
            "prepared-dpop-owner",
            3600,
            serde_json::json!({"record": "ledger-7"}),
        )
    } else {
        (
            unselected_authority(),
            sha256_hex(b"durable-admission-test-policy"),
            "unknown-configured-unselected-dpop",
            300,
            serde_json::json!({"record": "ledger-7", "value": "settled"}),
        )
    };
    let mut grant = make_grant("durable-server", "mutate");
    grant.dpop_required = selected.then_some(true);
    let policy = make_scope(vec![grant]);
    let subject = agent.public_key();
    let mut config = make_config();
    config.policy_hash = policy_hash;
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
    assert!(config
        .verify_only_keys
        .insert(
            AuthorityRole::Subject,
            KeySet::from_untrusted_keys([subject.clone()]).expect("fixture Subject key"),
        )
        .is_none());

    let mut kernel = make_kernel(config);
    let enrollment = TestAdmissionEnrollment::dpop_fixture(subject.clone(), authority.clone());
    let store = install_authority(&mut kernel, authority.clone(), enrollment.clone());
    store.dpop_recovery.0.lock().expect("state").mode = mode;
    let calls = Arc::new(AtomicU64::new(0));
    if matches!(profile, Profile::ReadOnly { .. }) {
        kernel
            .configure_durable_admission(DurableAdmissionMode::All, false)
            .expect("all operations");
    }
    kernel.register_tool_server(server(store.clone(), calls.clone()));

    let capability = kernel
        .issue_capability(&subject, policy.clone(), ttl)
        .expect("signed original fixture capability");
    let mut request = make_request_with_arguments(
        request_id,
        &capability,
        "mutate",
        "durable-server",
        arguments,
    );
    if selected {
        request.dpop_proof = Some(
            crate::dpop::sign_dpop_proof(
                crate::dpop::DpopProofBody {
                    schema: crate::dpop::DPOP_SCHEMA.into(),
                    replay_authority: authority.proof_authority(),
                    capability_id: capability.id.clone(),
                    tool_server: request.server_id.clone(),
                    tool_name: request.tool_name.clone(),
                    action_hash: sha256_hex(
                        &canonical_json_bytes(&request.arguments).expect("arguments"),
                    ),
                    nonce: "prepared-dpop-nonce".into(),
                    issued_at: current_unix_timestamp(),
                    agent_key_id: subject.id(),
                },
                &RoleSigner::new(AuthorityRole::Subject, Arc::new(agent.clone())),
            )
            .expect("signed proof"),
        );
    }
    PendingFixture {
        parts: (kernel, request, store, calls),
        policy,
        enroll: move |kernel: &ChioKernel, policy: &ChioScope, request: &ToolCallRequest| {
            enrollment.enroll(kernel, policy, request)
        },
    }
}

pub(super) fn digest(c: char) -> AdmissionDigest {
    AdmissionDigest::try_new("test", c.to_string().repeat(64)).expect("digest")
}
pub(super) fn id(value: &str) -> AdmissionIdentifier {
    AdmissionIdentifier::try_new("test", value).expect("identifier")
}

pub(in crate::kernel::tests) fn fixture_authority() -> DpopReplayAuthority {
    DpopReplayAuthority::new(crate::dpop::authority::DpopReplayAuthorityInput {
        destination_store_uuid: id("018f47a0-7261-7000-8000-000000000001"),
        dpop_authority_id: id("test-dpop-authority"),
        expectation_id: digest('b'),
        proof_ttl_secs: 300,
        max_clock_skew_secs: 30,
    })
    .expect("test replay authority")
}

fn unselected_authority() -> DpopReplayAuthority {
    DpopReplayAuthority::new(crate::dpop::authority::DpopReplayAuthorityInput {
        destination_store_uuid: id("11111111-1111-4111-8111-111111111111"),
        dpop_authority_id: id("dpop-original"),
        expectation_id: digest('a'),
        proof_ttl_secs: 60,
        max_clock_skew_secs: 5,
    })
    .expect("configured replay authority")
}

pub(in crate::kernel::tests) fn install_fixture_authority(
    kernel: &mut ChioKernel,
) -> Arc<TestAdmissionOperationStore> {
    install_enrolled_fixture_authority(kernel, TestAdmissionEnrollment::empty())
}

pub(in crate::kernel::tests) fn install_enrolled_fixture_authority<E>(
    kernel: &mut ChioKernel,
    enrollment: Arc<E>,
) -> Arc<TestAdmissionOperationStore>
where
    E: crate::admission_operation::OriginalAdmissionAuthorities
        + crate::OriginalToolRecoveries
        + 'static,
{
    install_authority(kernel, fixture_authority(), enrollment)
}

fn install_authority<A>(
    kernel: &mut ChioKernel,
    authority: DpopReplayAuthority,
    enrollment: Arc<A>,
) -> Arc<TestAdmissionOperationStore>
where
    A: crate::admission_operation::OriginalAdmissionAuthorities
        + crate::OriginalToolRecoveries
        + 'static,
{
    let fence = StoreMutationFence {
        store_uuid: authority.destination_store_uuid().as_str().to_owned(),
        ..admission_test_fence()
    };
    let store = Arc::new(TestAdmissionOperationStore::new(
        fence.clone(),
        enrollment.clone(),
    ));
    store.dpop_recovery.0.lock().expect("state").authority = Some(authority.clone());
    kernel
        .set_durable_admission_store(
            store.clone(),
            store.clone(),
            fence,
            enrollment.clone(),
            enrollment,
        )
        .expect("qualified test store");
    kernel.set_budget_store_handle(store.budget_store());
    kernel
        .set_operation_owned_dpop_authority(authority)
        .expect("independently activated test authority");
    store
}

#[test]
fn dpop_enrollment_rejects_substitutions_before_one_shot_preview() {
    use crate::admission_operation::{AdmissionRecoveryError, AdmissionRecoveryFailureKind};
    use crate::dpop::{sign_dpop_proof, DpopError};
    use chio_core_types::crypto::Signature;

    let agent = make_keypair();
    let PendingFixture {
        parts: (kernel, request, store, calls),
        policy,
        enroll,
    } = prepare_fixture(Profile::Mutating(Mode::Normal), &agent, mutating_server);
    let attempt = |intended: &ChioScope, candidate: &ToolCallRequest| {
        let result = enroll(&kernel, intended, candidate);
        assert!(
            store.dpop_history().is_empty(),
            "preview acquired replay custody"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let state = store.state.lock().expect("admission state");
        assert!(state.operation.is_none());
        assert!(state.retained_request.is_none());
        result
    };
    let assert_contract_changed = |result: Result<(), KernelError>| {
        assert!(matches!(
            result,
            Err(KernelError::AdmissionRecovery(error))
                if matches!(error.as_ref(), AdmissionRecoveryError::Item {
                    kind: AdmissionRecoveryFailureKind::ContractChanged, ..
                })
        ));
    };
    let proof = request.dpop_proof.as_ref().expect("selected proof");

    // Every signed field matches. Only verification of the signature can reject this copy.
    let mut candidate = request.clone();
    let changed = candidate.dpop_proof.as_mut().expect("copied proof");
    let mut signature = changed.signature.as_bytes().to_vec();
    signature[0] ^= 1;
    changed.signature = Signature::from_bytes(&signature).expect("same signature length");
    assert_eq!(changed.body, proof.body);
    assert!(matches!(
        attempt(&policy, &candidate),
        Err(KernelError::Dpop(DpopError::Signature))
    ));

    // Each substitute is correctly signed for its own Subject and replay domain.
    let other = make_keypair();
    let other_id = other.public_key().id();
    let mut body = proof.body.clone();
    body.agent_key_id = other_id;
    assert_ne!(body.agent_key_id, proof.body.agent_key_id);
    candidate.dpop_proof = Some(
        sign_dpop_proof(
            body,
            &RoleSigner::new(AuthorityRole::Subject, Arc::new(other)),
        )
        .expect("signed by another Subject"),
    );
    assert!(matches!(
        attempt(&policy, &candidate),
        Err(KernelError::Dpop(DpopError::Sender))
    ));

    let mut body = proof.body.clone();
    body.replay_authority.expectation_id = "a".repeat(64);
    assert_ne!(body.replay_authority, proof.body.replay_authority);
    candidate.dpop_proof = Some(
        sign_dpop_proof(
            body,
            &RoleSigner::new(AuthorityRole::Subject, Arc::new(agent.clone())),
        )
        .expect("signed for another replay generation"),
    );
    assert!(matches!(
        attempt(&policy, &candidate),
        Err(KernelError::Dpop(DpopError::AuthorityMismatch))
    ));

    // The original proof does not authorize a different caller identity.
    let mut wrong_agent = request.clone();
    wrong_agent.agent_id = other_id.to_hex();
    assert_contract_changed(attempt(&policy, &wrong_agent));

    // Substitute only the independently supplied policy. The token and proof remain valid.
    let mut wrong_policy = policy.clone();
    wrong_policy.grants[0].dpop_required = None;
    assert_contract_changed(attempt(&wrong_policy, &request));

    // A prior write to this same OnceLock would prevent this exact request from succeeding.
    attempt(&policy, &request).expect("original request still enrolls");
    assert_contract_changed(attempt(&policy, &request));
}
