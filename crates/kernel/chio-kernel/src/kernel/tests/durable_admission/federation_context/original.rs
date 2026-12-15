//! Authority is selected before issuance. Both owners use the same provider,
//! including the fresh terminal checks after the store fence rotates.
use super::*;
use crate::kernel::evaluation::EvaluationAuthority;
use chio_core_types::crypto::AuthorityRole;

pub(super) enum Mode {
    RejectCosign,
    AcceptCosign,
    NestedWrongPin,
}

// A request or a row alone cannot authorize another evaluation. Keep
// the original allocations alive and consume each reservation exactly once.
pub(super) struct Attempt {
    owner: Arc<ChioKernel>,
    request: Arc<ToolCallRequest>,
    snapshot: Arc<KernelAuthoritySnapshot>,
    parent: Option<OperationContext>,
}

impl Fixture {
    pub(in crate::kernel::tests::durable_admission) fn evaluate(
        &self,
    ) -> Result<ToolCallResponse, KernelError> {
        let mismatch = || KernelError::DurableAdmission("unreserved federation attempt".into());
        let attempt = self.attempts.borrow_mut().pop().ok_or_else(mismatch)?;
        if !Arc::ptr_eq(&self.kernel, &attempt.owner)
            || !Arc::ptr_eq(&self.request, &attempt.request)
            || !Arc::ptr_eq(&self.snapshot, &attempt.snapshot)
        {
            return Err(mismatch());
        }
        let authority = EvaluationAuthority {
            snapshot: &attempt.snapshot,
            tenant: ReceiptTenant::LocalSystem,
        };
        match attempt.parent.as_ref() {
            Some(context) => attempt.owner.evaluate_tool_call_with_nested_flow_client(
                authority,
                context,
                &attempt.request,
                &mut NoopNestedFlowClient,
                None,
            ),
            // Same sessionless dispatch and admission gates as the blocking
            // wrapper after consuming its owner and request selection.
            None => attempt
                .owner
                .evaluate_tool_call_sync_with_session_and_security_context(
                    authority,
                    &attempt.request,
                    None,
                    None,
                    None,
                    None,
                ),
        }
    }
}

fn install_policy(config: &mut KernelConfig, policy: &ChioScope) -> TestResult {
    config.policy_hash = sha256_hex(b"durable-admission-test-policy");
    let issuer = config
        .authorities
        .key_id(AuthorityRole::Capability)
        .ok_or("Capability slot")?;
    assert!(config
        .capability_trust_roots
        .insert(issuer, scope_hash(policy)?)
        .is_none());
    Ok(())
}

pub(super) fn configured_fixture(
    request_id: &str,
    mode: Mode,
    install: impl FnOnce(&mut ChioKernel, &Arc<TestAdmissionOperationStore>, &Arc<AtomicU64>),
) -> Result<Fixture, Box<dyn std::error::Error>> {
    let keys = CosignKeys::new();
    let policy = make_scope(vec![make_grant("durable-server", "mutate")]);
    let mut config = keys.config();
    install_policy(&mut config, &policy)?;
    // Only the local-signature refusal case starts the second kernel with
    // a different DSSE signer. It cannot supply any original credential.
    let mut restart_config = if request_id == "retained-federation-local-key" {
        keys.config_with_rotated_dsse()
    } else {
        keys.config()
    };
    install_policy(&mut restart_config, &policy)?;
    let kernel = make_kernel(config);
    kernel.set_federation_local_kernel_id("kernel.org-b");
    let peer = keys.peer(kernel.read_authority_time()?.as_secs());
    let mut kernel = kernel.with_federation_peers(vec![peer]);
    let snapshot = kernel.authority_snapshot();
    kernel.set_receipt_store(Box::new(AdmissionReceiptProjectionStore::default()))?;
    let enrollment = TestAdmissionEnrollment::empty();
    let fence = admission_test_fence();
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
    let verifier: Arc<dyn RuntimeAdmissionHook> = if request_id == "retained-federation-wrong-pin" {
        // Sign a real treaty with an unrelated peer. The independently
        // installed peer and its expected signing key stay unchanged.
        Arc::new(TreatyDsseAdmissionHook::new(
            Arc::new(make_keypair()),
            snapshot.clone(),
            keys.receipt.clone(),
            keys.local_dsse.clone(),
        ))
    } else {
        Arc::new(keys.hook(snapshot.clone()))
    };
    kernel.set_runtime_admission_hook(verifier.clone());
    let cosigns = Arc::new(AtomicU64::new(0));
    if matches!(mode, Mode::AcceptCosign) {
        kernel.set_federation_cosigner(keys.cosigner());
    } else {
        kernel.set_federation_cosigner(Arc::new(CountingRejectingCosigner {
            calls: cosigns.clone(),
        }));
    }
    let invocations = Arc::new(AtomicU64::new(0));
    install(&mut kernel, &store, &invocations);
    let subject = make_keypair().public_key();
    let capability = kernel.issue_capability(&subject, policy.clone(), 300)?;
    let mut request = make_request_with_arguments(
        request_id,
        &capability,
        "mutate",
        "durable-server",
        serde_json::json!({"record": "ledger-7", "value": "settled"}),
    );
    request.federated_origin_kernel_id = Some("kernel.org-a".into());
    let kernel = Arc::new(kernel);
    let request = Arc::new(request);
    let identity = keys.origin_identity.public_key();
    let dsse = keys.origin_dsse.public_key();
    let enroll = |pins: (&PublicKey, &PublicKey)| {
        enrollment.enroll_federated_case(
            crate::kernel::admission_coordinator::EnrollmentInput {
                kernel: &kernel,
                snapshot: snapshot.clone(),
                policy: &policy,
                request: &request,
                subject: &subject,
            },
            &verifier,
            pins,
        )
    };
    assert!(enroll((&identity, &keys.local_dsse)).is_err());
    assert!(enroll((&identity, &keys.receipt)).is_err());
    assert!(enroll((&dsse, &identity)).is_err());
    let (verified, count) = enroll((&identity, &dsse))?;
    assert!(enroll((&identity, &dsse)).is_err());
    let mut parent = if matches!(mode, Mode::NestedWrongPin) {
        if request_id != "retained-federation-wrong-pin" || count != 1 {
            return Err("unexpected nested federation attempt".into());
        }
        let session = kernel.open_session("federation-parent".into(), Vec::new())?;
        kernel.activate_session(&session)?;
        let parent = make_operation_context(&session, "parent-request", "federation-parent");
        kernel.begin_session_request(&parent, OperationKind::ToolCall, true)?;
        Some(parent)
    } else {
        None
    };
    let attempts = (0..count)
        .map(|_| Attempt {
            parent: parent.take(),
            owner: kernel.clone(),
            request: request.clone(),
            snapshot: snapshot.clone(),
        })
        .collect();
    Ok(Fixture {
        kernel,
        request,
        store,
        invocations,
        cosigns,
        keys,
        snapshot,
        verified,
        enrollment,
        attempts: std::cell::RefCell::new(attempts),
        restart_config: std::cell::RefCell::new(Some(restart_config)),
    })
}

pub(super) fn recovered_kernel(
    fixture: &Fixture,
) -> Result<(ChioKernel, Arc<AtomicU64>), Box<dyn std::error::Error>> {
    let config = fixture
        .restart_config
        .borrow_mut()
        .take()
        .ok_or("restart already consumed")?;
    let mut kernel = make_kernel(config);
    kernel.set_federation_local_kernel_id("kernel.org-b");
    kernel.set_receipt_store(Box::new(AdmissionReceiptProjectionStore::default()))?;
    kernel.set_durable_admission_store(
        fixture.store.clone(),
        fixture.store.clone(),
        admission_test_fence(),
        fixture.enrollment.clone(),
        fixture.enrollment.clone(),
    )?;
    kernel.set_budget_store_handle(fixture.store.budget_store());
    let admissions = Arc::new(AtomicU64::new(0));
    kernel.set_runtime_admission_hook(Arc::new(RejectNewRuntimeAdmission(admissions.clone())));
    kernel.set_federation_cosigner(fixture.keys.cosigner());
    // No tool registration or live handshake. Historical finalization
    // must use the retained qualified outcome and original operator pins.
    assert!(kernel
        .federation_peer("kernel.org-a", kernel.read_authority_time()?.as_secs())
        .is_none());
    Ok((kernel, admissions))
}
