use super::*;
use crate::admission_operation::{AdmissionAuthorityUse, OriginalAdmissionAuthorities};
use crate::kernel::admission_coordinator::TestAdmissionEnrollment;
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
};
use crate::kernel::verified_treaty::TreatyVerificationEvidence;
use crate::post_invocation::{
    PostInvocationContext, PostInvocationHook, PostInvocationHookIdentity, PostInvocationVerdict,
};
use chio_core_types::crypto::{AuthorityRole, KeySet, RoleSigner};
use std::sync::{Condvar, Mutex, Weak};

#[derive(Default)]
struct Rendezvous {
    arrivals: Mutex<usize>,
    ready: Condvar,
}

impl Rendezvous {
    fn meet(&self) -> Result<(), String> {
        let mut arrivals = self.arrivals.lock().map_err(|_| "rendezvous lock")?;
        *arrivals += 1;
        self.ready.notify_all();
        let (arrivals, _) = self
            .ready
            .wait_timeout_while(arrivals, Duration::from_secs(10), |arrivals| *arrivals < 2)
            .map_err(|_| "rendezvous wait")?;
        (*arrivals == 2)
            .then_some(())
            .ok_or_else(|| "concurrent recovery did not reach the rendezvous".into())
    }
}

#[derive(Default)]
struct RecoveryOverlap {
    installed: Rendezvous,
    observed: Rendezvous,
}

struct RecoveryProbe {
    kernel: Mutex<Weak<ChioKernel>>,
    overlap: Arc<RecoveryOverlap>,
    reports: Mutex<Vec<String>>,
}

struct ProbeHook(Arc<RecoveryProbe>);

impl PostInvocationHook for ProbeHook {
    fn name(&self) -> &str {
        "retained-federation-recovery-probe"
    }

    fn inspect(
        &self,
        context: &PostInvocationContext<'_>,
        _: &serde_json::Value,
    ) -> PostInvocationVerdict {
        let kernel = self
            .0
            .kernel
            .lock()
            .ok()
            .and_then(|kernel| kernel.upgrade());
        let Some(kernel) = kernel else {
            // Initial dispatch uses the same frozen, identity output plan.
            return PostInvocationVerdict::Allow;
        };
        let observation = (|| -> Result<(), String> {
            self.0.overlap.installed.meet()?;
            let request = context.request.ok_or("recovery request")?;
            let outer_key = current_receipt_evaluation_scope_key();
            let nested =
                RECEIPT_EVALUATION_SCOPE_KEY.sync_scope(uuid::Uuid::now_v7().to_string(), || {
                    let _nested = kernel.scope_receipt_federation_admission_for_request(
                        &request.request_id,
                        ReceiptFederationAdmission {
                            remote_kernel_id: None,
                            peer: None,
                            verified_treaty_material: None,
                        },
                    );
                    kernel
                        .receipt_federation_admission_for_request(&request.request_id, None)
                        .is_some()
                });
            if !nested || current_receipt_evaluation_scope_key() != outer_key {
                return Err("nested scope did not restore recovery scope".into());
            }
            let snapshot = kernel
                .receipt_federation_admission_for_request(
                    &request.request_id,
                    request.federated_origin_kernel_id.as_deref(),
                )
                .ok_or("retained recovery snapshot")?;
            let material = snapshot.verified_treaty_material.ok_or("verified treaty")?;
            let metadata = material.receipt_metadata();
            let report = metadata["chio_runtime"]["federation_treaty_dsse"]["treaty_binding_ref"]
                ["admission_report_sha256"]
                .as_str()
                .ok_or("local report binding")?;
            self.0
                .reports
                .lock()
                .map_err(|_| "report lock")?
                .push(report.into());
            Ok(())
        })();
        // Neither recovery may drop its retained scope before both inspect it.
        let finished = self.0.overlap.observed.meet();
        match observation.and(finished) {
            Ok(()) => PostInvocationVerdict::Allow,
            Err(reason) => PostInvocationVerdict::Escalate(reason),
        }
    }

    fn durable_identity(&self) -> Result<Option<PostInvocationHookIdentity>, String> {
        PostInvocationHookIdentity::from_canonical_config(
            self.name(),
            "1",
            "chio-kernel.tests.retained-federation-recovery-probe.v1",
            &(),
        )
        .map(Some)
    }
}

// Provision the two owners before either dispatch. The handshake and DSSE
// participants have separate key material, and neither can sign receipts.
struct FederationKeys {
    origin_identity: Keypair,
    local_identity: Keypair,
    origin_dsse: Arc<Keypair>,
    local_dsse: PublicKey,
    receipt: PublicKey,
    authorities: Arc<KernelAuthorities>,
}

impl FederationKeys {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let origin_identity = make_keypair();
        let origin_dsse = Arc::new(make_keypair());
        let local_dsse = Arc::new(make_keypair());
        let receipt = Arc::new(make_keypair());
        let fresh = |role| RoleSigner::new(role, Arc::new(make_keypair()));
        let authorities = KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: RoleSigner::new(AuthorityRole::Receipt, receipt.clone()),
                dispatch: fresh(AuthorityRole::Dispatch),
                capability: fresh(AuthorityRole::Capability),
                checkpoint: Some(fresh(AuthorityRole::Checkpoint)),
                finding_pool: None,
                exempt_dsse: Some(RoleSigner::new(
                    AuthorityRole::ExemptDsse,
                    local_dsse.clone(),
                )),
            },
            AuthorityProfile::CheckpointingFederated,
        )?
        .with_federation_peer(
            "kernel.org-a".into(),
            origin_identity.public_key(),
            origin_dsse.public_key(),
        )?;
        Ok(Self {
            origin_identity,
            local_identity: make_keypair(),
            origin_dsse,
            local_dsse: local_dsse.public_key(),
            receipt: receipt.public_key(),
            authorities: Arc::new(authorities),
        })
    }

    fn config(&self, policy: &ChioScope) -> Result<KernelConfig, Box<dyn std::error::Error>> {
        let mut config = make_config();
        config.authorities = self.authorities.clone();
        config.policy_hash = sha256_hex(b"durable-admission-test-policy");
        let issuer = self
            .authorities
            .key_id(AuthorityRole::Capability)
            .ok_or("Capability slot")?;
        assert!(config
            .capability_trust_roots
            .insert(issuer, scope_hash(policy)?)
            .is_none());
        for (role, key) in [
            (
                AuthorityRole::FederationIdentity,
                self.origin_identity.public_key(),
            ),
            (AuthorityRole::ExemptDsse, self.origin_dsse.public_key()),
        ] {
            assert!(config
                .verify_only_keys
                .insert(role, KeySet::from_untrusted_keys([key])?)
                .is_none());
        }
        Ok(config)
    }

    fn origin_signer(&self) -> RoleSigner {
        RoleSigner::new(AuthorityRole::ExemptDsse, self.origin_dsse.clone())
    }

    fn cosigner(&self) -> Result<Arc<InProcessCoSigner>, BilateralCoSigningError> {
        Ok(Arc::new(InProcessCoSigner::new(
            "kernel.org-a",
            self.origin_signer(),
            self.local_dsse.clone(),
            self.receipt.clone(),
        )?))
    }
}

struct ReportAdmission {
    keys: Arc<FederationKeys>,
    snapshot: Arc<KernelAuthoritySnapshot>,
    report: String,
}

impl ReportAdmission {
    fn verified_material(
        &self,
        context: &RuntimeAdmissionContext<'_>,
    ) -> Result<VerifiedFederationTreatyMaterial, KernelError> {
        use chio_federation::bilateral_dsse::{
            sign_chio_bilateral_dsse_envelope, ToolHostSigningKeys,
        };

        let dsse = self
            .snapshot
            .authorities()
            .exempt_dsse()
            .ok_or_else(|| KernelError::Internal("missing test ExemptDsse slot".into()))?;
        // This source predates dispatch. It carries no admitted subject.
        // The terminal receipt must independently verify the original subject.
        let content = b"null".to_vec();
        let action = ToolCallAction::from_parameters(context.request.arguments.clone())
            .map_err(|error| KernelError::Internal(error.to_string()))?;
        let source_receipt = crate::kernel::signing_task::sign_one(
            &self.snapshot,
            ChioReceiptBody {
                id: format!("source-{}", context.request.request_id),
                timestamp: context.now_unix_secs,
                capability_id: context.request.capability.id.clone(),
                tool_server: context.request.server_id.clone(),
                tool_name: context.request.tool_name.clone(),
                action,
                decision: Some(Decision::Allow),
                receipt_kind: chio_core::receipt::kinds::ReceiptKind::MediatedDecision,
                boundary_class: chio_core::receipt::kinds::BoundaryClass::Prevent,
                observation_outcome: None,
                tool_origin: chio_core::receipt::kinds::ToolOrigin::CallerExecuted,
                redaction_mode: chio_core::receipt::kinds::RedactionMode::None,
                actor_chain: Vec::new(),
                content_hash: sha256_hex(&content),
                policy_hash: "9".repeat(64),
                evidence: Vec::new(),
                metadata: None,
                trust_level: chio_core::receipt::kinds::TrustLevel::default(),
                tenant_id: None,
                signer: self.keys.receipt.id(),
                subject: None,
            },
            content,
            None,
        )?;
        let envelope = sign_chio_bilateral_dsse_envelope(
            &source_receipt,
            &self.keys.origin_signer(),
            ToolHostSigningKeys {
                dsse,
                receipt: &self.keys.receipt,
            },
            "kernel.org-a",
            "kernel.org-b",
            &context.request.tool_name,
            context.now_unix_ms,
            TreatyDsseAdmissionHook::extensions(&source_receipt)?,
        )
        .map_err(|error| KernelError::Internal(error.to_string()))?;
        VerifiedFederationTreatyMaterial::verify(FederationTreatyVerification {
            envelope: &envelope,
            participant_kernel_ids: ["kernel.org-a", "kernel.org-b"],
            participant_public_keys: [&self.keys.origin_dsse.public_key(), &self.keys.local_dsse],
            request: context.request,
            local_kernel_id: &context.local_kernel_id,
            admission: FederationTreatyAdmissionBinding {
                accepted: true,
                admission_report_sha256: &"3".repeat(64),
                treaty_id: "treaty-buyer-vendor",
                treaty_scope_sha256: &"1".repeat(64),
                ladder_intersection_sha256: &"2".repeat(64),
                action_class_id: "workflow.destructive.vendor_call",
                consistency_model: "totally_ordered",
                co_sign: "bilateral_required",
            },
            now_unix_ms: context.now_unix_ms,
        })
    }
}

impl RuntimeAdmissionHook for ReportAdmission {
    fn name(&self) -> &str {
        "distinct-local-federation-report"
    }

    fn evaluate(
        &self,
        context: &RuntimeAdmissionContext<'_>,
    ) -> Result<RuntimeAdmissionDecision, KernelError> {
        let material = self.verified_material(context)?;
        let mut evidence = serde_json::to_value(&material.verification_evidence)
            .map_err(|error| KernelError::Internal(error.to_string()))?;
        // The signed peer report remains unchanged. Local admission accepts a
        // different report binding, as the real runtime admission hook may do.
        evidence["admission"]["admission_report_sha256"] = serde_json::json!(self.report);
        let evidence: TreatyVerificationEvidence = serde_json::from_value(evidence)
            .map_err(|error| KernelError::Internal(error.to_string()))?;
        let material = evidence.reverify(
            context.request,
            ["kernel.org-a", "kernel.org-b"],
            [&self.keys.origin_dsse.public_key(), &self.keys.local_dsse],
            context.now_unix_ms,
        )?;
        Ok(RuntimeAdmissionDecision::allow_with_verified_treaty_material(None, material))
    }
}

struct Pending {
    request: ToolCallRequest,
    subject: PublicKey,
    store: Arc<TestAdmissionOperationStore>,
    invocations: Arc<AtomicU64>,
    admissions: Arc<AtomicU64>,
    enrollment: Arc<TestAdmissionEnrollment>,
}

fn pending_fixture(
    keys: &Arc<FederationKeys>,
    report: &str,
    probe: &Arc<RecoveryProbe>,
) -> Result<(Pending, KernelConfig), Box<dyn std::error::Error>> {
    let policy = make_scope(vec![make_grant("durable-server", "mutate")]);
    let restart_config = keys.config(&policy)?;
    let kernel = make_kernel(keys.config(&policy)?);
    kernel.set_federation_local_kernel_id("kernel.org-b");
    let trust = KernelTrustExchange::new("kernel.org-b", keys.local_identity.clone())
        .with_trusted_peer("kernel.org-a", keys.origin_identity.public_key());
    let peer = handshake_and_pin(
        &trust,
        "kernel.org-a",
        &keys.origin_identity,
        kernel.read_authority_time()?.as_secs(),
    );
    let mut kernel = kernel.with_federation_peers(vec![peer]);
    let snapshot = kernel.authority_snapshot();
    kernel.set_receipt_store(Box::new(AdmissionReceiptProjectionStore::default()))?;
    let hook = ProbeHook(probe.clone());
    let enrollment =
        TestAdmissionEnrollment::empty_with_hook(hook.durable_identity()?.ok_or("probe identity")?);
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
    let verifier: Arc<dyn RuntimeAdmissionHook> = Arc::new(ReportAdmission {
        keys: keys.clone(),
        snapshot: snapshot.clone(),
        report: report.into(),
    });
    kernel.set_runtime_admission_hook(verifier.clone());
    kernel.set_federation_cosigner(keys.cosigner()?);
    kernel.add_post_invocation_hook(Box::new(hook));
    let invocations = Arc::new(AtomicU64::new(0));
    super::super::recovery::checking_server(&mut kernel, &store, &invocations);
    let subject = make_keypair().public_key();
    let capability = kernel.issue_capability(&subject, policy.clone(), 300)?;
    let mut request = make_request_with_arguments(
        "shared-recovery-request",
        &capability,
        "mutate",
        "durable-server",
        serde_json::json!({"record": "ledger-7", "value": "settled"}),
    );
    request.federated_origin_kernel_id = Some("kernel.org-a".into());
    let identity = keys.origin_identity.public_key();
    let dsse = keys.origin_dsse.public_key();
    let enroll = |pins: (&PublicKey, &PublicKey)| {
        enrollment.enroll_federated_return(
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
    assert!(enroll((&dsse, &identity)).is_err());
    assert!(enroll((&identity, &keys.local_dsse)).is_err());
    assert!(enroll((&identity, &keys.receipt)).is_err());
    let dispatch = enroll((&identity, &dsse))?;
    assert!(enroll((&identity, &dsse)).is_err());
    store.fail_next_evaluation_begin();
    let result = dispatch();
    assert!(result.as_ref().is_err_and(|error| error
        .to_string()
        .contains("injected evaluation begin failure")));
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok((
        Pending {
            request,
            subject,
            store,
            invocations,
            admissions: Arc::new(AtomicU64::new(0)),
            enrollment,
        },
        restart_config,
    ))
}

fn restart(
    fixture: &Pending,
    config: KernelConfig,
    keys: &FederationKeys,
    probe: &Arc<RecoveryProbe>,
) -> Result<ChioKernel, Box<dyn std::error::Error>> {
    let fence = StoreMutationFence {
        owner_epoch: 2,
        lease_id: "recovery-isolation-owner-2".into(),
        ..admission_test_fence()
    };
    fixture.store.rotate_fence(fence.clone());
    let mut kernel = make_kernel(config);
    kernel.set_federation_local_kernel_id("kernel.org-b");
    kernel.set_receipt_store(Box::new(AdmissionReceiptProjectionStore::default()))?;
    kernel.set_durable_admission_store(
        fixture.store.clone(),
        fixture.store.clone(),
        fence,
        fixture.enrollment.clone(),
        fixture.enrollment.clone(),
    )?;
    kernel.set_budget_store_handle(fixture.store.budget_store());
    kernel.set_runtime_admission_hook(Arc::new(RejectNewRuntimeAdmission(
        fixture.admissions.clone(),
    )));
    kernel.set_federation_cosigner(keys.cosigner()?);
    kernel.add_post_invocation_hook(Box::new(ProbeHook(probe.clone())));
    // Keep the original authority, but restore no current peer or tool.
    assert!(kernel
        .federation_peer("kernel.org-a", kernel.read_authority_time()?.as_secs())
        .is_none());
    Ok(kernel)
}

#[test]
fn concurrent_recovery_keeps_distinct_treaty_reports_for_the_same_request_id() -> TestResult {
    let keys = Arc::new(FederationKeys::new()?);
    let overlap = Arc::new(RecoveryOverlap::default());
    let probes = [0, 1].map(|_| {
        Arc::new(RecoveryProbe {
            kernel: Mutex::new(Weak::new()),
            overlap: overlap.clone(),
            reports: Mutex::new(Vec::new()),
        })
    });
    let reports = ["a".repeat(64), "b".repeat(64)];
    let (first, first_config) = pending_fixture(&keys, &reports[0], &probes[0])?;
    let (second, second_config) = pending_fixture(&keys, &reports[1], &probes[1])?;
    let fixtures = [first, second];
    assert_eq!(
        fixtures[0].request.request_id,
        fixtures[1].request.request_id
    );
    assert_ne!(
        fixtures[0].request.capability.id,
        fixtures[1].request.capability.id
    );
    assert_ne!(
        fixtures[0].store.operation().binding().operation_id(),
        fixtures[1].store.operation().binding().operation_id()
    );
    // A matching request ID does not authorize either provider to return
    // the other operation's signing or recovery credentials.
    for (index, fixture) in fixtures.iter().enumerate() {
        let other = fixtures[1 - index].store.operation();
        for usage in [
            AdmissionAuthorityUse::Fresh,
            AdmissionAuthorityUse::Historical,
        ] {
            assert!(matches!(
                OriginalAdmissionAuthorities::resolve(
                    fixture.enrollment.as_ref(),
                    other.binding(),
                    usage,
                ),
                Err(AdmissionOperationStoreError::Fenced)
            ));
            assert!(matches!(
                crate::OriginalToolRecoveries::resolve(
                    fixture.enrollment.as_ref(),
                    other.binding(),
                    usage,
                ),
                Err(AdmissionOperationStoreError::Fenced)
            ));
        }
    }
    let first = restart(&fixtures[0], first_config, &keys, &probes[0])?;
    let mut second = restart(&fixtures[1], second_config, &keys, &probes[1])?;
    // The existing fixture store holds one operation. Share the production map
    // to exercise the same collision as two sweeps on a single kernel, while
    // retaining independent real admission and outcome records for both rows.
    second.receipt_federation_admissions = first.receipt_federation_admissions.clone();
    let kernels = [Arc::new(first), Arc::new(second)];
    for (probe, kernel) in probes.iter().zip(&kernels) {
        *probe.kernel.lock().map_err(|_| "probe lock")? = Arc::downgrade(kernel);
    }
    let results = std::thread::scope(|threads| {
        let first = threads.spawn(|| kernels[0].reconcile_recoverable_admissions());
        let second = threads.spawn(|| kernels[1].reconcile_recoverable_admissions());
        [first.join(), second.join()]
    });
    for (index, result) in results.into_iter().enumerate() {
        assert_eq!(result.map_err(|_| "recovery worker panicked")??, 1);
        assert_eq!(
            *probes[index].reports.lock().map_err(|_| "report lock")?,
            vec![reports[index].clone()]
        );
        assert_eq!(fixtures[index].invocations.load(Ordering::SeqCst), 1);
        assert_eq!(
            fixtures[index].store.operation().state(),
            AdmissionOperationState::Completed
        );
        let state = fixtures[index]
            .store
            .state
            .lock()
            .map_err(|_| "state lock")?;
        let receipt = state.receipt.as_ref().ok_or("terminal receipt")?;
        let envelope = kernels[index]
            .federation_dsse_envelope(&receipt.id)
            .ok_or("bilateral DSSE")?;
        let verify = |origin: &PublicKey, local: &PublicKey| {
            chio_federation::bilateral_dsse::verify_chio_bilateral_dsse_envelope(
                &envelope, origin, local,
            )
        };
        let origin = keys.origin_dsse.public_key();
        assert!(verify(&keys.origin_identity.public_key(), &keys.local_dsse).is_err());
        assert!(verify(&origin, &keys.receipt).is_err());
        let statement = verify(&origin, &keys.local_dsse)?;
        assert_eq!(
            statement
                .predicate
                .treaty_binding_ref
                .ok_or("treaty binding")?
                .admission_report_sha256,
            reports[index]
        );
        assert!(receipt.verify_signature_for_subject(&keys.receipt, &fixtures[index].subject.id())?);
        assert!(!receipt
            .verify_signature_for_subject(&keys.receipt, &fixtures[1 - index].subject.id())?);
        assert_eq!(fixtures[index].admissions.load(Ordering::SeqCst), 0);
    }
    assert!(kernels[0].receipt_federation_admissions.is_empty());
    assert!(current_receipt_evaluation_scope_key().is_none());
    Ok(())
}
