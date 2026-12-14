use super::*;
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
};
use chio_core_types::capability::attenuation::scope_hash;
use chio_core_types::capability::scope::{ChioScope, MonetaryAmount, Operation, ToolGrant};
use chio_core_types::crypto::{AuthorityRole, Keypair, PublicKey, RoleSigner};
use chio_core_types::receipt::signing::ReceiptSigningHandle;
use chio_kernel_core::VerifiedCapability;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct CountedSigner {
    key: Keypair,
    signatures: Arc<AtomicUsize>,
}

impl chio_core_types::crypto::Signer for CountedSigner {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        Ok(self.key.public_key())
    }

    fn sign(
        &self,
        message: chio_core_types::crypto::SigningMessage<'_>,
    ) -> chio_core_types::Result<chio_core_types::crypto::SigningOutcome> {
        self.signatures.fetch_add(1, Ordering::SeqCst);
        chio_core_types::crypto::Signer::sign(&self.key, message)
    }
}

// The fixture owns the original Receipt key before creating any evidence.
// Only tests can create signed examples of the buffered cancellation.
struct TestReceiptSlot {
    backend: Arc<CountedSigner>,
    pin: PublicKey,
}

impl TestReceiptSlot {
    fn new() -> Self {
        let backend = Arc::new(CountedSigner {
            key: Keypair::generate(),
            signatures: Arc::default(),
        });
        let pin = backend.key.public_key();
        Self { backend, pin }
    }

    fn signer(&self) -> RoleSigner {
        RoleSigner::new(AuthorityRole::Receipt, self.backend.clone())
    }

    fn counted_role(&self, role: AuthorityRole, key: Keypair) -> RoleSigner {
        RoleSigner::new(
            role,
            Arc::new(CountedSigner {
                key,
                signatures: self.backend.signatures.clone(),
            }),
        )
    }

    fn sign(&self, body: ChioReceiptBody, content: &[u8]) -> chio_core_types::Result<ChioReceipt> {
        let receipt = ChioReceipt::sign_with_handle(
            body,
            &self.signer(),
            ReceiptSigningHandle::from_content_preimage(content.to_vec()),
        )?;
        assert!(receipt.verify_signature(&self.pin)?);
        Ok(receipt)
    }
}

fn fixture() -> (DischargeBinding, PreparedFaultReceipt, TestReceiptSlot) {
    let slot = TestReceiptSlot::new();
    let action = ToolCallAction::from_parameters(serde_json::json!({"input": 1})).unwrap();
    let binding = DischargeBinding {
        evaluation_id: "evaluation-a".into(),
        namespace: "namespace-a".into(),
        request_id: "request-a".into(),
        operation_id: None,
        capability_id: "capability-a".into(),
        server_id: "server-a".into(),
        tool_name: "tool-a".into(),
        policy_hash: "policy-a".into(),
        parameter_hash: action.parameter_hash.clone(),
        grant_index: 2,
    };
    let body = ChioReceiptBody {
        id: "prepared-fault".into(),
        timestamp: 1_700_000_000,
        capability_id: binding.capability_id.clone(),
        tool_server: binding.server_id.clone(),
        tool_name: binding.tool_name.clone(),
        action,
        decision: Some(Decision::Cancelled {
            reason: "fault".into(),
        }),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: chio_core::crypto::sha256_hex(b"null"),
        policy_hash: binding.policy_hash.clone(),
        evidence: Vec::new(),
        metadata: Some(serde_json::json!({
            "receipt_context": {
                "request_id": binding.request_id,
                "request_namespace_digest": binding.namespace,
                "evaluation_id": binding.evaluation_id
            },
            "attribution": { "grant_index": binding.grant_index }
        })),
        trust_level: Default::default(),
        tenant_id: None,
        signer: slot.pin.id(),
        // Structural and financial examples have no admitted capability.
        subject: None,
    };
    (
        binding,
        PreparedFaultReceipt {
            body,
            canonical_content: b"null".to_vec(),
        },
        slot,
    )
}

struct FaultAdmission {
    kernel: ChioKernel,
    snapshot: Arc<KernelAuthoritySnapshot>,
    slot: TestReceiptSlot,
    subject: PublicKey,
    request: ToolCallRequest,
    verified: VerifiedCapability,
    grant_index: usize,
    started_ms: u64,
    budget: PreExecutionBudgetMutation,
}

impl FaultAdmission {
    fn new() -> TestResult<Self> {
        Self::with_limits(None, None)
    }

    fn with_limits(
        max_invocations: Option<u32>,
        max_cost_per_invocation: Option<MonetaryAmount>,
    ) -> TestResult<Self> {
        let slot = TestReceiptSlot::new();
        let issuer = Keypair::generate();
        let issuer_id = issuer.public_key().id();
        let roles = KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: slot.signer(),
                dispatch: slot.counted_role(AuthorityRole::Dispatch, Keypair::generate()),
                capability: slot.counted_role(AuthorityRole::Capability, issuer),
                checkpoint: None,
                finding_pool: None,
                exempt_dsse: None,
            },
            AuthorityProfile::Local,
        )?;
        let scope = ChioScope {
            grants: vec![ToolGrant {
                server_id: "server-a".into(),
                tool_name: "tool-a".into(),
                operations: vec![Operation::Invoke],
                constraints: vec![],
                max_invocations,
                max_total_cost: max_cost_per_invocation.clone(),
                max_cost_per_invocation,
                dpop_required: None,
            }],
            ..ChioScope::default()
        };
        let root = scope_hash(&scope)?;
        let kernel = ChioKernel::new_with_clock(
            KernelConfig {
                authorities: Arc::new(roles),
                verify_only_keys: Default::default(),
                capability_issuers: Default::default(),
                capability_trust_roots: [(issuer_id, root.clone())].into(),
                max_delegation_depth: 5,
                policy_hash: chio_core::sha256_hex(b"fault-preparation-policy"),
                allow_sampling: false,
                allow_sampling_tool_use: false,
                allow_elicitation: false,
                max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
                max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
                require_web3_evidence: false,
                allow_ephemeral_receipt_log: true,
                allow_ephemeral_revocation_store: true,
                checkpoint_batch_size: 0,
                retention_config: None,
                memory_budget: crate::MemoryBudgetConfig::defaults(),
                deadlines: crate::HotPathDeadlineConfig::default(),
            },
            chio_test_support::clock::clock(),
        )?;
        let subject = Keypair::generate().public_key();
        let snapshot = kernel.authority_snapshot();
        let request = Self::issue_request(&kernel, &subject, scope)?;
        let now = kernel.read_authority_time()?;
        let verified = kernel.verify_capability_full_pre_admit(
            &snapshot,
            &request.capability,
            None,
            now.as_secs(),
        )?;
        assert_eq!(verified.issuer(), issuer_id);
        assert_eq!(verified.subject(), subject.id());
        assert_eq!(scope_hash(verified.scope())?, root);
        assert!(verified.matches_verified_token_body(&request.capability));
        crate::request_matching::check_subject_binding(&request.capability, &request.agent_id)?;
        let matching = crate::request_matching::resolve_required_matching_grants(
            &request.capability,
            &request.tool_name,
            &request.server_id,
            &request.arguments,
            None,
        )?;
        let [grant] = matching.as_slice() else {
            return Err("expected one admitted grant".into());
        };
        let index = grant.index;
        Ok(Self {
            kernel,
            snapshot,
            slot,
            subject,
            request,
            verified,
            grant_index: index,
            started_ms: now.get(),
            budget: PreExecutionBudgetMutation::None,
        })
    }

    fn issue_request(
        kernel: &ChioKernel,
        subject: &PublicKey,
        scope: ChioScope,
    ) -> Result<ToolCallRequest, KernelError> {
        Ok(ToolCallRequest {
            request_id: "request-a".into(),
            capability: kernel.issue_capability(subject, scope, 300)?,
            server_id: "server-a".into(),
            tool_name: "tool-a".into(),
            agent_id: subject.id().to_hex(),
            arguments: serde_json::json!({"input": 1}),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: None,
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
    }

    fn source(&self) -> DispatchSource<'_> {
        DispatchSource {
            snapshot: &self.snapshot,
            tenant: ReceiptTenant::LocalSystem,
            verified: &self.verified,
            request: &self.request,
            parent: None,
            grant_index: self.grant_index,
            budget: &self.budget,
        }
    }

    fn prepare(
        &self,
        request: &ToolCallRequest,
        tenant: ReceiptTenant<'_>,
    ) -> Result<PreparedPostEffect, KernelError> {
        self.prepare_with_payment(request, tenant, None)
    }

    fn prepare_with_payment(
        &self,
        request: &ToolCallRequest,
        tenant: ReceiptTenant<'_>,
        payment: Option<&PaymentAuthorization>,
    ) -> Result<PreparedPostEffect, KernelError> {
        self.prepare_with_economics(request, tenant, &self.budget, payment, None)
    }

    fn prepare_with_economics(
        &self,
        request: &ToolCallRequest,
        tenant: ReceiptTenant<'_>,
        budget: &PreExecutionBudgetMutation,
        payment: Option<&PaymentAuthorization>,
        validated_governed_admission: Option<&crate::kernel::ValidatedGovernedAdmission>,
    ) -> Result<PreparedPostEffect, KernelError> {
        self.kernel.prepare_post_effect(PostEffectPreparation {
            snapshot: &self.snapshot,
            tenant,
            verified: &self.verified,
            security_context: None,
            session_id: None,
            parent: None,
            request,
            matched_grant_index: self.grant_index,
            budget,
            payment,
            metadata: &None,
            evidence: &crate::kernel::PreInvocationGuardOutput::default(),
            validated_governed_admission,
            admission: None,
            evaluation_started_at: self.started_ms,
        })
    }
}

const ORIGINAL_MISMATCH: &str =
    "post-effect evidence differs from the original admission or Receipt selection";

#[test]
fn ordinary_dispatch_preserves_the_actual_pre_dispatch_rail_state() -> TestResult {
    use crate::payment::PaymentAuthorizationState::{Held, PrepaidFinal};

    for (state, expected) in [
        (
            Held,
            serde_json::json!({"payment_reference":"rail-a","payment_authorization_retained":true}),
        ),
        (
            PrepaidFinal,
            serde_json::json!({"payment_reference":"rail-a","settlement_status":"settled"}),
        ),
    ] {
        let admission = FaultAdmission::new()?;
        let payment = PaymentAuthorization {
            authorization_id: "rail-a".into(),
            state,
            metadata: serde_json::Value::Null,
        };
        let prepared =
            RECEIPT_EVALUATION_SCOPE_KEY.sync_scope("evaluation-rail-a".into(), || {
                admission.prepare_with_payment(
                    &admission.request,
                    ReceiptTenant::LocalSystem,
                    Some(&payment),
                )
            })?;
        assert!(prepared.cancellation.is_some());
        assert!(prepared.slot.is_some());
        let fault = prepared.fault.as_ref().ok_or("missing reserved fault")?;
        let actual = fault
            .body
            .metadata
            .as_ref()
            .and_then(|data| data.get("financial"));
        assert_eq!(actual, Some(&expected));
    }
    Ok(())
}

#[test]
fn fault_preparation_requires_evaluation_scope_and_the_original_signed_capability() -> TestResult {
    let admission = FaultAdmission::new()?;
    let local = ReceiptTenant::LocalSystem;
    assert!(matches!(
        admission.prepare(&admission.request, local),
        Err(KernelError::Internal(reason))
            if reason == "post-effect ownership requires an evaluation scope"
    ));
    let other = Keypair::generate().public_key();
    let replacement =
        admission
            .kernel
            .issue_capability(&other, admission.verified.scope().clone(), 300)?;
    let other_verified = admission.kernel.verify_capability_full_pre_admit(
        &admission.snapshot,
        &replacement,
        None,
        admission.kernel.read_authority_time()?.as_secs(),
    )?;
    assert_eq!(other_verified.subject(), other.id());
    assert_ne!(other_verified.subject(), admission.verified.subject());

    let mut changed = admission.request.clone();
    RECEIPT_EVALUATION_SCOPE_KEY.sync_scope("evaluation-a".into(), || {
        // The admitted body still matches, but this signature authenticates
        // the independently valid replacement.
        changed.capability.signature = replacement.signature.clone();
        assert!(admission
            .verified
            .matches_verified_token_body(&changed.capability));
        assert!(matches!(
            admission.prepare(&changed, local),
            Err(KernelError::ReceiptSigningFailed(reason)) if reason == ORIGINAL_MISMATCH
        ));
        changed.capability = replacement;
        changed.agent_id = other.id().to_hex();
        assert!(matches!(
            admission.prepare(&changed, local),
            Err(KernelError::ReceiptSigningFailed(reason)) if reason == ORIGINAL_MISMATCH
        ));
        let _ambient = scope_receipt_tenant_id(Some("ambient".into()));
        assert!(matches!(
            admission.prepare(&admission.request, local),
            Err(KernelError::ReceiptSigningFailed(reason))
                if reason == "reserved fault tenant differs from the original admission"
        ));
    });
    Ok(())
}

#[test]
fn ordinary_completion_keeps_the_admission_selection_across_a_root_refresh() -> TestResult {
    let admission = FaultAdmission::new()?;
    let prepared = RECEIPT_EVALUATION_SCOPE_KEY.sync_scope("issued".into(), || {
        admission.prepare(&admission.request, ReceiptTenant::LocalSystem)
    })?;
    let issuer = admission.verified.issuer();
    let key = admission
        .snapshot
        .current_capability_issuer(&issuer)
        .ok_or("missing issuer")?;
    let root = admission
        .snapshot
        .trusted_scope_hash(&issuer)
        .ok_or("missing policy")?;
    let old = admission
        .kernel
        .set_capability_trust_root(key, root.clone())?;
    assert_eq!(old, Some(root));
    let updated = admission.kernel.authority_snapshot();
    assert!(!Arc::ptr_eq(&updated, &admission.snapshot));
    assert_eq!(
        updated.authorities().key_id(AuthorityRole::Receipt),
        Some(admission.slot.pin.id())
    );
    assert!(matches!(
        prepared.confirm_source(DispatchSource {snapshot: &updated, ..admission.source()}),
        Err(KernelError::ReceiptSigningFailed(reason)) if reason == ORIGINAL_MISMATCH
    ));
    let original = prepared.confirm_source(admission.source())?;
    assert_eq!(original.key(), &admission.slot.pin);
    Ok(())
}

#[test]
fn ordinary_completion_checks_the_signed_request_tenant_grant_and_budget() -> TestResult {
    let admission = FaultAdmission::new()?;
    let prepared = RECEIPT_EVALUATION_SCOPE_KEY.sync_scope("issued".into(), || {
        admission.prepare(&admission.request, ReceiptTenant::LocalSystem)
    })?;
    let mut changed = admission.request.clone();
    changed.agent_id = Keypair::generate().public_key().id().to_hex();
    let other_index = admission.grant_index + 1;
    let other_budget = PreExecutionBudgetMutation::Invocation {
        grant_index: other_index,
    };
    for crossed in [
        DispatchSource {
            request: &changed,
            ..admission.source()
        },
        DispatchSource {
            tenant: ReceiptTenant::Authenticated("tenant-a"),
            ..admission.source()
        },
        DispatchSource {
            grant_index: other_index,
            ..admission.source()
        },
        DispatchSource {
            budget: &other_budget,
            ..admission.source()
        },
    ] {
        assert!(matches!(
            prepared.confirm_source(crossed),
            Err(KernelError::ReceiptSigningFailed(reason)) if reason == ORIGINAL_MISMATCH
        ));
    }
    prepared.confirm_source(admission.source())?;
    Ok(())
}

#[test]
fn prepared_fault_retains_the_admitted_tenant_subject_and_receipt_selection() -> TestResult {
    use crate::admission_operation::{AdmissionIdentifier, AuthenticatedRequestNamespace};

    let admission = FaultAdmission::new()?;
    for tenant in [None, Some("tenant-a")] {
        let coordinator = AdmissionIdentifier::try_new(
            "coordinator_authority_id",
            format!("kernel:{}", admission.slot.pin.id().to_hex()),
        )?;
        let (selection, expected) = match tenant {
            None => (
                ReceiptTenant::LocalSystem,
                AuthenticatedRequestNamespace::for_local_system(coordinator)?,
            ),
            Some(id) => (
                ReceiptTenant::Authenticated(id),
                AuthenticatedRequestNamespace::from_authentication_context(coordinator, id)?,
            ),
        };
        let mut prepared = RECEIPT_EVALUATION_SCOPE_KEY
            .sync_scope("evaluation-a".into(), || {
                admission.prepare(&admission.request, selection)
            })?;
        assert!(prepared.slot.is_some());
        assert_eq!(prepared.binding.evaluation_id, "evaluation-a");
        assert_eq!(prepared.binding.namespace, expected.digest().as_str());
        assert_eq!(
            prepared.original.key().as_bytes(),
            admission.slot.pin.as_bytes()
        );
        let fault = prepared.fault.as_mut().ok_or("missing reserved fault")?;
        assert_eq!(fault.body.tenant_id.as_deref(), tenant);
        assert_eq!(fault.body.signer, admission.slot.pin.id());
        assert_eq!(fault.body.subject, Some(admission.verified.subject()));
        assert_eq!(fault.canonical_content.as_slice(), b"null");
        assert_eq!(
            fault.body.decision,
            Some(Decision::Cancelled {
                reason: FAULT_REASON.into()
            })
        );
        let now = admission.kernel.read_authority_time()?;
        fault.body.timestamp = now.as_secs();
        fault.observe_fault_timestamp(now.get());

        // Production retains the cancellation unsigned. An ordinary signing
        // request cannot omit the evidence required by this verified subject.
        assert!(matches!(
            crate::kernel::signing_task::sign_one(
                &admission.snapshot, fault.body.clone(), fault.canonical_content.clone(),
            ),
            Err(KernelError::ReceiptSigningFailed(reason))
                if reason == "receipt body does not match verified admission"
        ));
        let receipt = admission
            .slot
            .sign(fault.body.clone(), &fault.canonical_content)?;
        prepared.original.verify_receipt(&receipt)?;
        assert!(receipt
            .verify_signature_for_subject(&admission.slot.pin, &admission.verified.subject())?);

        for crossed_tenant in [None, Some("tenant-a"), Some("tenant-b")] {
            if crossed_tenant == tenant {
                continue;
            }
            let mut crossed = fault.body.clone();
            crossed.tenant_id = crossed_tenant.map(str::to_owned);
            let receipt = admission.slot.sign(crossed, &fault.canonical_content)?;
            prepared.binding.validate_receipt(&receipt)?;
            assert!(matches!(
                prepared.original.verify_receipt(&receipt),
                Err(KernelError::ReceiptSigningFailed(reason)) if reason == ORIGINAL_MISMATCH
            ));
        }
    }
    Ok(())
}

#[test]
fn recovery_rejects_valid_fault_signatures_for_another_owner_or_selection() -> TestResult {
    let admission = FaultAdmission::new()?;
    let prepared = RECEIPT_EVALUATION_SCOPE_KEY.sync_scope("evaluation-a".into(), || {
        admission.prepare(&admission.request, ReceiptTenant::Authenticated("tenant-a"))
    })?;
    let fault = prepared.fault.as_ref().ok_or("missing reserved fault")?;
    let other = TestReceiptSlot::new();
    assert_ne!(other.pin.id(), admission.slot.pin.id());
    let mut crossed = fault.body.clone();
    crossed.signer = other.pin.id();
    let mut wrong_subject = fault.body.clone();
    wrong_subject.subject = Some(Keypair::generate().public_key().id());
    let mut missing_subject = fault.body.clone();
    missing_subject.subject = None;
    for receipt in [
        other.sign(crossed, &fault.canonical_content)?,
        admission
            .slot
            .sign(wrong_subject, &fault.canonical_content)?,
        admission
            .slot
            .sign(missing_subject, &fault.canonical_content)?,
    ] {
        prepared.binding.validate_receipt(&receipt)?;
        assert!(matches!(
            prepared.original.verify_receipt(&receipt),
            Err(KernelError::ReceiptSigningFailed(reason)) if reason == ORIGINAL_MISMATCH
        ));
    }

    for (field, changed) in [
        (
            "/receipt_context/evaluation_id",
            serde_json::json!("evaluation-b"),
        ),
        (
            "/receipt_context/request_namespace_digest",
            serde_json::json!("0".repeat(64)),
        ),
        ("/attribution/grant_index", serde_json::json!(1)),
    ] {
        let mut body = fault.body.clone();
        *body
            .metadata
            .as_mut()
            .and_then(|metadata| metadata.pointer_mut(field))
            .ok_or("missing prepared binding metadata")? = changed;
        let receipt = admission.slot.sign(body, &fault.canonical_content)?;
        assert!(
            matches!(
                prepared.original.verify_receipt(&receipt),
                Err(KernelError::Internal(reason))
                    if reason == "terminal receipt does not match its post-effect owner"
            ),
            "{field}"
        );
    }
    Ok(())
}

#[test]
fn a_terminal_receipt_is_bound_to_its_evaluation_and_authority() {
    let (binding, fault, slot) = fixture();
    let receipt = slot.sign(fault.body, &fault.canonical_content).unwrap();
    assert!(binding.validate_receipt(&receipt).is_ok());
    for field in [
        "evaluation",
        "namespace",
        "request",
        "operation",
        "capability",
        "server",
        "tool",
        "policy",
        "input",
        "grant",
    ] {
        let mut wrong = binding.clone();
        match field {
            "evaluation" => wrong.evaluation_id = "another-evaluation".into(),
            "namespace" => wrong.namespace = "another-namespace".into(),
            "request" => wrong.request_id = "another-request".into(),
            "operation" => wrong.operation_id = Some("another-operation".into()),
            "capability" => wrong.capability_id = "another-capability".into(),
            "server" => wrong.server_id = "another-server".into(),
            "tool" => wrong.tool_name = "another-tool".into(),
            "policy" => wrong.policy_hash = "another-policy".into(),
            "input" => wrong.parameter_hash = "another-input".into(),
            "grant" => wrong.grant_index = 3,
            _ => unreachable!(),
        }
        assert!(
            matches!(
                wrong.validate_receipt(&receipt),
                Err(KernelError::Internal(reason))
                    if reason == "terminal receipt does not match its post-effect owner"
            ),
            "wrong {field} binding"
        );
    }
}

#[test]
fn an_audit_receipt_or_inconsistent_action_cannot_discharge_an_effect() {
    let (binding, fault, slot) = fixture();
    let mut receipt = slot.sign(fault.body, &fault.canonical_content).unwrap();
    receipt.action.parameters = serde_json::json!({"input": 2});
    assert!(matches!(
        binding.validate_receipt(&receipt),
        Err(KernelError::Internal(reason))
            if reason == "terminal action does not match its parameter hash"
    ));
    receipt.action.parameters = serde_json::json!({"input": 1});
    receipt.receipt_kind = chio_core::receipt::kinds::ReceiptKind::TraceObservation;
    receipt.decision = None;
    assert!(matches!(
        binding.validate_receipt(&receipt),
        Err(KernelError::Internal(reason))
            if reason == "terminal receipt does not match its post-effect owner"
    ));
}

#[test]
fn released_payment_truth_survives_fault_preparation() {
    let (_, mut fault, slot) = fixture();
    let authorization = PaymentAuthorization {
        authorization_id: "authorization-a".into(),
        state: crate::payment::PaymentAuthorizationState::Held,
        metadata: serde_json::Value::Null,
    };
    let result = crate::payment::PaymentResult {
        transaction_id: "release-a".into(),
        settlement_status: crate::payment::RailSettlementStatus::Released,
        metadata: serde_json::Value::Null,
    };
    fault.observe_payment_result(&authorization, &result, 100, true);
    let receipt = slot.sign(fault.body, &fault.canonical_content).unwrap();
    let financial = receipt.metadata.as_ref().unwrap().get("financial").unwrap();
    assert_eq!(financial.get("cost_charged"), Some(&serde_json::json!(0)));
    assert_eq!(
        financial.get("rail_status"),
        Some(&serde_json::json!("released"))
    );
    assert_eq!(
        financial.get("payment_release_confirmed"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        financial.get("payment_authorization_retained"),
        Some(&serde_json::json!(false))
    );
}

#[test]
fn release_replaces_an_omitted_capture_reference_without_stale_companions() {
    let (_, mut fault, slot) = fixture();
    let authorization = PaymentAuthorization {
        authorization_id: "authorization-a".into(),
        state: crate::payment::PaymentAuthorizationState::Held,
        metadata: serde_json::Value::Null,
    };
    fault.observe_payment_result(
        &authorization,
        &crate::payment::PaymentResult {
            transaction_id: "capture".repeat(100),
            settlement_status: crate::payment::RailSettlementStatus::Pending,
            metadata: serde_json::Value::Null,
        },
        100,
        false,
    );
    assert_eq!(
        fault
            .body
            .metadata
            .as_ref()
            .unwrap()
            .pointer("/financial/payment_reference_omitted"),
        Some(&serde_json::json!(true)),
    );
    fault.observe_payment_result(
        &authorization,
        &crate::payment::PaymentResult {
            transaction_id: "release-a".into(),
            settlement_status: crate::payment::RailSettlementStatus::Released,
            metadata: serde_json::Value::Null,
        },
        100,
        true,
    );
    let receipt = slot.sign(fault.body, &fault.canonical_content).unwrap();
    let financial = receipt.metadata.as_ref().unwrap().get("financial").unwrap();
    assert_eq!(financial["payment_reference"], "release-a");
    assert_eq!(financial["cost_charged"], 0);
    assert_eq!(financial["payment_release_confirmed"], true);
    for suffix in ["sha256", "decimal", "omitted"] {
        assert_eq!(financial.get(format!("payment_reference_{suffix}")), None);
    }
}

#[test]
fn replacing_bounded_values_preserves_only_current_companions() {
    for reference in [serde_json::json!("short"), serde_json::Value::Null] {
        let (_, mut fault, slot) = fixture();
        fault.observe_economics(Some(&serde_json::json!({
            "financial": {
                "payment_reference": "x".repeat(513),
                "cost_charged": u64::MAX,
                "authorization_id": "authority-a"
            },
            "budget_authority": { "hold_id": "h".repeat(513), "budget_term": "term-a" }
        })));
        fault.observe_economics(Some(&serde_json::json!({
            "financial": { "payment_reference": reference, "cost_charged": 0 },
            "budget_authority": { "hold_id": "hold-a" }
        })));
        let receipt = slot.sign(fault.body, &fault.canonical_content).unwrap();
        let metadata = receipt.metadata.unwrap();
        assert_eq!(metadata["financial"]["payment_reference"], reference);
        assert_eq!(metadata["financial"]["cost_charged"], 0);
        assert_eq!(metadata["financial"]["authorization_id"], "authority-a");
        assert_eq!(metadata["budget_authority"]["hold_id"], "hold-a");
        assert_eq!(metadata["budget_authority"]["budget_term"], "term-a");
        for (section, field) in [
            ("financial", "payment_reference"),
            ("financial", "cost_charged"),
            ("budget_authority", "hold_id"),
        ] {
            for suffix in ["sha256", "decimal", "omitted"] {
                assert_eq!(metadata[section].get(format!("{field}_{suffix}")), None);
            }
        }
    }
}

#[test]
fn fault_timestamp_retains_the_deciding_step_code_and_original_identity() {
    let (_, mut fault, slot) = fixture();
    fault.body.metadata = merge_metadata_objects(
        fault.body.metadata.take(),
        Some(serde_json::json!({
            "chio_runtime": { "post_effect_fault": {
                "step": "append", "code": "CHIO-KERNEL-RECEIPT-PERSISTENCE",
                "original_receipt_id": "original-acknowledgement"
            }}
        })),
    );
    fault.observe_fault_timestamp(1_700_000_001_000);
    let receipt = slot.sign(fault.body, &fault.canonical_content).unwrap();
    let metadata = receipt.metadata.unwrap();
    assert_eq!(
        metadata.pointer("/chio_runtime/post_effect_fault/step"),
        Some(&serde_json::json!("append"))
    );
    assert_eq!(
        metadata.pointer("/chio_runtime/post_effect_fault/code"),
        Some(&serde_json::json!("CHIO-KERNEL-RECEIPT-PERSISTENCE"))
    );
    assert_eq!(
        metadata.pointer("/chio_runtime/post_effect_fault/original_receipt_id"),
        Some(&serde_json::json!("original-acknowledgement"))
    );
    assert_eq!(
        metadata.pointer("/chio_runtime/post_effect_fault/observed_at"),
        Some(&serde_json::json!(1_700_000_001_000_u64))
    );
}

#[test]
fn unpredictable_payment_references_are_bounded_and_exactly_hashed() {
    let (_, mut fault, slot) = fixture();
    let reference = "é".repeat(257);
    let body_bytes = chio_core::canonical::canonical_json_bytes(&fault.body)
        .unwrap()
        .len();
    fault.observe_economics(Some(&serde_json::json!({
        "financial": {
            "payment_reference": reference,
            "cost_charged": u64::MAX,
            "settlement_status": "settled",
            "payment_authorization_retained": true,
            "oracle_evidence": "not retained".repeat(100_000)
        },
        "budget_authority": { "terminal": {
            "disposition": "captured", "event_id": reference,
            "budget_commit_index": u64::MAX, "realized_spend_units": u64::MAX
        }}
    })));
    let encoded = chio_core::canonical::canonical_json_bytes(&fault.body).unwrap();
    assert!(encoded.len() < body_bytes + FAULT_RESERVE_HEADROOM);
    let receipt = slot.sign(fault.body, &fault.canonical_content).unwrap();
    let metadata = receipt.metadata.unwrap();
    let financial = metadata.get("financial").unwrap();
    assert_eq!(
        financial.get("payment_reference"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(
        financial.get("payment_reference_sha256"),
        Some(&serde_json::json!(chio_core::crypto::sha256_hex(
            reference.as_bytes()
        )))
    );
    assert_eq!(
        financial.get("payment_reference_omitted"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        financial.get("cost_charged_decimal"),
        Some(&serde_json::json!(u64::MAX.to_string()))
    );
    assert_eq!(
        financial.get("payment_authorization_retained"),
        Some(&serde_json::json!(false))
    );
    assert_eq!(financial.get("oracle_evidence"), None);
    assert_eq!(
        metadata.pointer("/budget_authority/terminal/realized_spend_units_decimal"),
        Some(&serde_json::json!(u64::MAX.to_string()))
    );
}

#[test]
fn exact_reference_boundary_preserves_bytes_without_a_false_reference() {
    for bytes in [511, 512, 513] {
        let reference = "x".repeat(bytes);
        let mut bounded = serde_json::Map::new();
        retain_bounded_reference(&mut bounded, "reference", &serde_json::json!(reference));
        if bytes <= 512 {
            assert_eq!(
                bounded.get("reference"),
                Some(&serde_json::json!(reference))
            );
            assert_eq!(bounded.get("reference_omitted"), None);
        } else {
            assert_eq!(bounded.get("reference"), Some(&serde_json::Value::Null));
            assert_eq!(
                bounded.get("reference_sha256"),
                Some(&serde_json::json!(chio_core::crypto::sha256_hex(
                    reference.as_bytes()
                )))
            );
            assert_eq!(
                bounded.get("reference_omitted"),
                Some(&serde_json::json!(true))
            );
        }
    }
}

#[test]
fn a_fault_response_projects_only_a_cancelled_fault_reason() {
    let (_, fault, slot) = fixture();
    let receipt = slot
        .sign(fault.body.clone(), &fault.canonical_content)
        .unwrap();
    let response = fault_tool_call_response(receipt, "request-a");
    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(response.reason.as_deref(), Some("fault"));
    assert_eq!(
        response.terminal_state,
        OperationTerminalState::Cancelled {
            reason: "fault".into()
        }
    );
    assert_eq!(response.denial_code, None);

    for decision in [
        Decision::Deny {
            reason: "kernel deny detail".into(),
            guard: "kernel".into(),
        },
        Decision::Incomplete {
            reason: "incomplete detail".into(),
        },
        Decision::Allow,
    ] {
        let mut body = fault.body.clone();
        body.decision = Some(decision);
        let receipt = slot.sign(body, &fault.canonical_content).unwrap();
        let response = fault_tool_call_response(receipt, "request-a");
        assert_eq!(response.reason.as_deref(), Some(FAULT_REASON));
        assert_eq!(
            response.terminal_state,
            OperationTerminalState::Cancelled {
                reason: FAULT_REASON.into()
            }
        );
    }
}

#[test]
fn post_effect_ownership_has_no_copy_or_plain_result_escape() {
    trait AmbiguousIfClone<A> {
        fn marker() {}
    }
    impl<T: ?Sized> AmbiguousIfClone<()> for T {}
    impl<T: Clone> AmbiguousIfClone<u8> for T {}
    trait AmbiguousIfDefault<A> {
        fn marker() {}
    }
    impl<T: ?Sized> AmbiguousIfDefault<()> for T {}
    impl<T: Default> AmbiguousIfDefault<u8> for T {}
    let _ = <PostEffectObligation<'static> as AmbiguousIfClone<_>>::marker;
    let _ = <Discharged<'static> as AmbiguousIfClone<_>>::marker;
    let _ = <PostEffectObligation<'static> as AmbiguousIfDefault<_>>::marker;
    let _ = <Discharged<'static> as AmbiguousIfDefault<_>>::marker;
    let _: fn(PostEffectObligation<'static>, ObservedToolReturn) -> Discharged<'static> =
        run_post_effect;
}

mod dispatch_entry {
    mod live_return;

    use super::*;
    use crate::kernel::effect_obligation::{PostEffectInputs, PostEffectObligation};
    use crate::kernel::validation::BudgetDecisionContext;
    use crate::payment::{
        PaymentAdapter, PaymentAuthorizationState, PaymentAuthorizeRequest, PaymentError,
        PaymentResult,
    };
    use crate::runtime::{NestedFlowBridge, ToolServerConnection, ToolServerStreamResult};
    use serde_json::Value;

    // Any invocation of the registered tool or mutation of the payment rail is
    // observable, including a failure swallowed by pre-dispatch cleanup.
    #[derive(Clone)]
    struct UnexpectedEffect {
        calls: Arc<AtomicUsize>,
        signatures_at_admission: usize,
    }

    impl UnexpectedEffect {
        fn rail_call(&self) -> PaymentError {
            self.calls.fetch_add(1, Ordering::SeqCst);
            PaymentError::Unavailable("unexpected payment operation".into())
        }

        fn tool_call(&self) -> KernelError {
            self.calls.fetch_add(1, Ordering::SeqCst);
            KernelError::Internal("unexpected tool invocation".into())
        }

        fn assert_idle(&self, admission: &FaultAdmission) {
            assert_eq!(self.calls.load(Ordering::SeqCst), 0);
            assert_eq!(
                admission.slot.backend.signatures.load(Ordering::SeqCst),
                self.signatures_at_admission
            );
            assert!(admission.kernel.receipt_log().is_empty());
        }
    }

    #[async_trait::async_trait]
    impl ToolServerConnection for UnexpectedEffect {
        fn server_id(&self) -> &str {
            "server-a"
        }

        fn tool_names(&self) -> Vec<String> {
            vec!["tool-a".into()]
        }

        async fn invoke(
            &self,
            _: &str,
            _: Value,
            _: Option<&mut dyn NestedFlowBridge>,
        ) -> Result<Value, KernelError> {
            Err(self.tool_call())
        }

        async fn invoke_stream(
            &self,
            _: &str,
            _: Value,
            _: Option<&mut dyn NestedFlowBridge>,
        ) -> Result<Option<ToolServerStreamResult>, KernelError> {
            Err(self.tool_call())
        }
    }

    impl PaymentAdapter for UnexpectedEffect {
        fn egress_allowance_digest(&self) -> &str {
            crate::payment::EMPTY_PRIVATE_NETWORK_ALLOWANCE_DIGEST
        }

        fn authorize(
            &self,
            _: &PaymentAuthorizeRequest,
        ) -> Result<PaymentAuthorization, PaymentError> {
            Err(self.rail_call())
        }

        fn capture(
            &self,
            _: &str,
            _: u64,
            _: &str,
            _: &str,
        ) -> Result<PaymentResult, PaymentError> {
            Err(self.rail_call())
        }

        fn release(&self, _: &str, _: &str) -> Result<PaymentResult, PaymentError> {
            Err(self.rail_call())
        }

        fn refund(&self, _: &str, _: u64, _: &str, _: &str) -> Result<PaymentResult, PaymentError> {
            Err(self.rail_call())
        }

        fn replayed_authorization_metadata(&self, _: &str) -> Result<Value, PaymentError> {
            Err(self.rail_call())
        }
    }

    fn observe(admission: &mut FaultAdmission) -> UnexpectedEffect {
        // Issuing the capability exercises the counter. Keep that observation
        // and require zero further signatures across all three kernel roles.
        let signatures_at_admission = admission.slot.backend.signatures.load(Ordering::SeqCst);
        assert!(signatures_at_admission > 0);
        let effects = UnexpectedEffect {
            calls: Arc::default(),
            signatures_at_admission,
        };
        admission
            .kernel
            .set_payment_adapter(Box::new(effects.clone()));
        admission
            .kernel
            .register_tool_server(Box::new(effects.clone()));
        effects
    }

    fn reserve_budget(admission: &FaultAdmission) -> TestResult<PreExecutionBudgetMutation> {
        let request = &admission.request;
        let grants = crate::request_matching::resolve_required_matching_grants(
            &request.capability,
            &request.tool_name,
            &request.server_id,
            &request.arguments,
            None,
        )?;
        let (index, budget) = admission
            .kernel
            .check_and_increment_budget(
                BudgetDecisionContext {
                    snapshot: &admission.snapshot,
                    trusted_now_unix_ms: admission.started_ms,
                },
                request,
                &request.capability,
                &grants,
                false,
                None,
            )?
            .into_authorized()?;
        assert_eq!(index, admission.grant_index);
        Ok(budget)
    }

    fn payment(state: PaymentAuthorizationState) -> PaymentAuthorization {
        PaymentAuthorization {
            authorization_id: "rail-a".into(),
            state,
            metadata: Value::Null,
        }
    }

    fn entry_inputs(
        admission: &FaultAdmission,
        state: PaymentAuthorizationState,
    ) -> TestResult<PostEffectInputs<'_>> {
        let budget = reserve_budget(admission)?;
        assert!(
            matches!(&budget, PreExecutionBudgetMutation::Invocation { grant_index }
            if *grant_index == admission.grant_index)
        );
        let payment = payment(state);
        let request = &admission.request;
        let mut credentials = admission.kernel.reserve_dispatch_credentials(
            &admission.snapshot,
            request,
            &request.capability,
            false,
            admission.started_ms / 1_000,
            false,
        )?;
        credentials.retain_if_dropped()?;
        let prepared = RECEIPT_EVALUATION_SCOPE_KEY.sync_scope("entry-a".into(), || {
            admission.prepare_with_economics(
                request,
                ReceiptTenant::LocalSystem,
                &budget,
                Some(&payment),
                None,
            )
        })?;
        Ok(PostEffectInputs {
            snapshot: &admission.snapshot,
            tenant: ReceiptTenant::LocalSystem,
            verified: &admission.verified,
            request,
            matched_grant_index: admission.grant_index,
            budget,
            payment: Some(payment),
            metadata: None,
            evidence: crate::kernel::PreInvocationGuardOutput::default(),
            validated_governed_admission: None,
            admission: None,
            return_context: None,
            credentials,
            security_outcome: None,
            security_lifecycle: None,
            finding: Default::default(),
            security_context: None,
            parent_context: None,
            prepared,
        })
    }

    #[test]
    fn original_payment_arms_once_for_held_and_prepaid_final() -> TestResult {
        for state in [
            PaymentAuthorizationState::Held,
            PaymentAuthorizationState::PrepaidFinal,
        ] {
            let mut admission = FaultAdmission::with_limits(Some(1), None)?;
            let effects = observe(&mut admission);
            let mut inputs = entry_inputs(&admission, state)?;
            assert!(inputs.prepared.cancellation.is_some());
            assert!(inputs.prepared.original.cancellation.is_none());
            inputs.arm_cancellation(&admission.kernel)?;
            assert!(inputs.prepared.cancellation.is_none());
            assert!(inputs.prepared.original.cancellation.is_some());
            assert!(matches!(
                inputs.arm_cancellation(&admission.kernel),
                Err(KernelError::ReceiptSigningFailed(reason)) if reason == ORIGINAL_MISMATCH
            ));
            assert!(inputs.prepared.original.cancellation.is_some());
            drop(inputs);
            effects.assert_idle(&admission);
        }
        Ok(())
    }

    fn refuse_change(change: impl FnOnce(&mut PostEffectInputs<'_>) -> TestResult) -> TestResult {
        let mut admission = FaultAdmission::with_limits(Some(1), None)?;
        let effects = observe(&mut admission);
        let mut inputs = entry_inputs(&admission, PaymentAuthorizationState::Held)?;
        change(&mut inputs)?;
        // Even the budget-kind substitution still passes the grant-index check.
        inputs.original_binding()?;
        let payment = inputs.payment.clone();
        let kind = std::mem::discriminant(&inputs.budget);
        let Err(refusal) = PostEffectObligation::enter(&admission.kernel, inputs) else {
            return Err("changed economics reached dispatch".into());
        };
        refusal.inputs.original_binding()?;
        assert_eq!(refusal.inputs.payment, payment);
        assert_eq!(std::mem::discriminant(&refusal.inputs.budget), kind);
        assert_eq!(refusal.inputs.matched_grant_index, admission.grant_index);
        assert!(refusal.inputs.prepared.cancellation.is_some());
        assert!(refusal.inputs.prepared.original.cancellation.is_none());
        assert!(refusal.inputs.prepared.slot.is_some());
        assert!(refusal.inputs.prepared.fault.is_some());
        // Consuming the refusal must not compensate the untrusted inputs.
        assert!(matches!(
            refusal.into_error(),
            KernelError::ReceiptSigningFailed(reason) if reason == ORIGINAL_MISMATCH
        ));
        effects.assert_idle(&admission);
        let usage = admission.kernel.with_budget_store(|store| {
            Ok(store.get_usage(&admission.request.capability.id, admission.grant_index)?)
        })?;
        assert_eq!(usage.map(|record| record.invocation_count), Some(1));
        Ok(())
    }

    #[test]
    fn entry_refuses_a_changed_payment_id_with_state_unchanged() -> TestResult {
        refuse_change(|inputs| {
            inputs
                .payment
                .as_mut()
                .ok_or("missing original payment")?
                .authorization_id = "rail-b".into();
            Ok(())
        })
    }

    #[test]
    fn entry_refuses_a_changed_payment_state_with_id_unchanged() -> TestResult {
        refuse_change(|inputs| {
            inputs
                .payment
                .as_mut()
                .ok_or("missing original payment")?
                .state = PaymentAuthorizationState::PrepaidFinal;
            Ok(())
        })
    }

    #[test]
    fn entry_refuses_invocation_replaced_by_none_at_the_same_grant_index() -> TestResult {
        refuse_change(|inputs| {
            inputs.budget = PreExecutionBudgetMutation::None;
            Ok(())
        })
    }

    use crate::kernel::{GovernedValidationContext, ValidatedGovernedAdmission};
    use chio_core_types::capability::governance::{
        GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
        GovernedCommerceContext, GovernedTransactionIntent,
    };

    const TENANT: &str = "entry-tenant";
    const DESTINATION: &str = "acct:seller-a";

    struct ApprovedCommerce {
        admission: FaultAdmission,
        validated: ValidatedGovernedAdmission,
        budget: PreExecutionBudgetMutation,
        effects: UnexpectedEffect,
        reviewer: RoleSigner,
    }

    impl ApprovedCommerce {
        fn validate(
            admission: &FaultAdmission,
            request: &ToolCallRequest,
        ) -> TestResult<ValidatedGovernedAdmission> {
            let grant = request
                .capability
                .scope
                .grants
                .get(admission.grant_index)
                .ok_or("missing priced grant")?;
            let validated = admission
                .kernel
                .validate_governed_transaction_pure(
                    request,
                    &request.capability,
                    grant,
                    GovernedValidationContext {
                        snapshot: &admission.snapshot,
                        parent_context: None,
                        now: admission.started_ms / 1_000,
                    },
                )?
                .ok_or("missing governed admission")?;
            let payee = validated
                .verified_payee_binding
                .as_ref()
                .ok_or("missing verified payee")?;
            assert_eq!(payee.beneficiary_id(), "seller-a");
            assert_eq!(payee.settlement_destination_ref(), DESTINATION);
            assert_eq!(
                payee.economic_intent_digest(),
                request
                    .governed_intent
                    .as_ref()
                    .ok_or("missing intent")?
                    .binding_hash()?
            );
            assert_eq!(
                payee.pre_action_authority_digest(),
                request
                    .approval_token
                    .as_ref()
                    .ok_or("missing approval")?
                    .artifact_digest()?
            );
            Ok(validated)
        }

        fn new() -> TestResult<Self> {
            let amount = MonetaryAmount {
                units: 7,
                currency: "USD".into(),
            };
            let mut admission = FaultAdmission::with_limits(None, Some(amount.clone()))?;
            let effects = observe(&mut admission);
            let reviewer = Keypair::generate();
            let pin = reviewer.public_key();
            assert_ne!(pin.id(), admission.subject.id());
            assert!(admission
                .snapshot
                .authorities()
                .slot_keys()
                .all(|(_, key)| key.id() != pin.id() && key.as_bytes() != pin.as_bytes()));
            admission
                .kernel
                .set_governed_approval_policy(TENANT.into(), vec![pin.clone()])?;
            let request = &mut admission.request;
            request.governed_intent = Some(GovernedTransactionIntent {
                id: "entry-intent".into(),
                server_id: request.server_id.clone(),
                tool_name: request.tool_name.clone(),
                purpose: "purchase the approved tool invocation".into(),
                max_amount: Some(amount),
                commerce: Some(GovernedCommerceContext {
                    seller: "seller-a".into(),
                    shared_payment_token_id: "shared-a".into(),
                    settlement_destination_ref: Some(DESTINATION.into()),
                }),
                metered_billing: None,
                runtime_attestation: None,
                call_chain: None,
                autonomy: None,
                context: None,
                body: Default::default(),
            });
            let intent = admission.kernel.bind_tool_approval_intent(request)?;
            let signer = RoleSigner::new(AuthorityRole::Subject, Arc::new(reviewer));
            let now = admission.started_ms / 1_000;
            let vote = GovernedApprovalTokenBody {
                id: "approval-a".into(),
                approver: pin.id(),
                subject: admission.subject.id(),
                governed_intent_hash: intent.binding_hash()?,
                request_id: request.request_id.clone(),
                threshold_proposal_hash: None,
                issued_at: now,
                expires_at: now + 60,
                decision: GovernedApprovalDecision::Approved,
            };
            request.governed_intent = Some(intent);
            request.approval_token = Some(GovernedApprovalToken::sign(vote, &signer)?);
            let validated = Self::validate(&admission, &admission.request)?;
            let budget = reserve_budget(&admission)?;
            assert!(matches!(&budget, PreExecutionBudgetMutation::Charge(_)));
            Ok(Self {
                admission,
                validated,
                budget,
                effects,
                reviewer: signer,
            })
        }

        fn prepare(
            &self,
            request: &ToolCallRequest,
            payment: Option<&PaymentAuthorization>,
        ) -> Result<PreparedPostEffect, KernelError> {
            RECEIPT_EVALUATION_SCOPE_KEY.sync_scope("entry-commerce".into(), || {
                self.admission.prepare_with_economics(
                    request,
                    ReceiptTenant::Authenticated(TENANT),
                    &self.budget,
                    payment,
                    Some(&self.validated),
                )
            })
        }

        fn reject(&self, request: &ToolCallRequest) {
            assert!(matches!(
                self.prepare(request, Some(&payment(PaymentAuthorizationState::Held))),
                Err(KernelError::GovernedTransactionDenied(reason))
                    if reason == "approval evidence does not match the admitted tool request"
            ));
            self.effects.assert_idle(&self.admission);
        }
    }

    #[test]
    fn original_approved_commerce_projection_precedes_partial_payment() -> TestResult {
        let case = ApprovedCommerce::new()?;
        let request = &case.admission.request;
        let metadata =
            |prepared: PreparedPostEffect| prepared.fault.and_then(|fault| fault.body.metadata);
        let before = metadata(case.prepare(request, None)?).ok_or("missing original metadata")?;
        let held = payment(PaymentAuthorizationState::Held);
        let after =
            metadata(case.prepare(request, Some(&held))?).ok_or("missing payment metadata")?;
        assert!(before.get("financial").is_none());
        assert_eq!(
            after.get("financial"),
            Some(&serde_json::json!({
                "payment_reference": "rail-a",
                "payment_authorization_retained": true
            }))
        );
        let projection = before
            .get("governed_transaction")
            .ok_or("missing projection")?;
        assert_eq!(after.get("governed_transaction"), Some(projection));
        assert_eq!(
            after.get("budget_authority"),
            before.get("budget_authority")
        );
        assert_eq!(
            after
                .pointer("/budget_authority/authorize/exposure_units")
                .and_then(Value::as_u64),
            Some(7)
        );
        let payee = case
            .validated
            .verified_payee_binding
            .as_ref()
            .ok_or("missing payee")?;
        assert_eq!(
            projection.get("intent_hash").and_then(Value::as_str),
            Some(payee.economic_intent_digest())
        );
        assert_eq!(
            projection
                .pointer("/commerce/settlement_destination_ref")
                .and_then(Value::as_str),
            Some(DESTINATION)
        );
        assert_eq!(
            projection
                .pointer("/approval/approval_artifact_digest")
                .and_then(Value::as_str),
            Some(payee.pre_action_authority_digest())
        );
        assert!(projection.get("economic_authorization").is_none());
        case.effects.assert_idle(&case.admission);
        Ok(())
    }

    #[test]
    fn approved_commerce_refuses_a_changed_destination_before_payment_projection() -> TestResult {
        let case = ApprovedCommerce::new()?;
        let mut changed = case.admission.request.clone();
        changed
            .governed_intent
            .as_mut()
            .and_then(|intent| intent.commerce.as_mut())
            .ok_or("missing commerce")?
            .settlement_destination_ref = Some("acct:seller-b".into());
        case.reject(&changed);
        Ok(())
    }

    #[test]
    fn approved_commerce_refuses_another_valid_approval_for_the_same_call() -> TestResult {
        let case = ApprovedCommerce::new()?;
        let mut changed = case.admission.request.clone();
        let mut vote = changed
            .approval_token
            .as_ref()
            .ok_or("missing original vote")?
            .body();
        vote.id = "approval-b".into();
        changed.approval_token = Some(GovernedApprovalToken::sign(vote, &case.reviewer)?);
        // This approval independently passes the same roster and request checks.
        // It cannot replace the approval retained by the original admission.
        let other = ApprovedCommerce::validate(&case.admission, &changed)?;
        let digest = |validated: &ValidatedGovernedAdmission| {
            validated
                .verified_payee_binding
                .as_ref()
                .map(|payee| payee.pre_action_authority_digest().to_owned())
        };
        assert_ne!(digest(&case.validated), digest(&other));
        case.reject(&changed);
        Ok(())
    }
}
